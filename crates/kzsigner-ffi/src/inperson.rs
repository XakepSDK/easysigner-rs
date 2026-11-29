//! Signing in person, for the app (docs/in-person-signing.md): the lawyer's phone holds a
//! [`Meeting`] and shows one QR code per signer; each signer's phone scans it and becomes a
//! [`Guest`]. The QR, the encrypted session and the signing itself are the core's
//! (`kzsigner::inperson`); this is the app's view of them, in facts and codes.
//!
//! The phones talk over a [`Connection`]: TCP on the same network (the same Wi-Fi, or the
//! lawyer's hotspot), a Wi-Fi Aware socket the app opened, or Bluetooth LE through a
//! [`RadioLink`]. The lawyer's phone takes a signer from any of them, one at a time.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};

use kzsigner::cert::{Cert, get, rdns};
use kzsigner::env::Env;
use kzsigner::i18n::Lang;
use kzsigner::inperson::link::{self, Conn, Cutter, Feed, Link};
use kzsigner::inperson::session::Secure;
use kzsigner::inperson::session::{self, Door, Engagement, Hint, Invitation, uuid_text};
use kzsigner::inperson::{Channel, Lawyer, Offer, Served, Signer};
use kzsigner::pdf::whosigned::WhoSigned;
use std::time::Duration;

use crate::sign::{Nca, SignError, SignedBy, check, nca_time_of};
use crate::{ChipPrompt, Signed, Vault, cant_sign, now};

/// Someone at the lawyer's phone.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Person {
    pub name: String,
    pub iin: Option<String>,
}

/// A signature waiting for the lawyer's Accept or Reject.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Arrival {
    pub name: String,
    pub iin: Option<String>,
    pub company: Option<String>,
    pub bin: Option<String>,
    /// NCA's time on the signature, when it has one.
    pub nca_time_ms: Option<i64>,
}

/// How one signer's turn at the lawyer's phone ended.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Turn {
    /// Accepted: the signature is in the document.
    Signed { name: String },
    /// The lawyer rejected it; nothing changed.
    Rejected { name: String },
    /// The signer said no, or walked away; nothing changed.
    Left,
    /// Someone who signed already scanned again (and got the signed copy, once finished).
    Collected { name: String },
    /// The signer's phone or this one stopped it: why, in the core's words.
    Refused { why: String },
    /// [`Meeting::stop`] was called.
    Stopped,
}

/// The lawyer's screen, called while a signer is at the phone. Both calls come from the thread
/// in [`Meeting::wait`]; `decide` blocks until the lawyer taps Accept or Reject.
#[uniffi::export(with_foreign)]
pub trait Desk: Send + Sync {
    /// A signer's phone connected and sent its certificate.
    fn arrived(&self, who: Person);
    /// Their valid signature came: true accepts it.
    fn decide(&self, who: Arrival) -> bool;
}

/// Why a meeting or a visit could not go on.
#[derive(Debug, uniffi::Error)]
pub enum MeetError {
    /// Not a kzsigner QR code.
    NotAnInvitation,
    /// The lawyer's phone can't be reached: not on the same network.
    Unreachable,
    /// The connection broke, or the other phone stopped: why.
    Lost {
        why: String,
    },
    Failed {
        detail: String,
    },
}

impl std::fmt::Display for MeetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// The lawyer's side: the document, who signed it, and the QR for the next signer.
#[derive(uniffi::Object)]
pub struct Meeting {
    nca: Arc<Nca>,
    lawyer: Mutex<Lawyer>,
    name: String,
    door: Arc<Door>,
    gate: Arc<Gate>,
    /// Phones that proved they scanned the QR code shown, waiting their turn.
    arrivals: Mutex<Receiver<Ready>>,
    /// The signer's connection now, to cut it on [`Meeting::stop`].
    current: Mutex<Option<Cutter>>,
}

impl Drop for Meeting {
    fn drop(&mut self) {
        // ends the network's way in
        self.door.stopper().store(true, Ordering::SeqCst);
        self.gate.stopped.store(true, Ordering::SeqCst);
    }
}

/// Where every phone that connects, by any way in, proves it scanned the QR code shown (its
/// key, then its first message in the session) before it gets a turn: each on its own thread,
/// within [`HANDSHAKE`] in all, so strangers on the network or nearby (who can't) neither hold
/// up the signer who scanned nor use up the QR code.
struct Gate {
    next: Mutex<Option<Arc<Invitation>>>,
    proven: SyncSender<Ready>,
    /// Connections being checked now.
    checking: AtomicUsize,
    stopped: AtomicBool,
}

/// How many connections are checked at once; more are turned away until some are done.
const CHECKING: usize = 32;

/// A phone that proved it scanned `inv`: its session, and the first message in it.
struct Ready {
    ch: Replay,
    cut: Cutter,
    inv: Arc<Invitation>,
}

/// A session whose first message was read already (to prove the phone): it comes again first.
struct Replay {
    first: Option<Vec<u8>>,
    inner: Secure<Box<dyn Conn>>,
}

impl Channel for Replay {
    fn send(&mut self, msg: &[u8]) -> kzsigner::Result<()> {
        self.inner.send(msg)
    }
    fn recv(&mut self) -> kzsigner::Result<Vec<u8>> {
        match self.first.take() {
            Some(m) => Ok(m),
            None => self.inner.recv(),
        }
    }
    fn transcript(&self) -> [u8; 32] {
        self.inner.transcript()
    }
}

impl Gate {
    /// Checks `conn` on a thread of its own; a phone that proves itself waits its turn.
    fn check(self: &Arc<Gate>, conn: Box<dyn Conn>) {
        let cut = conn.cutter();
        let inv = self.next.lock().unwrap().clone();
        let Some(inv) = inv else {
            // no QR code shown (a signer's turn): nobody can prove anything now
            cut.cut();
            return;
        };
        if self.stopped.load(Ordering::SeqCst)
            || self.checking.fetch_add(1, Ordering::SeqCst) >= CHECKING
        {
            self.checking.fetch_sub(1, Ordering::SeqCst);
            cut.cut();
            return;
        }
        let gate = self.clone();
        std::thread::spawn(move || {
            let done = Arc::new(AtomicBool::new(false));
            // one deadline for all of it, however slowly the bytes come
            let (d, c) = (done.clone(), cut.clone());
            std::thread::spawn(move || {
                std::thread::sleep(HANDSHAKE);
                if !d.load(Ordering::SeqCst) {
                    c.cut();
                }
            });
            conn.guard();
            let proven = conn.set_timeout(Some(HANDSHAKE)).ok().and_then(|_| {
                let mut ch = inv.accept(conn).ok()?;
                let first = ch.recv().ok()?;
                Some((ch, first))
            });
            done.store(true, Ordering::SeqCst);
            match proven {
                Some((ch, first)) if !gate.stopped.load(Ordering::SeqCst) => {
                    ch.stream().set_timeout(None).ok();
                    ch.stream().proven();
                    let ready = Ready {
                        ch: Replay {
                            first: Some(first),
                            inner: ch,
                        },
                        cut: cut.clone(),
                        inv,
                    };
                    if gate.proven.try_send(ready).is_err() {
                        cut.cut();
                    }
                }
                _ => cut.cut(),
            }
            gate.checking.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// A new QR code and the ways in it that the app opens.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Invite {
    pub qr: String,
    /// The TCP port the phone waits on (Wi-Fi Aware links connect to it too).
    pub port: u16,
    pub aware: Option<Aware>,
    /// The Bluetooth service UUID to advertise, as text.
    pub ble: Option<String>,
}

/// A QR code's Wi-Fi Aware link: its instance id (the service's match filter) and passphrase.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Aware {
    pub id: String,
    pub passphrase: String,
}

/// The ways to reach the phone that showed a QR code, as a signer's app reads them.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Ways {
    /// It has addresses on a network: [`dial`] them.
    pub tcp: bool,
    pub aware: Option<Aware>,
    pub ble: Option<String>,
}

#[uniffi::export]
impl Vault {
    /// Starts signing `bytes` (a PDF named `name`) in person with key `key_id`: checks the key
    /// with NCA, opens it once for the whole meeting (one prompt, or `password`), and signs
    /// first, which adds the Who signed page. Blocks.
    #[allow(clippy::too_many_arguments)]
    pub fn start_meeting(
        &self,
        nca: Arc<Nca>,
        key_id: String,
        name: String,
        bytes: Vec<u8>,
        password: Option<String>,
        prompt: ChipPrompt,
        lang: String,
    ) -> Result<Arc<Meeting>, SignError> {
        kzsigner::i18n::set(Lang::parse(&lang).unwrap_or(Lang::En));
        if !kzsigner::pdf::is_pdf(&bytes) {
            return Err(SignError::Cannot);
        }
        let cert = self.cert_of(&key_id)?;
        check(&nca, &cert)?;
        let key = self.open_key(&key_id, password, prompt)?;
        let page = WhoSigned {
            document: name.clone(),
        };
        let failed = |e: kzsigner::Error| SignError::Failed {
            detail: e.to_string(),
        };
        let mut lawyer = Lawyer::new(bytes, key, &name, page, true).map_err(failed)?;
        lawyer = lawyer.with_ocsp(&nca.ocsp);
        // the app's own NCA servers (fake ones in the tests) take a signer's requests too
        for url in [&nca.tsa, &nca.ocsp] {
            if let Some(h) = kzsigner::inperson::relay_host(url).map(str::to_string) {
                lawyer = lawyer.allow_relay_host(&h);
            }
        }
        lawyer
            .sign_self(Some(&nca.tsa), nca.engine.env())
            .map_err(|e| {
                if e.server() == Some(kzsigner::Server::Timestamp) {
                    SignError::NoAnswer
                } else {
                    failed(e)
                }
            })?;
        let door = Arc::new(Door::open().map_err(failed)?);
        let (proven, arrivals) = sync_channel(4);
        let gate = Arc::new(Gate {
            next: Mutex::new(None),
            proven,
            checking: AtomicUsize::new(0),
            stopped: AtomicBool::new(false),
        });
        let (d, g) = (door.clone(), gate.clone());
        // the network's way in; ends on stop
        std::thread::spawn(move || {
            loop {
                match d.wait() {
                    Ok(Some((s, _))) => g.check(Box::new(s)),
                    Ok(None) => break,
                    // a phone that reset before it was let in, out of sockets: go on
                    Err(_) => std::thread::sleep(Duration::from_millis(100)),
                }
            }
        });
        Ok(Arc::new(Meeting {
            nca,
            lawyer: Mutex::new(lawyer),
            name,
            door,
            gate,
            arrivals: Mutex::new(arrivals),
            current: Mutex::new(None),
        }))
    }
}

#[uniffi::export]
impl Meeting {
    /// A new QR code for the next signer: a new one-time key, this phone's `addresses` on its
    /// networks (Wi-Fi, hotspot) as the app found them, and, when the app can open them, a
    /// Wi-Fi Aware link (`aware`) and Bluetooth (`ble`).
    pub fn invite(
        &self,
        addresses: Vec<String>,
        aware: bool,
        ble: bool,
    ) -> Result<Invite, MeetError> {
        let failed = |e: kzsigner::Error| MeetError::Failed {
            detail: e.to_string(),
        };
        let port = self.door.port();
        let mut hints: Vec<Hint> = addresses
            .iter()
            .map(|a| {
                if a.contains(':') {
                    Hint::Tcp(format!("[{a}]:{port}"))
                } else {
                    Hint::Tcp(format!("{a}:{port}"))
                }
            })
            .collect();
        if aware {
            hints.push(Hint::new_aware().map_err(failed)?);
        }
        if ble {
            hints.push(Hint::new_ble().map_err(failed)?);
        }
        let inv = Invitation::new(hints).map_err(failed)?;
        let invite = Invite {
            qr: inv.engagement.qr(),
            port,
            aware: aware_of(&inv.engagement),
            ble: inv.engagement.ble().map(|u| uuid_text(&u)),
        };
        *self.gate.next.lock().unwrap() = Some(Arc::new(inv));
        Ok(invite)
    }

    /// A phone connected another way than the network (Bluetooth): it is checked, and waits
    /// its turn, as the network's are.
    pub fn arrive(&self, connection: Arc<Connection>) {
        if let Some(c) = connection.take() {
            self.gate.check(c);
        }
    }

    /// Waits for a signer to scan the QR from [`Meeting::invite`] and serves them to the end of
    /// their turn. Blocks; [`Meeting::stop`] ends it. A connection that doesn't prove it has
    /// the QR code within 10 seconds (a stranger on the network, a scan of an old QR) is
    /// dropped, and the QR keeps waiting for its signer. While a signer is served, the document
    /// is held: [`Meeting::finish`] and [`Meeting::signers`] wait for the turn to end.
    pub fn wait(&self, desk: Arc<dyn Desk>) -> Turn {
        let arrivals = self.arrivals.lock().unwrap();
        loop {
            if self.gate.stopped.load(Ordering::SeqCst) {
                return Turn::Stopped;
            }
            let ready = match arrivals.recv_timeout(Duration::from_millis(100)) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let shown = self.gate.next.lock().unwrap().clone();
            if !shown.is_some_and(|s| Arc::ptr_eq(&s, &ready.inv)) {
                // proved a QR code that is used up: the same phone, connected twice
                ready.cut.cut();
                continue;
            }
            *self.current.lock().unwrap() = Some(ready.cut.clone());
            if self.gate.stopped.load(Ordering::SeqCst) {
                ready.cut.cut();
            }
            let r = self.serve(ready, &desk);
            self.current.lock().unwrap().take();
            if self.gate.stopped.load(Ordering::SeqCst) {
                return Turn::Stopped;
            }
            match r {
                None => continue,
                Some(t) => return t,
            }
        }
    }

    /// Ends [`Meeting::wait`] (the lawyer left the screen): the signer at the phone, if any, is
    /// cut off and nothing changes.
    pub fn stop(&self) {
        self.gate.stopped.store(true, Ordering::SeqCst);
        self.door.stopper().store(true, Ordering::SeqCst);
        if let Some(c) = self.current.lock().unwrap().as_ref() {
            c.cut();
        }
    }

    /// Who signed so far, in order (the lawyer first).
    pub fn signers(&self) -> Vec<Person> {
        self.lawyer
            .lock()
            .unwrap()
            .signers()
            .iter()
            .map(|s| Person {
                name: s.name.clone(),
                iin: s.iin.clone(),
            })
            .collect()
    }

    /// Everyone signed: makes the document long-term (NCA's document timestamp) and from now
    /// on gives it to each signer who scans the QR again. The signed document.
    pub fn finish(&self) -> Result<Signed, SignError> {
        let mut l = self.lawyer.lock().unwrap();
        l.finish_long_term(&self.nca.tsa, &self.nca.ocsp, self.nca.engine.env())
            .map_err(|e| {
                if e.server().is_some() {
                    SignError::NoAnswer
                } else {
                    SignError::Failed {
                        detail: e.to_string(),
                    }
                }
            })?;
        Ok(self.document(&l))
    }

    /// The document as signed so far.
    pub fn signed(&self) -> Signed {
        self.document(&self.lawyer.lock().unwrap())
    }

    pub fn finished(&self) -> bool {
        self.lawyer.lock().unwrap().finished()
    }

    /// The document's id for this meeting, in hex: what each signer's [`Outcome::meeting`]
    /// says, so My documents ties the copies together.
    pub fn id(&self) -> String {
        kzsigner::hex(&self.lawyer.lock().unwrap().doc_id())
    }
}

/// How long a phone that connects has to prove it scanned the QR code (its key, then its
/// certificate). After that there are no time limits: a signer may read for as long as they like.
const HANDSHAKE: Duration = Duration::from_secs(10);

impl Meeting {
    /// The signer who scanned the QR code shown; None when they went before saying who.
    fn serve(&self, ready: Ready, desk: &Arc<dyn Desk>) -> Option<Turn> {
        let Ready { mut ch, cut, .. } = ready;
        let env = self.nca.engine.env();
        let mut proven = false;
        let mut lawyer = self.lawyer.lock().unwrap();
        let r = lawyer.serve_with(
            &mut ch,
            env,
            &mut |name, iin| {
                // the certificate came in the session: this is the phone that scanned, and
                // the QR code is used up
                proven = true;
                self.gate.next.lock().unwrap().take();
                desk.arrived(Person {
                    name: name.to_string(),
                    iin: iin.map(str::to_string),
                })
            },
            &mut |c| {
                let cert = c
                    .report
                    .cert_der
                    .as_deref()
                    .and_then(|d| Cert::parse(d).ok());
                let subject = cert.as_ref().map(|c| rdns(&c.subject)).unwrap_or_default();
                desk.decide(Arrival {
                    name: c.name.clone(),
                    iin: c.iin.clone(),
                    company: get(&subject, "O").map(str::to_string),
                    bin: c.report.get("BIN").map(str::to_string),
                    nca_time_ms: c.report.timestamp_time,
                })
            },
        );
        drop(lawyer);
        drop(ch);
        cut.cut();
        if !proven {
            return None;
        }
        Some(match r {
            Ok(Served::Signed(name)) => Turn::Signed { name },
            Ok(Served::Rejected(name)) => Turn::Rejected { name },
            Ok(Served::Cancelled | Served::Dropped) => Turn::Left,
            Ok(Served::Status(name)) => Turn::Collected { name },
            Ok(Served::Refused(why)) => Turn::Refused { why },
            Err(e) => Turn::Refused { why: e.to_string() },
        })
    }

    fn document(&self, l: &Lawyer) -> Signed {
        let bytes = l.pdf().to_vec();
        Signed {
            nca_time_ms: nca_time_of(&self.nca.engine, &bytes),
            joined: l.signers().len() > 1,
            name: signed_name(&self.name),
            bytes,
        }
    }
}

/// "contract.pdf" → "contract-signed.pdf", as the app names signed PDFs.
fn signed_name(name: &str) -> String {
    kzsigner::signed_name(std::path::Path::new(name), "pdf")
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.to_string())
}

/// What the lawyer's phone asks of a signer who scanned its QR.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Visit {
    /// Please sign `title`; this will be signature number `number` (from 1).
    Sign {
        title: String,
        lawyer: String,
        lawyer_iin: Option<String>,
        number: u32,
    },
    /// You signed already; `document` is the signed copy once everyone has (your own
    /// signature in it checked), else None: not finished yet. `meeting`: as
    /// [`Outcome::meeting`].
    Signed {
        document: Option<Vec<u8>>,
        meeting: String,
    },
    /// The lawyer's phone said no: why, in the core's words.
    Refused { why: String },
}

/// The document, read before signing.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Reading {
    /// The PDF with the new, empty, signature box: what is shown.
    pub pdf: Vec<u8>,
    /// Who signed it already.
    pub signers: Vec<SignedBy>,
    /// It is what the lawyer asks to sign (else signing is refused).
    pub matches: bool,
}

/// How signing at the lawyer's phone ended.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Outcome {
    pub accepted: bool,
    /// The meeting's document id, in hex ([`Meeting::id`]): it ties the final copy to this
    /// signature in My documents.
    pub meeting: String,
    /// The new signature's id (see `kzsigner::report::SignerReport::signature_id`).
    pub signature_id: String,
}

/// The signer's side: one visit to the lawyer's phone.
#[derive(uniffi::Object)]
pub struct Guest {
    nca: Arc<Nca>,
    signer: Mutex<Signer>,
    /// The signer's own network, or the lawyer's phone for a signer without internet.
    relayed: Option<Env>,
    visit: Visit,
    key_id: String,
    cut: Cutter,
}

fn lost(e: kzsigner::Error) -> MeetError {
    MeetError::Lost { why: e.to_string() }
}

#[uniffi::export]
impl Vault {
    /// Scans in: over `connection` (to the lawyer's phone that showed `qr`: [`dial`], a
    /// Wi-Fi Aware socket, or a [`RadioLink`]) sends key `key_id`'s certificate (no prompt).
    /// `online`: this phone has internet; without it, NCA is reached through the lawyer's
    /// phone. Blocks.
    pub fn visit(
        &self,
        nca: Arc<Nca>,
        key_id: String,
        qr: String,
        online: bool,
        connection: Arc<Connection>,
    ) -> Result<Arc<Guest>, MeetError> {
        let cert = self.cert_of(&key_id).map_err(|e| MeetError::Failed {
            detail: e.to_string(),
        })?;
        let e = Engagement::parse(&qr).map_err(|_| MeetError::NotAnInvitation)?;
        let conn = connection.take().ok_or(MeetError::Unreachable)?;
        let cut = conn.cutter();
        let ch = session::join(&e, conn).map_err(|_| {
            cut.cut();
            MeetError::Unreachable
        })?;
        let mut signer = Signer::new(Box::new(ch), cert);
        let relayed = (!online).then(|| {
            Env::new(kzsigner::trust::trust_store(nca.extra_trust.clone())).with_net(signer.relay())
        });
        let env = relayed.as_ref().unwrap_or(nca.engine.env());
        let started = signer.start(env, Some(&nca.ocsp)).map_err(|e| {
            cut.cut();
            lost(e)
        })?;
        let visit = match started {
            Offer::Sign(r) => Visit::Sign {
                title: r.title,
                lawyer: r.lawyer_name,
                lawyer_iin: r.lawyer_iin,
                number: r.slot + 1,
            },
            Offer::Signed { final_pdf, ack, .. } => Visit::Signed {
                document: final_pdf,
                meeting: kzsigner::hex(&ack.doc_id),
            },
            Offer::Refused(why) => Visit::Refused { why },
        };
        Ok(Arc::new(Guest {
            nca,
            signer: Mutex::new(signer),
            relayed,
            visit,
            key_id,
            cut,
        }))
    }

    /// Signs what `guest`'s lawyer asked, with the key the visit started with: checks the key
    /// with NCA, opens it (one prompt, or `password`), signs with NCA's time, and waits for the
    /// lawyer's Accept or Reject. Blocks.
    pub fn sign_visit(
        &self,
        guest: Arc<Guest>,
        password: Option<String>,
        prompt: ChipPrompt,
        lang: String,
    ) -> Result<Outcome, SignError> {
        kzsigner::i18n::set(Lang::parse(&lang).unwrap_or(Lang::En));
        let cert = self.cert_of(&guest.key_id)?;
        let refuse = |reason| SignError::KeyCantSign {
            reason,
            valid_from_ms: cert.not_before,
            expires_ms: cert.not_after,
        };
        if guest.relayed.is_none() {
            check(&guest.nca, &cert)?;
        } else if let Some(r) = cant_sign(&cert, now()).or_else(|| guest.nca.unrecognized(&cert)) {
            // offline: what the phone can tell; NCA's answer comes through the lawyer's phone
            return Err(refuse(r));
        }
        let key = self.open_key(&guest.key_id, password, prompt)?;
        let env = guest.env();
        guest
            .signer
            .lock()
            .unwrap()
            .sign(&key, env, Some(&guest.nca.tsa), Some(&guest.nca.ocsp))
            .map(|o| Outcome {
                accepted: o.accepted,
                meeting: kzsigner::hex(&o.ack.doc_id),
                signature_id: o.signature_id,
            })
            .map_err(|e| {
                if e.server().is_some() {
                    SignError::NoAnswer
                } else {
                    SignError::Failed {
                        detail: e.to_string(),
                    }
                }
            })
    }
}

#[uniffi::export]
impl Guest {
    pub fn visit(&self) -> Visit {
        self.visit.clone()
    }

    /// The document before signing (optional): with the signer's box, without their
    /// signature. Its hash is worked out again here; when it is not what the lawyer asked to
    /// sign, signing is refused.
    pub fn read(&self) -> Result<Reading, MeetError> {
        let mut s = self.signer.lock().unwrap();
        let c = s.read(self.env(), None).map_err(lost)?;
        let mut signers: Vec<SignedBy> = c
            .earlier
            .signers
            .iter()
            .map(crate::sign::signed_by)
            .collect();
        signers.sort_by_key(|s| s.signed_ms.unwrap_or(i64::MAX));
        Ok(Reading {
            pdf: c.pdf,
            signers,
            matches: c.matches,
        })
    }

    /// Says no and leaves.
    /// Doesn't wait: the connection is cut first, which ends a [`Vault::sign_visit`] or
    /// [`Guest::read`] still waiting on the lawyer's phone.
    pub fn cancel(&self) {
        if let Ok(mut s) = self.signer.try_lock() {
            s.cancel();
        }
        self.cut.cut();
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        self.cut.cut();
    }
}

fn aware_of(e: &Engagement) -> Option<Aware> {
    e.aware().map(|id| Aware {
        id: id.to_string(),
        passphrase: e.aware_passphrase(),
    })
}

/// The ways to reach the phone that showed `qr`.
#[uniffi::export]
pub fn ways(qr: String) -> Result<Ways, MeetError> {
    let e = Engagement::parse(&qr).map_err(|_| MeetError::NotAnInvitation)?;
    Ok(Ways {
        tcp: e.has_tcp(),
        aware: aware_of(&e),
        ble: e.ble().map(|u| uuid_text(&u)),
    })
}

/// Connects to the lawyer's phone that showed `qr` over the network: the first of its
/// addresses that answers. Nothing is sent yet. Blocks (up to some seconds an address).
#[uniffi::export]
pub fn dial(qr: String) -> Result<Arc<Connection>, MeetError> {
    let e = Engagement::parse(&qr).map_err(|_| MeetError::NotAnInvitation)?;
    let s = session::dial(&e).map_err(|_| MeetError::Unreachable)?;
    Ok(Connection::new(Box::new(s), None))
}

/// A connection between the two phones, before the session: given once to
/// [`Vault::visit`] or [`Meeting::arrive`].
#[derive(uniffi::Object)]
pub struct Connection {
    conn: Mutex<Option<Box<dyn Conn>>>,
    cut: Cutter,
    feed: Option<Feed>,
}

impl Connection {
    fn new(conn: Box<dyn Conn>, feed: Option<Feed>) -> Arc<Connection> {
        Arc::new(Connection {
            cut: conn.cutter(),
            conn: Mutex::new(Some(conn)),
            feed,
        })
    }

    fn take(&self) -> Option<Box<dyn Conn>> {
        self.conn.lock().unwrap().take()
    }
}

#[uniffi::export]
impl Connection {
    /// A connected TCP socket the app made (over Wi-Fi Aware): its file descriptor, which
    /// this now owns and closes. Android only (an error elsewhere).
    #[uniffi::constructor]
    pub fn from_fd(fd: i32) -> Result<Arc<Connection>, MeetError> {
        #[cfg(unix)]
        {
            use std::os::fd::FromRawFd;
            // SAFETY: the app hands over a connected socket it detached and no longer uses
            let s = unsafe { std::net::TcpStream::from_raw_fd(fd) };
            s.set_nodelay(true).ok();
            Ok(Connection::new(Box::new(s), None))
        }
        #[cfg(not(unix))]
        {
            let _ = fd;
            Err(MeetError::Failed {
                detail: "sockets by file descriptor are Android's".into(),
            })
        }
    }

    /// Bytes received so far, over Bluetooth (for progress); None over the network.
    pub fn received_bytes(&self) -> Option<u64> {
        self.feed.as_ref().map(Feed::received_bytes)
    }

    /// Cuts it, whoever has it now.
    pub fn cut(&self) {
        self.cut.cut();
        drop(self.take());
    }
}

/// Sends a Bluetooth link's packets: the app's GATT client or server.
#[uniffi::export(with_foreign)]
pub trait Radio: Send + Sync {
    /// Sends one packet (a write to Client2Server, or a Server2Client notification) and
    /// waits until the radio took it; false when the connection is gone.
    fn send(&self, packet: Vec<u8>) -> bool;
    /// Ends the connection.
    fn disconnect(&self);
}

struct RadioOf(Arc<dyn Radio>);

impl link::Radio for RadioOf {
    fn send(&self, packet: &[u8]) -> bool {
        self.0.send(packet.to_vec())
    }
    fn close(&self) {
        self.0.disconnect()
    }
}

/// One Bluetooth connection, as ISO/IEC 18013-5 runs it (see `kzsigner::inperson::link`):
/// the app passes on the packets that arrive, and gives [`RadioLink::connection`] to
/// [`Vault::visit`] or [`Meeting::arrive`].
#[derive(uniffi::Object)]
pub struct RadioLink {
    feed: Feed,
    connection: Arc<Connection>,
}

#[uniffi::export]
impl RadioLink {
    /// Over `radio`, in packets of up to `packet` bytes (the MTU less 3).
    #[uniffi::constructor]
    pub fn new(radio: Arc<dyn Radio>, packet: u32) -> Arc<RadioLink> {
        let (l, feed) = Link::new(Arc::new(RadioOf(radio)), packet as usize);
        Arc::new(RadioLink {
            connection: Connection::new(Box::new(l), Some(feed.clone())),
            feed,
        })
    }

    /// A packet came (a Client2Server write, or a Server2Client notification).
    pub fn received(&self, packet: Vec<u8>) {
        self.feed.received(&packet)
    }

    /// The other phone disconnected.
    pub fn closed(&self) {
        self.feed.closed()
    }

    pub fn connection(&self) -> Arc<Connection> {
        self.connection.clone()
    }
}

impl Guest {
    fn env(&self) -> &Env {
        self.relayed.as_ref().unwrap_or(self.nca.engine.env())
    }
}

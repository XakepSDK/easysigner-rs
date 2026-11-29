//! My documents (docs/documents.md): every document signed with one of the saved keys, kept on
//! the device as its newest copy.
//!
//! A file is a newer copy of a kept one when it holds every signature the kept one has, and
//! more; signatures are told apart by their value's hash
//! (`kzsigner::report::SignerReport::signature_id`), so PDF, .cms and XML work alike. In
//! person, the meeting's id ties the copies together, before the signer has a file.
//!
//! Folder layout: for each document, `ID.doc` (the file; none while a signer waits for the
//! final copy) and `ID.meta`, a few lines of text with what the list shows, so listing does
//! not check every file. Each is written to a temporary name, then renamed.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use kzsigner::Engine;

use crate::sign::{SignedBy, signed_by};
use crate::{Vault, now};

/// Where a kept document stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DocStatus {
    /// Signed outside a meeting: who signed is all the app knows.
    Signed,
    /// The lawyer's meeting is open.
    InPerson,
    /// The lawyer accepted this signer's signature; the final copy hasn't come yet (no file).
    Waiting,
    /// The meeting finished (lawyer), or its final copy came (signer).
    Everyone,
}

/// One kept document, as the list shows it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SavedDoc {
    pub id: String,
    /// The file's name (a waiting row: the name the final copy will have).
    pub name: String,
    pub status: DocStatus,
    /// Who signed it, oldest first (a waiting row: none yet).
    pub signers: Vec<SignedBy>,
    /// When the owner signed it (the earliest of their signatures; milliseconds since 1970,
    /// UTC).
    pub my_signed_ms: Option<i64>,
    /// When this copy was kept.
    pub updated_ms: i64,
    /// A waiting row: the lawyer whose QR code gives the final copy.
    pub lawyer: Option<String>,
    /// The file is here (not for a waiting row).
    pub has_file: bool,
}

/// What [`DocStore::keep`] did with a file.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Kept {
    /// None of its signatures was made with a saved key.
    NotMine,
    /// A new row.
    Added { id: String },
    /// It replaced the kept copy, which had fewer signatures.
    Newer { id: String },
    /// The kept copy has every signature this one has.
    AlreadyKept { id: String },
    /// It could not be written (a full disk): nothing changed.
    Failed,
}

/// The kept documents, in a folder of the app's own.
#[derive(uniffi::Object)]
pub struct DocStore {
    pub(crate) dir: PathBuf,
    /// One change at a time (two threads keeping the same file make one row).
    lock: Mutex<()>,
}

/// What a `.meta` file holds.
#[derive(Debug, Clone, PartialEq)]
struct Meta {
    name: String,
    status: DocStatus,
    meeting: Option<String>,
    lawyer: Option<String>,
    mine_ms: Option<i64>,
    updated_ms: i64,
    sigs: BTreeSet<String>,
    signers: Vec<SignedBy>,
}

/// A file's signatures, read offline.
struct Found {
    sigs: BTreeSet<String>,
    signers: Vec<SignedBy>,
    mine_ms: Option<i64>,
    mine: bool,
}

#[uniffi::export]
impl DocStore {
    /// The documents kept in folder `dir` (made when the first one is kept).
    #[uniffi::constructor]
    pub fn new(dir: String) -> Arc<DocStore> {
        Arc::new(DocStore {
            dir: PathBuf::from(dir),
            lock: Mutex::new(()),
        })
    }

    /// The kept documents, the most recently kept first.
    pub fn list(&self) -> Vec<SavedDoc> {
        let _g = self.guard();
        self.sweep();
        let mut v: Vec<SavedDoc> = self
            .entries()
            .into_iter()
            .map(|(id, m)| self.saved(id, m))
            .collect();
        v.sort_by(|a, b| b.updated_ms.cmp(&a.updated_ms).then(a.id.cmp(&b.id)));
        v
    }

    /// The kept file of row `id`; None when there is none (a waiting row, or removed).
    pub fn file(&self, id: String) -> Option<Vec<u8>> {
        if !valid_id(&id) {
            return None;
        }
        fs::read(self.doc_path(&id)).ok()
    }

    /// Removes row `id` and its file. Nothing happens when there is none.
    pub fn remove(&self, id: String) {
        if !valid_id(&id) {
            return;
        }
        let _g = self.guard();
        let _ = fs::remove_file(self.meta_path(&id));
        let _ = fs::remove_file(self.doc_path(&id));
    }

    /// Keeps `bytes`, a file named `name` (signed here, opened or checked), when one of its
    /// signatures was made with a key in `vault`: as a new row, or in place of a kept copy
    /// that has fewer signatures. Offline: only signatures whose value checks against what
    /// they sign count (whether NCA vouches for the signer is the Check screen's job), so a
    /// changed file never replaces a good copy.
    pub fn keep(&self, vault: Arc<Vault>, name: String, bytes: Vec<u8>) -> Kept {
        let found = read(&vault, &bytes);
        if !found.mine {
            return Kept::NotMine;
        }
        let _g = self.guard();
        self.put(&name, &bytes, found, None, None)
    }

    /// Keeps a meeting's PDF: on the lawyer's phone as the meeting goes (`finished` once it
    /// did), and on a signer's as the final copy. `meeting`: its id
    /// ([`crate::Meeting::id`], [`crate::Outcome::meeting`]).
    pub fn keep_meeting(
        &self,
        vault: Arc<Vault>,
        meeting: String,
        name: String,
        bytes: Vec<u8>,
        finished: bool,
    ) -> Kept {
        let found = read(&vault, &bytes);
        if !found.mine {
            return Kept::NotMine;
        }
        let status = if finished {
            DocStatus::Everyone
        } else {
            DocStatus::InPerson
        };
        let _g = self.guard();
        self.put(&name, &bytes, found, Some(&meeting), Some(status))
    }

    /// The meeting `meeting` ended before everyone signed (the lawyer left it): its row is
    /// an ordinary signed document from now on. None: every meeting (none is open when the
    /// app starts).
    pub fn meeting_closed(&self, meeting: Option<String>) {
        let _g = self.guard();
        for (id, mut m) in self.entries() {
            let this = meeting.is_none() || m.meeting == meeting;
            if this && m.status == DocStatus::InPerson {
                m.status = DocStatus::Signed;
                let _ = self.write_meta(&id, &m);
            }
        }
    }

    /// The lawyer accepted the owner's signature `signature_id` in meeting `meeting`, on the
    /// document `title` (the final copy's name, as the lawyer's app gives it): a row waiting
    /// for the final copy, until [`DocStore::keep_meeting`] or [`DocStore::keep`] brings it.
    /// Returns its id.
    pub fn wait_for(
        &self,
        meeting: String,
        signature_id: String,
        name: String,
        lawyer: String,
    ) -> String {
        let _g = self.guard();
        if let Some((id, _)) = self
            .entries()
            .into_iter()
            .find(|(_, m)| m.meeting.as_deref() == Some(&meeting))
        {
            return id;
        }
        let t = now();
        let m = Meta {
            name,
            status: DocStatus::Waiting,
            meeting: Some(meeting),
            lawyer: Some(lawyer),
            mine_ms: Some(t),
            updated_ms: t,
            sigs: [signature_id]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect(),
            signers: vec![],
        };
        let id = new_id();
        // nothing to do about a full disk here: the row is simply not there
        let _ = self.write_meta(&id, &m);
        id
    }
}

impl DocStore {
    fn guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn doc_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.doc"))
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.meta"))
    }

    /// Removes what a write cut short left: temporary files, and files no row points to.
    fn sweep(&self) {
        let Ok(rd) = fs::read_dir(&self.dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let stray = match name.rsplit_once('.') {
                Some((_, ext)) if ext.starts_with("tmp") => true,
                Some((id, "doc")) => valid_id(id) && !self.meta_path(id).exists(),
                _ => false,
            };
            if stray {
                let _ = fs::remove_file(&p);
            }
        }
    }

    /// Every row whose `.meta` reads.
    fn entries(&self) -> Vec<(String, Meta)> {
        let Ok(rd) = fs::read_dir(&self.dir) else {
            return vec![];
        };
        rd.filter_map(|e| {
            let p = e.ok()?.path();
            let id = p.file_name()?.to_str()?.strip_suffix(".meta")?.to_string();
            if !valid_id(&id) {
                return None;
            }
            let m = Meta::parse(&fs::read_to_string(&p).ok()?)?;
            Some((id, m))
        })
        .collect()
    }

    fn saved(&self, id: String, m: Meta) -> SavedDoc {
        let has_file = m.status != DocStatus::Waiting && self.doc_path(&id).exists();
        SavedDoc {
            id,
            name: m.name,
            status: m.status,
            signers: m.signers,
            my_signed_ms: m.mine_ms,
            updated_ms: m.updated_ms,
            lawyer: m.lawyer,
            has_file,
        }
    }

    /// Adds `bytes` as a row, or puts it in place of the copy it is newer than.
    fn put(
        &self,
        name: &str,
        bytes: &[u8],
        f: Found,
        meeting: Option<&str>,
        status: Option<DocStatus>,
    ) -> Kept {
        let entries = self.entries();
        // the same meeting first; then a kept copy whose signatures this one has (the newest
        // such), or one that has all of this one's
        let same = meeting.and_then(|mt| {
            entries
                .iter()
                .find(|(_, m)| m.meeting.as_deref() == Some(mt))
        });
        let older = || {
            entries
                .iter()
                .filter(|(_, m)| !m.sigs.is_empty() && m.sigs.is_subset(&f.sigs))
                .max_by_key(|(_, m)| m.sigs.len())
        };
        let has_all = || {
            entries
                .iter()
                .find(|(_, m)| m.status != DocStatus::Waiting && f.sigs.is_subset(&m.sigs))
        };
        let target = same.or_else(older).or_else(has_all);
        let id = match target {
            None => self.add(name, bytes, f, meeting, status),
            Some((id, old)) => self.replace(id, old, bytes, f, meeting, status, same.is_some()),
        };
        // a copy that has every signature of other rows takes their place too (copies
        // signed apart, then joined)
        if let Kept::Added { id } | Kept::Newer { id } = &id {
            let kept: BTreeSet<String> = self
                .entries()
                .into_iter()
                .find(|(i, _)| i == id)
                .map(|(_, m)| m.sigs)
                .unwrap_or_default();
            for (other, m) in &entries {
                if other != id
                    && m.status != DocStatus::Waiting
                    && m.meeting.is_none()
                    && !m.sigs.is_empty()
                    && m.sigs.is_subset(&kept)
                    && m.sigs.len() < kept.len()
                {
                    let _ = fs::remove_file(self.meta_path(other));
                    let _ = fs::remove_file(self.doc_path(other));
                }
            }
        }
        id
    }

    fn add(
        &self,
        name: &str,
        bytes: &[u8],
        f: Found,
        meeting: Option<&str>,
        status: Option<DocStatus>,
    ) -> Kept {
        let id = new_id();
        let m = Meta {
            name: name.to_string(),
            status: status.unwrap_or(DocStatus::Signed),
            meeting: meeting.map(str::to_string),
            lawyer: None,
            mine_ms: f.mine_ms,
            updated_ms: now(),
            sigs: f.sigs,
            signers: f.signers,
        };
        match self.write(&id, &m, bytes) {
            Ok(()) => Kept::Added { id },
            Err(_) => {
                let _ = fs::remove_file(self.doc_path(&id));
                Kept::Failed
            }
        }
    }

    /// Puts `bytes` in place of row `id` (`old`) when it is newer.
    #[allow(clippy::too_many_arguments)]
    fn replace(
        &self,
        id: &str,
        old: &Meta,
        bytes: &[u8],
        f: Found,
        meeting: Option<&str>,
        status: Option<DocStatus>,
        same_meeting: bool,
    ) -> Kept {
        let id = id.to_string();
        let waiting = old.status == DocStatus::Waiting;
        if !old.sigs.is_subset(&f.sigs) {
            return Kept::AlreadyKept { id };
        }
        let more = old.sigs.len() < f.sigs.len();
        // a meeting's own copy may add no signature and still be newer (its archive
        // timestamp at the end), but a finished meeting never steps back
        let meeting_newer = same_meeting
            && !(old.status == DocStatus::Everyone && status == Some(DocStatus::InPerson))
            && (status != Some(old.status)
                || fs::read(self.doc_path(&id)).ok().as_deref() != Some(bytes));
        if !(more || waiting || meeting_newer) {
            return Kept::AlreadyKept { id };
        }
        let new_status = match (status, old.status) {
            (Some(s), _) => s,
            (None, DocStatus::Waiting) => DocStatus::Signed,
            (None, s) => s,
        };
        let m = Meta {
            // a waiting row's name is the one the lawyer gave; a later copy keeps the name it
            // was first kept under
            name: old.name.clone(),
            // more signatures from elsewhere don't step a finished meeting back either
            status: if old.status == DocStatus::Everyone && new_status == DocStatus::InPerson {
                DocStatus::Everyone
            } else {
                new_status
            },
            meeting: old.meeting.clone().or(meeting.map(str::to_string)),
            lawyer: if waiting { None } else { old.lawyer.clone() },
            mine_ms: f.mine_ms.or(old.mine_ms),
            updated_ms: now(),
            sigs: f.sigs,
            signers: f.signers,
        };
        match self.write(&id, &m, bytes) {
            Ok(()) => Kept::Newer { id },
            Err(_) => Kept::Failed,
        }
    }

    /// The file first, then the row that points to it.
    fn write(&self, id: &str, m: &Meta, bytes: &[u8]) -> io::Result<()> {
        write_new(&self.doc_path(id), bytes)?;
        self.write_meta(id, m)
    }

    fn write_meta(&self, id: &str, m: &Meta) -> io::Result<()> {
        write_new(&self.meta_path(id), m.to_text().as_bytes())
    }
}

/// Writes `path` whole or not at all: a temporary file, then renamed over it.
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(d) = path.parent() {
        fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension(format!("tmp{}", new_id()));
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

/// A random row id: 16 bytes in hex.
fn new_id() -> String {
    let mut b = [0u8; 16];
    // the system's random source; a clock-based id only if it fails
    if kzsigner::random(&mut b).is_err() {
        b[..8].copy_from_slice(&now().to_le_bytes());
    }
    kzsigner::hex(&b)
}

/// An id as [`new_id`] makes them: nothing that could leave the folder.
fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit())
}

/// The signatures in `bytes`, and whether one was made with a key in `vault`.
fn read(vault: &Vault, bytes: &[u8]) -> Found {
    let mut f = Found {
        sigs: BTreeSet::new(),
        signers: vec![],
        mine_ms: None,
        mine: false,
    };
    let Ok(rep) = Engine::new(vec![]).verify(bytes, None, None) else {
        return f;
    };
    let mine: Vec<Vec<u8>> = vault
        .store()
        .keys()
        .iter()
        .map(|e| e.cert().der.clone())
        .collect();
    let mut signers: Vec<SignedBy> = vec![];
    // only signatures that check: a changed file keeps the old signature values
    for s in rep.signers.iter().filter(|s| s.signature_ok) {
        if let Some(id) = &s.signature_id {
            f.sigs.insert(id.clone());
        }
        signers.push(signed_by(s));
        if s.cert_der.as_ref().is_some_and(|d| mine.contains(d)) {
            f.mine = true;
            let at = s.timestamp_time.or(s.signing_time);
            f.mine_ms = match (f.mine_ms, at) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
    }
    signers.sort_by_key(|s| s.signed_ms.unwrap_or(i64::MAX));
    f.signers = signers;
    f
}

const HEADER: &str = "kzsigner document 1";

/// One line's text: no line breaks or tabs (they separate the fields).
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn ms(v: Option<i64>) -> String {
    v.map_or_else(|| "-".into(), |v| v.to_string())
}

fn parse_ms(s: &str) -> Option<i64> {
    s.parse().ok()
}

impl DocStatus {
    fn word(self) -> &'static str {
        match self {
            DocStatus::Signed => "signed",
            DocStatus::InPerson => "in-person",
            DocStatus::Waiting => "waiting",
            DocStatus::Everyone => "everyone",
        }
    }

    fn from_word(w: &str) -> Option<DocStatus> {
        Some(match w {
            "signed" => DocStatus::Signed,
            "in-person" => DocStatus::InPerson,
            "waiting" => DocStatus::Waiting,
            "everyone" => DocStatus::Everyone,
            _ => return None,
        })
    }
}

impl Meta {
    /// `HEADER`, then one `field<TAB>value` line each; `sig` and `signer` repeat.
    fn to_text(&self) -> String {
        let mut o = format!("{HEADER}\n");
        let mut line = |k: &str, v: &str| {
            o.push_str(k);
            o.push('\t');
            o.push_str(v);
            o.push('\n');
        };
        line("name", &clean(&self.name));
        line("status", self.status.word());
        if let Some(m) = &self.meeting {
            line("meeting", &clean(m));
        }
        if let Some(l) = &self.lawyer {
            line("lawyer", &clean(l));
        }
        line("mine", &ms(self.mine_ms));
        line("updated", &self.updated_ms.to_string());
        for s in &self.sigs {
            line("sig", &clean(s));
        }
        for s in &self.signers {
            line(
                "signer",
                &format!(
                    "{}\t{}\t{}",
                    ms(s.signed_ms),
                    clean(&s.name),
                    s.company.as_deref().map(clean).unwrap_or_default()
                ),
            );
        }
        o
    }

    fn parse(text: &str) -> Option<Meta> {
        let mut lines = text.lines();
        if lines.next()? != HEADER {
            return None;
        }
        let mut m = Meta {
            name: String::new(),
            status: DocStatus::Signed,
            meeting: None,
            lawyer: None,
            mine_ms: None,
            updated_ms: 0,
            sigs: BTreeSet::new(),
            signers: vec![],
        };
        let mut has_status = false;
        for l in lines {
            let (k, v) = l.split_once('\t')?;
            match k {
                "name" => m.name = v.to_string(),
                "status" => {
                    m.status = DocStatus::from_word(v)?;
                    has_status = true;
                }
                "meeting" => m.meeting = Some(v.to_string()),
                "lawyer" => m.lawyer = Some(v.to_string()),
                "mine" => m.mine_ms = parse_ms(v),
                "updated" => m.updated_ms = parse_ms(v)?,
                "sig" => {
                    m.sigs.insert(v.to_string());
                }
                "signer" => {
                    let mut p = v.splitn(3, '\t');
                    let at = parse_ms(p.next()?);
                    let name = p.next()?.to_string();
                    let company = p.next().filter(|c| !c.is_empty()).map(str::to_string);
                    m.signers.push(SignedBy {
                        name,
                        company,
                        signed_ms: at,
                    });
                }
                // a field from a later version: skipped
                _ => {}
            }
        }
        (has_status && !m.name.is_empty()).then_some(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_reads_back_what_it_wrote() {
        let m = Meta {
            name: "Договор\tN1\n.pdf".into(),
            status: DocStatus::Waiting,
            meeting: Some("ab".into()),
            lawyer: Some("ИВАНОВ ИВАН".into()),
            mine_ms: Some(5),
            updated_ms: 7,
            sigs: ["a".to_string(), "b".to_string()].into_iter().collect(),
            signers: vec![
                SignedBy {
                    name: "A".into(),
                    company: Some("ТОО Ромашка".into()),
                    signed_ms: Some(1),
                },
                SignedBy {
                    name: "B".into(),
                    company: None,
                    signed_ms: None,
                },
            ],
        };
        let back = Meta::parse(&m.to_text()).unwrap();
        assert_eq!(back.name, "Договор N1 .pdf", "no tabs or line breaks");
        assert_eq!(
            back,
            Meta {
                name: back.name.clone(),
                ..m
            }
        );
    }

    #[test]
    fn a_broken_meta_is_no_row() {
        assert_eq!(Meta::parse(""), None);
        assert_eq!(Meta::parse("something else\nname\tx\nstatus\tsigned"), None);
        assert_eq!(
            Meta::parse(&format!("{HEADER}\nname\tx")),
            None,
            "no status"
        );
        assert_eq!(
            Meta::parse(&format!("{HEADER}\nname\tx\nstatus\tlost")),
            None
        );
        assert!(Meta::parse(&format!("{HEADER}\nname\tx\nstatus\tsigned\nlater\t1")).is_some());
    }

    #[test]
    fn ids_cannot_leave_the_folder() {
        assert!(valid_id(&new_id()));
        assert!(!valid_id("../../../../etc/passwd"));
        assert!(!valid_id(&"g".repeat(32)));
        let l = DocStore::new(
            std::env::temp_dir()
                .join("kzsigner-none")
                .to_string_lossy()
                .into(),
        );
        assert_eq!(l.file("../keys".into()), None);
    }
}

//! The connections a session runs over ([`Conn`]): a TCP socket (the same Wi-Fi, the lawyer's
//! hotspot, or a Wi-Fi Aware link the app opened), or a [`Link`]: a byte stream over a radio
//! that moves small packets, Bluetooth LE as ISO/IEC 18013-5 uses it.
//!
//! 18013-5 over BLE: the lawyer's phone is the GATT server (18013-5's "mdoc peripheral server"
//! mode), advertising the service UUID from the QR code; the signer's phone connects, writes
//! to Client2Server and gets Server2Client notifications. Each packet starts with one byte,
//! 0x01 when more of the message follows and 0x00 on its last packet; the rest is the
//! message's bytes. The app moves the packets ([`Radio`], [`Feed`]); this turns them into the
//! byte stream the session reads and writes.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// A connection between the two phones: a byte stream that can be given a read timeout and
/// cut from another thread.
pub trait Conn: Read + Write + Send {
    /// How long a read may wait; None: no limit.
    fn set_timeout(&self, t: Option<Duration>) -> io::Result<()>;
    /// Cuts the connection from any thread: a read or write waiting on it ends.
    fn cutter(&self) -> Cutter;
    /// Sets the read timeout from any thread, as [`Conn::set_timeout`].
    fn timer(&self) -> Timer;
    /// Holds little of what comes until [`Conn::proven`]: the other phone hasn't shown it
    /// scanned the QR code yet. (A socket's buffer is the system's, and small already.)
    fn guard(&self) {}
    /// The other phone proved it scanned the QR code: what comes may be big now.
    fn proven(&self) {}
}

/// Sets a [`Conn`]'s read timeout from another thread.
#[derive(Clone)]
pub struct Timer(Arc<dyn Fn(Option<Duration>) + Send + Sync>);

impl Timer {
    pub fn new(f: impl Fn(Option<Duration>) + Send + Sync + 'static) -> Timer {
        Timer(Arc::new(f))
    }
    pub fn set(&self, t: Option<Duration>) {
        (self.0)(t)
    }
}

/// Cuts a [`Conn`] from another thread.
#[derive(Clone)]
pub struct Cutter(Arc<dyn Fn() + Send + Sync>);

impl Cutter {
    pub fn new(f: impl Fn() + Send + Sync + 'static) -> Cutter {
        Cutter(Arc::new(f))
    }
    pub fn cut(&self) {
        (self.0)()
    }
}

impl Conn for TcpStream {
    fn set_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(t)
    }
    fn cutter(&self) -> Cutter {
        match self.try_clone() {
            Ok(s) => Cutter::new(move || {
                let _ = s.shutdown(Shutdown::Both);
            }),
            Err(_) => Cutter::new(|| {}),
        }
    }
    fn timer(&self) -> Timer {
        match self.try_clone() {
            Ok(s) => Timer::new(move |t| {
                let _ = s.set_read_timeout(t);
            }),
            Err(_) => Timer::new(|_| {}),
        }
    }
}

impl Conn for Box<dyn Conn> {
    fn set_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        (**self).set_timeout(t)
    }
    fn cutter(&self) -> Cutter {
        (**self).cutter()
    }
    fn timer(&self) -> Timer {
        (**self).timer()
    }
    fn guard(&self) {
        (**self).guard()
    }
    fn proven(&self) {
        (**self).proven()
    }
}

/// Sends a [`Link`]'s packets: the app's side of the radio.
pub trait Radio: Send + Sync {
    /// Sends one packet and waits until the radio took it (the next one is sent after);
    /// false when the connection is gone.
    fn send(&self, packet: &[u8]) -> bool;
    /// Ends the connection.
    fn close(&self);
}

/// The most a [`Link`] holds of what came and wasn't read yet: a whole PDF and some. More
/// than that cuts the link.
const MAX_BUFFERED: usize = 300 * 1024 * 1024;
/// What a [`Conn::guard`]ed link holds: the session's first frames, and some.
const GUARDED: usize = 128 * 1024;
/// The smallest packet: BLE's default (23-byte MTU, 3 of them ATT's).
pub const MIN_PACKET: usize = 20;
/// The largest packet BLE carries (512 bytes of attribute value).
pub const MAX_PACKET: usize = 512;

struct Inbox {
    bytes: VecDeque<u8>,
    closed: bool,
    timeout: Option<Duration>,
    /// Bytes received in all, for the app's progress.
    total: u64,
    /// The most it holds unread.
    cap: usize,
}

impl Default for Inbox {
    fn default() -> Inbox {
        Inbox {
            bytes: VecDeque::new(),
            closed: false,
            timeout: None,
            total: 0,
            cap: MAX_BUFFERED,
        }
    }
}

#[derive(Default)]
struct Shared {
    inbox: Mutex<Inbox>,
    cv: Condvar,
}

impl Shared {
    fn close(&self) {
        self.inbox.lock().unwrap().closed = true;
        self.cv.notify_all();
    }
}

/// A byte stream over a packet radio (see the module's notes). The app gives what arrives to
/// its [`Feed`].
pub struct Link {
    shared: Arc<Shared>,
    radio: Arc<dyn Radio>,
    /// Bytes of a message per packet (the packet less its first byte).
    payload: usize,
    out: Vec<u8>,
}

/// Where the app puts a [`Link`]'s packets as they arrive.
#[derive(Clone)]
pub struct Feed(Arc<Shared>);

impl Link {
    /// A link that sends over `radio`, in packets of at most `packet` bytes (what the
    /// connection's MTU allows, less ATT's 3 bytes).
    pub fn new(radio: Arc<dyn Radio>, packet: usize) -> (Link, Feed) {
        let shared = Arc::new(Shared::default());
        let packet = packet.clamp(MIN_PACKET, MAX_PACKET);
        (
            Link {
                shared: shared.clone(),
                radio,
                payload: packet - 1,
                out: Vec::new(),
            },
            Feed(shared),
        )
    }
}

impl Feed {
    /// A packet came (its first byte says whether more of the message follows). A packet
    /// without one, or more than the link may hold, cuts the link.
    pub fn received(&self, packet: &[u8]) {
        let mut b = self.0.inbox.lock().unwrap();
        if b.closed {
            return;
        }
        match packet.first() {
            Some(0 | 1) if b.bytes.len() + packet.len() <= b.cap => {
                b.bytes.extend(&packet[1..]);
                b.total += packet.len() as u64 - 1;
            }
            _ => b.closed = true,
        }
        drop(b);
        self.0.cv.notify_all();
    }

    /// The connection is gone: what came is still read, then reads fail.
    pub fn closed(&self) {
        self.0.close()
    }

    /// Bytes received so far.
    pub fn received_bytes(&self) -> u64 {
        self.0.inbox.lock().unwrap().total
    }
}

impl Read for Link {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut b = self.shared.inbox.lock().unwrap();
        let deadline = b.timeout.map(|t| Instant::now() + t);
        while b.bytes.is_empty() && !b.closed {
            b = match deadline {
                None => self.shared.cv.wait(b).unwrap(),
                Some(d) => {
                    let now = Instant::now();
                    if now >= d {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    self.shared.cv.wait_timeout(b, d - now).unwrap().0
                }
            };
        }
        if b.bytes.is_empty() {
            // closed, and all of it read
            return Ok(0);
        }
        let n = buf.len().min(b.bytes.len());
        for (d, s) in buf.iter_mut().zip(b.bytes.drain(..n)) {
            *d = s;
        }
        Ok(n)
    }
}

impl Write for Link {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.shared.inbox.lock().unwrap().closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }

    /// Sends what was written as one message: its packets, the last one marked.
    fn flush(&mut self) -> io::Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        let out = std::mem::take(&mut self.out);
        let mut chunks = out.chunks(self.payload).peekable();
        let mut packet = Vec::with_capacity(self.payload + 1);
        while let Some(c) = chunks.next() {
            if self.shared.inbox.lock().unwrap().closed {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            packet.clear();
            packet.push(if chunks.peek().is_some() { 1 } else { 0 });
            packet.extend_from_slice(c);
            if !self.radio.send(&packet) {
                self.shared.close();
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
        Ok(())
    }
}

impl Conn for Link {
    fn set_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.shared.inbox.lock().unwrap().timeout = t;
        Ok(())
    }
    fn cutter(&self) -> Cutter {
        let shared = self.shared.clone();
        let radio = self.radio.clone();
        Cutter::new(move || {
            shared.close();
            radio.close();
        })
    }
    fn guard(&self) {
        self.shared.inbox.lock().unwrap().cap = GUARDED;
    }
    fn proven(&self) {
        self.shared.inbox.lock().unwrap().cap = MAX_BUFFERED;
    }
    fn timer(&self) -> Timer {
        let shared = self.shared.clone();
        Timer::new(move |t| {
            shared.inbox.lock().unwrap().timeout = t;
            shared.cv.notify_all();
        })
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.shared.close();
        self.radio.close();
    }
}

/// Two [`Link`]s joined in memory, as two phones over Bluetooth would be, with `packet`-byte
/// packets: for tests.
pub fn radio_pair(packet: usize) -> (Link, Link) {
    struct Air {
        to: Mutex<Option<Feed>>,
        sent: Mutex<u64>,
    }
    impl Radio for Air {
        fn send(&self, p: &[u8]) -> bool {
            assert!(p.len() <= MAX_PACKET);
            *self.sent.lock().unwrap() += 1;
            match &*self.to.lock().unwrap() {
                Some(f) if !f.0.inbox.lock().unwrap().closed => {
                    f.received(p);
                    true
                }
                _ => false,
            }
        }
        fn close(&self) {
            if let Some(f) = self.to.lock().unwrap().take() {
                f.closed();
            }
        }
    }
    let a_air = Arc::new(Air {
        to: Mutex::new(None),
        sent: Mutex::new(0),
    });
    let b_air = Arc::new(Air {
        to: Mutex::new(None),
        sent: Mutex::new(0),
    });
    let (a, a_feed) = Link::new(a_air.clone(), packet);
    let (b, b_feed) = Link::new(b_air.clone(), packet);
    *a_air.to.lock().unwrap() = Some(b_feed);
    *b_air.to.lock().unwrap() = Some(a_feed);
    (a, b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_go_in_marked_packets_and_come_back_whole() {
        struct Tape(Mutex<Vec<Vec<u8>>>);
        impl Radio for Tape {
            fn send(&self, p: &[u8]) -> bool {
                self.0.lock().unwrap().push(p.to_vec());
                true
            }
            fn close(&self) {}
        }
        let tape = Arc::new(Tape(Mutex::new(Vec::new())));
        let (mut l, _) = Link::new(tape.clone(), 5);
        // below BLE's smallest packet: 20 bytes it is
        assert_eq!(l.payload, 19);
        let msg: Vec<u8> = (0..50).collect();
        l.write_all(&msg).unwrap();
        assert!(
            tape.0.lock().unwrap().is_empty(),
            "nothing goes before the flush"
        );
        l.flush().unwrap();
        let packets = tape.0.lock().unwrap().clone();
        assert_eq!(packets.len(), 3);
        assert_eq!(packets[0][0], 1);
        assert_eq!(packets[1][0], 1);
        assert_eq!(packets[2][0], 0);
        assert!(packets.iter().all(|p| p.len() <= 20));

        let (mut r, feed) = Link::new(tape.clone(), 20);
        for p in &packets {
            feed.received(p);
        }
        let mut got = vec![0; 50];
        r.read_exact(&mut got).unwrap();
        assert_eq!(got, msg);
        assert_eq!(feed.received_bytes(), 50);
    }

    #[test]
    fn a_read_waits_times_out_and_ends_when_closed() {
        let (mut a, mut b) = radio_pair(MAX_PACKET);
        a.set_timeout(Some(Duration::from_millis(50))).unwrap();
        let mut one = [0u8; 1];
        assert_eq!(
            a.read(&mut one).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        b.write_all(b"x").unwrap();
        b.flush().unwrap();
        assert_eq!(a.read(&mut one).unwrap(), 1);

        // cut from another thread while a read waits
        a.set_timeout(None).unwrap();
        let cut = a.cutter();
        let t = std::thread::spawn(move || a.read(&mut [0u8; 1]).unwrap());
        std::thread::sleep(Duration::from_millis(50));
        cut.cut();
        assert_eq!(t.join().unwrap(), 0);
        // and the other end sees it gone
        assert!(b.write_all(b"y").and_then(|_| b.flush()).is_err());
    }

    #[test]
    fn a_packet_without_its_mark_cuts_the_link() {
        let (mut a, feed) = Link::new(
            {
                struct Nothing;
                impl Radio for Nothing {
                    fn send(&self, _: &[u8]) -> bool {
                        true
                    }
                    fn close(&self) {}
                }
                Arc::new(Nothing)
            },
            MAX_PACKET,
        );
        feed.received(&[0, 7]);
        feed.received(&[9, 9, 9]);
        feed.received(&[0, 8]);
        let mut b = Vec::new();
        a.read_to_end(&mut b).unwrap();
        assert_eq!(b, [7]);
    }

    #[test]
    fn a_guarded_link_holds_little_until_proven() {
        let (a, b) = radio_pair(MAX_PACKET);
        let (mut a, mut b) = (a, b);
        a.guard();
        b.write_all(&vec![1; GUARDED - 1000]).unwrap();
        b.flush().unwrap();
        a.proven();
        b.write_all(&vec![2; GUARDED]).unwrap();
        b.flush().unwrap();
        let mut got = vec![0; 2 * GUARDED - 1000];
        a.read_exact(&mut got).unwrap();

        let (mut a, mut b) = radio_pair(MAX_PACKET);
        a.guard();
        b.write_all(&vec![1; GUARDED + 1000]).unwrap();
        assert!(b.flush().is_err(), "cut once it held too much");
        let mut rest = Vec::new();
        a.read_to_end(&mut rest).unwrap();
        assert!(rest.len() <= GUARDED);
    }
}

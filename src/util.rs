use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, TrySendError};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// A URL-safe random token of `bytes` random bytes (32 bytes gives 43 characters).
pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("the OS random source failed");
    URL_SAFE_NO_PAD.encode(buf)
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Stack-allocated 64-byte lowercase hex SHA-256 digest.
pub struct Sha256Hex([u8; 64]);

impl Sha256Hex {
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("ASCII hex digest is valid UTF-8")
    }
}

impl std::ops::Deref for Sha256Hex {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for Sha256Hex {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// Computes lowercase hex SHA-256 into a fixed stack buffer with zero heap allocations.
pub fn sha256_hex_buf(s: &str) -> Sha256Hex {
    let digest = Sha256::digest(s.as_bytes());
    let mut out = [0u8; 64];
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX_LOWER[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
    }
    Sha256Hex(out)
}

/// Hex SHA-256: the form tokens are stored in, so the store file never holds a usable token.
pub fn sha256_hex(s: &str) -> String {
    sha256_hex_buf(s).as_str().to_owned()
}

/// RFC 7636 S256 code challenge of `verifier`.
pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// `^[A-Za-z0-9._~-]{43,128}$` (RFC 7636 verifier; an S256 challenge is 43 characters of the same set).
pub fn valid_pkce_value(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A value safe to print in one log line: printable ASCII only, at most `max` characters.
pub fn loggable(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

const LOG_CHANNEL_CAPACITY: usize = 1024;
const LOG_BATCH_LIMIT: usize = 64;

enum LogMsg {
    Line(String),
    Flush(mpsc::SyncSender<()>),
}

struct Logger {
    tx: mpsc::SyncSender<LogMsg>,
    dropped: Arc<AtomicU64>,
}

impl Logger {
    fn with_writer<W: Write + Send + 'static>(writer: W, capacity: usize) -> Self {
        let (tx, rx) = mpsc::sync_channel(capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let dropped_writer = Arc::clone(&dropped);
        if std::thread::Builder::new()
            .name("stderr-logger".into())
            .spawn(move || run_log_writer(rx, dropped_writer, writer))
            .is_err()
        {
            // Thread spawn failed; `rx` is dropped so `try_send` becomes a non-blocking no-op.
        }
        Self { tx, dropped }
    }

    fn log(&self, line: String) {
        if let Err(TrySendError::Full(_)) = self.tx.try_send(LogMsg::Line(line)) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        let mut msg = LogMsg::Flush(ack_tx);
        loop {
            match self.tx.try_send(msg) {
                Ok(()) => break,
                Err(TrySendError::Disconnected(_)) => return true,
                Err(TrySendError::Full(returned)) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return false;
                    }
                    msg = returned;
                    std::thread::sleep(remaining.min(Duration::from_millis(5)));
                }
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        match ack_rx.recv_timeout(remaining) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => true,
            Err(RecvTimeoutError::Timeout) => false,
        }
    }
}

fn run_log_writer<W: Write>(rx: mpsc::Receiver<LogMsg>, dropped: Arc<AtomicU64>, writer: W) {
    let mut writer = BufWriter::new(writer);
    while let Ok(first) = rx.recv() {
        let mut flush_acks = Vec::new();
        let mut stop_batch = false;
        if !handle_log_msg(&mut writer, first, &mut flush_acks, &mut stop_batch) {
            break;
        }
        let mut count = 1usize;
        let mut broken = false;
        while !stop_batch && count < LOG_BATCH_LIMIT {
            match rx.try_recv() {
                Ok(msg) => {
                    count += 1;
                    if !handle_log_msg(&mut writer, msg, &mut flush_acks, &mut stop_batch) {
                        broken = true;
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        if broken {
            break;
        }
        let lost = dropped.swap(0, Ordering::AcqRel);
        if lost > 0 {
            let plural = if lost == 1 { "" } else { "s" };
            if writeln!(
                writer,
                "mcp-gateway: dropped {lost} log line{plural} due to stderr backpressure"
            )
            .is_err()
            {
                break;
            }
        }
        if writer.flush().is_err() {
            break;
        }
        for ack in flush_acks {
            let _ = ack.try_send(());
        }
    }
}

fn handle_log_msg<W: Write>(
    writer: &mut BufWriter<W>,
    msg: LogMsg,
    flush_acks: &mut Vec<mpsc::SyncSender<()>>,
    stop_batch: &mut bool,
) -> bool {
    match msg {
        LogMsg::Line(line) => {
            writer.write_all(line.as_bytes()).is_ok() && writer.write_all(b"\n").is_ok()
        }
        LogMsg::Flush(ack) => {
            flush_acks.push(ack);
            *stop_batch = true;
            true
        }
    }
}

static LOGGER: OnceLock<Logger> = OnceLock::new();

/// Starts the background stderr logging thread if it has not been started yet.
pub fn init_logger() {
    let _ = LOGGER.get_or_init(|| Logger::with_writer(std::io::stderr(), LOG_CHANNEL_CAPACITY));
}

/// Queues one line for asynchronous stderr output without blocking the caller.
pub fn log_line(line: impl Into<String>) {
    let logger =
        LOGGER.get_or_init(|| Logger::with_writer(std::io::stderr(), LOG_CHANNEL_CAPACITY));
    logger.log(line.into());
}

/// Drains queued log lines up to `timeout` without hanging if stderr is wedged.
pub fn flush_logger(timeout: Duration) -> bool {
    match LOGGER.get() {
        Some(logger) => logger.flush(timeout),
        None => true,
    }
}

/// A fresh empty directory for one test.
#[cfg(test)]
pub fn temp_dir() -> String {
    let dir = std::env::temp_dir().join(format!("mcp-gateway-test-{}", random_token(8)));
    std::fs::create_dir_all(&dir).unwrap();
    dir.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_matches_rfc7636_example() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn tokens_are_random_and_valid_verifiers() {
        let (a, b) = (random_token(32), random_token(32));
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
        assert!(valid_pkce_value(&a));
    }

    #[test]
    fn helpers() {
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "abcd"));
        assert_eq!(loggable("a\nb\u{7f}c", 10), "a?b?c");
        assert_eq!(loggable("abcdef", 3), "abc");
        assert_eq!(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex("héllo 🦀"),
            "a0b678a5713fed2dee7c25ac8488f61bbc6661747620e406a30a211d9cb3b1e8"
        );
        for input in ["", "abc", "héllo 🦀"] {
            assert_eq!(sha256_hex_buf(input).as_str(), sha256_hex(input));
        }
        assert!(!valid_pkce_value("short"));
    }

    #[derive(Default)]
    struct GateState {
        blocked: bool,
        in_write: bool,
        fail_writes: bool,
    }

    #[derive(Clone)]
    struct MockWriter {
        buf: Arc<std::sync::Mutex<Vec<u8>>>,
        gate: Arc<(std::sync::Mutex<GateState>, std::sync::Condvar)>,
    }

    impl MockWriter {
        fn new(blocked: bool) -> Self {
            Self {
                buf: Arc::new(std::sync::Mutex::new(Vec::new())),
                gate: Arc::new((
                    std::sync::Mutex::new(GateState {
                        blocked,
                        in_write: false,
                        fail_writes: false,
                    }),
                    std::sync::Condvar::new(),
                )),
            }
        }

        fn wait_until_blocked_in_write(&self) {
            let (lock, cv) = &*self.gate;
            let mut state = lock.lock().unwrap();
            while !state.in_write {
                state = cv.wait(state).unwrap();
            }
        }

        fn unblock(&self) {
            let (lock, cv) = &*self.gate;
            let mut state = lock.lock().unwrap();
            state.blocked = false;
            cv.notify_all();
        }

        fn set_fail_writes(&self) {
            let (lock, cv) = &*self.gate;
            let mut state = lock.lock().unwrap();
            state.fail_writes = true;
            state.blocked = false;
            cv.notify_all();
        }

        fn output(&self) -> String {
            String::from_utf8(self.buf.lock().unwrap().clone()).unwrap()
        }
    }

    impl Write for MockWriter {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            let (lock, cv) = &*self.gate;
            let mut state = lock.lock().unwrap();
            if state.blocked {
                state.in_write = true;
                cv.notify_all();
                while state.blocked {
                    state = cv.wait(state).unwrap();
                }
                state.in_write = false;
            }
            if state.fail_writes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken pipe",
                ));
            }
            drop(state);
            self.buf.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            let (lock, _) = &*self.gate;
            if lock.lock().unwrap().fail_writes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken pipe",
                ));
            }
            Ok(())
        }
    }

    #[test]
    fn logger_preserves_order_and_flushes() {
        let writer = MockWriter::new(false);
        let logger = Logger::with_writer(writer.clone(), 16);
        for i in 0..5 {
            logger.log(format!("line-{i}"));
        }
        assert!(logger.flush(Duration::from_secs(1)));
        assert_eq!(writer.output(), "line-0\nline-1\nline-2\nline-3\nline-4\n");
    }

    #[test]
    fn logger_drops_without_blocking_and_reports_count_after_unblock() {
        let writer = MockWriter::new(true);
        let logger = Logger::with_writer(writer.clone(), 2);

        // First line triggers a flush on the mock writer and blocks inside write().
        logger.log("first".into());
        writer.wait_until_blocked_in_write();

        // Fill the 2-slot channel and overflow it by 3 lines; callers must not block.
        let started = Instant::now();
        logger.log("queued-1".into());
        logger.log("queued-2".into());
        logger.log("dropped-1".into());
        logger.log("dropped-2".into());
        logger.log("dropped-3".into());
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "log() must not block when the channel is full"
        );

        writer.unblock();
        assert!(logger.flush(Duration::from_secs(1)));

        let output = writer.output();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(
            lines,
            vec![
                "first",
                "queued-1",
                "queued-2",
                "mcp-gateway: dropped 3 log lines due to stderr backpressure",
            ]
        );
    }

    #[test]
    fn logger_flush_respects_timeout_when_writer_is_wedged() {
        let writer = MockWriter::new(true);
        let logger = Logger::with_writer(writer.clone(), 1);

        logger.log("wedged".into());
        writer.wait_until_blocked_in_write();
        // Fill the channel so flush() must also handle a full channel without blocking forever.
        logger.log("fills-channel".into());

        let started = Instant::now();
        let flushed = logger.flush(Duration::from_millis(60));
        let elapsed = started.elapsed();

        // Unblock so the background writer thread exits cleanly when `logger` drops.
        writer.unblock();
        assert!(!flushed, "flush should time out on a wedged writer");
        assert!(
            elapsed >= Duration::from_millis(50) && elapsed < Duration::from_millis(500),
            "flush should return promptly near timeout, took {elapsed:?}"
        );
    }

    #[test]
    fn logger_exits_cleanly_on_broken_pipe() {
        let writer = MockWriter::new(false);
        writer.set_fail_writes();
        let logger = Logger::with_writer(writer, 4);

        logger.log("triggers-broken-pipe".into());
        // Wait for the writer thread to observe the broken pipe and exit cleanly.
        assert!(logger.flush(Duration::from_secs(1)));
        // Subsequent log calls and flushes are non-blocking no-ops and do not panic.
        logger.log("after-broken-pipe".into());
        assert!(logger.flush(Duration::from_millis(100)));
    }
}

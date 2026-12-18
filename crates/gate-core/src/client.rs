//! A blocking client for gated's socket, used by `gatectl` and (roadmap 2.5)
//! the app.
//!
//! A background thread reads everything the server sends: replies are routed
//! to the request waiting for them, snapshots go to a callback. Requests can
//! therefore be made from any thread while snapshots stream in.

use crate::model::Snapshot;
use crate::protocol::{read_frame, write_frame, ClientMsg, Command, Outcome, ReplyData, ServerMsg, PROTOCOL_VERSION};
use std::collections::HashMap;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
const LOST: &str = "lost the connection to the Gate service";

type Pending = Arc<Mutex<HashMap<u64, mpsc::Sender<Outcome>>>>;

pub struct Client {
    writer: Mutex<UnixStream>,
    next_id: AtomicU64,
    pending: Pending,
    /// Set when the client is dropped: closing then is its owner's doing,
    /// not news, so `on_close` doesn't run.
    dropped: Arc<AtomicBool>,
    /// The server's name and version, from the handshake.
    pub server: String,
}

impl Client {
    /// Connects and does the handshake. `on_snapshot` runs on the reader thread
    /// for every pushed snapshot (after [`Client::subscribe`]); `on_close` runs
    /// once when the connection ends, for any reason but the client being
    /// dropped.
    pub fn connect(
        path: &Path,
        name: &str,
        on_snapshot: impl Fn(Snapshot) + Send + 'static,
        on_close: impl FnOnce() + Send + 'static,
    ) -> io::Result<Client> {
        let mut stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let server = handshake(&mut stream, name, user_locale())?;
        stream.set_read_timeout(None)?;

        let pending: Pending = Arc::default();
        let mut reader = stream.try_clone()?;
        let waiting = Arc::clone(&pending);
        let dropped = Arc::new(AtomicBool::new(false));
        let was_dropped = Arc::clone(&dropped);
        thread::spawn(move || {
            while let Ok(Some(msg)) = read_frame::<ServerMsg>(&mut reader) {
                match msg {
                    ServerMsg::Reply { id, outcome } => {
                        if let Some(tx) = waiting.lock().unwrap_or_else(|e| e.into_inner()).remove(&id) {
                            let _ = tx.send(outcome);
                        }
                    }
                    ServerMsg::Snapshot { snapshot } => on_snapshot(*snapshot),
                    ServerMsg::Welcome { .. } | ServerMsg::Refused { .. } => {}
                }
            }
            // Dropping the senders wakes every waiting request with an error.
            waiting.lock().unwrap_or_else(|e| e.into_inner()).clear();
            if !was_dropped.load(Ordering::SeqCst) {
                on_close();
            }
        });

        Ok(Client { writer: Mutex::new(stream), next_id: AtomicU64::new(1), pending, dropped, server })
    }

    fn send(&self, msg: &ClientMsg) -> io::Result<()> {
        write_frame(&mut *self.writer.lock().unwrap_or_else(|e| e.into_inner()), msg)
    }

    /// Starts the snapshot stream.
    pub fn subscribe(&self) -> io::Result<()> {
        self.send(&ClientMsg::Subscribe)
    }

    /// Sends a command and waits for its reply. Connection problems come back
    /// as an error message, like a refused command.
    pub fn request(&self, command: Command) -> Result<ReplyData, String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).insert(id, tx);
        if self.send(&ClientMsg::Request { id, command }).is_err() {
            self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
            return Err(LOST.into());
        }
        match rx.recv_timeout(REPLY_TIMEOUT) {
            Ok(outcome) => outcome.into_result(),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
                Err("the Gate service didn't answer in time".into())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(LOST.into()),
        }
    }

    /// Closes the connection; `on_close` runs on the reader thread.
    pub fn close(&self) {
        let _ = self.writer.lock().unwrap_or_else(|e| e.into_inner()).shutdown(std::net::Shutdown::Both);
    }
}

/// Dropping a client closes its connection: otherwise the reader thread's
/// copy of the socket keeps it open, holding one of the few connections
/// gated allows each user (8.4).
impl Drop for Client {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
        self.close();
    }
}

/// The socket path: `$GATE_SOCKET` if set (dev), else the system path.
pub fn socket_path() -> std::path::PathBuf {
    std::env::var_os("GATE_SOCKET").map(Into::into).unwrap_or_else(|| crate::protocol::SOCKET_PATH.into())
}

/// This process's locale for messages, as the C library picks it:
/// `LC_ALL`, then `LC_MESSAGES`, then `LANG`.
pub fn user_locale() -> Option<String> {
    ["LC_ALL", "LC_MESSAGES", "LANG"].iter().find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
}

/// Says hello and reads the answer: the server's name, or why not.
///
/// gated refuses a connection over its limits as it accepts it, without
/// reading the hello, so its close can beat our write (broken pipe); its
/// refusal is still waiting to be read, and says more than EPIPE does.
fn handshake(stream: &mut UnixStream, name: &str, locale: Option<String>) -> io::Result<String> {
    let sent = write_frame(stream, &ClientMsg::Hello { protocol: PROTOCOL_VERSION, client: name.into(), locale });
    let reply = read_frame::<ServerMsg>(stream);
    if let Ok(Some(ServerMsg::Refused { reason })) = reply {
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, reason));
    }
    sent?;
    match reply? {
        Some(ServerMsg::Welcome { server, .. }) => Ok(server),
        Some(other) => Err(io::Error::new(io::ErrorKind::InvalidData, format!("unexpected {other:?}"))),
        None => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the Gate service closed the connection")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The race CI hit (2026-12-18), made certain: gated has sent its
    /// refusal and closed before our hello is written. The refusal's
    /// reason comes back, not "broken pipe".
    #[test]
    fn a_refusal_that_beats_the_hello_is_still_read() {
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        write_frame(&mut theirs, &ServerMsg::Refused { reason: "too many connections from you".into() }).unwrap();
        drop(theirs);
        let e = handshake(&mut ours, "t", None).unwrap_err();
        assert_eq!((e.kind(), e.to_string()), (io::ErrorKind::ConnectionRefused, "too many connections from you".into()));
    }

    #[test]
    fn a_closed_connection_without_an_answer_says_so() {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        drop(theirs);
        assert!(handshake(&mut ours, "t", None).is_err());
    }
}

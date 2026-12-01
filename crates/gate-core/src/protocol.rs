//! The protocol between the app (client) and `gated` (server), over a Unix
//! socket (decision 11).
//!
//! **Framing:** each message is a 4-byte big-endian length, then that many bytes
//! of JSON. Frames over [`MAX_FRAME`] are refused before anything is allocated:
//! any local user may connect, so gated must never trust a claimed length.
//!
//! **Conversation:**
//! 1. Client sends [`ClientMsg::Hello`]; server answers [`ServerMsg::Welcome`],
//!    or [`ServerMsg::Refused`] and closes.
//! 2. Client sends [`ClientMsg::Request`]s, each with its own id; the server
//!    answers each with a [`ServerMsg::Reply`] carrying the same id.
//! 3. After [`ClientMsg::Subscribe`], the server also pushes
//!    [`ServerMsg::Snapshot`] after every change and once per second.
//!
//! Card positions are not part of the protocol: they are per-user view state
//! that the app saves itself (decision 5).

use crate::model::*;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{self, Read, Write};

/// Bumped on any incompatible change. The app and gated ship together, so for
/// now both sides must match exactly.
pub const PROTOCOL_VERSION: u32 = 2;

/// Largest frame either side accepts. A snapshot is a few tens of KB.
pub const MAX_FRAME: u32 = 1 << 20;

/// Where gated listens in production. Dev builds may override it.
pub const SOCKET_PATH: &str = "/run/gate/gated.sock";

// ---- Messages ----------------------------------------------------------------

/// A config file the user picked, as sent to gated. It holds a private key:
/// its `Debug` shows only the file name and size, so a logged command
/// can't leak it.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ImportedConfig {
    /// The file's name (shown on the route card), not a path gated opens.
    pub file_name: String,
    pub text: String,
}

impl std::fmt::Debug for ImportedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ImportedConfig({:?}, {} bytes)", self.file_name, self.text.len())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ClientMsg {
    Hello {
        protocol: u32,
        client: String,
        /// The user's locale (`LANG`-style), for app names (decision 15).
        /// Optional, so older clients still connect.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        locale: Option<String>,
    },
    Request { id: u64, command: Command },
    /// Start receiving snapshots.
    Subscribe,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ServerMsg {
    Welcome { protocol: u32, server: String },
    /// The connection is refused; the server closes it after sending this.
    Refused { reason: String },
    Reply { id: u64, outcome: Outcome },
    Snapshot { snapshot: Box<Snapshot> },
}

/// One change (or query) the UI can ask for. Mirrors the app's Tauri commands,
/// minus the layout ones.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "cmd", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Command {
    GetSnapshot,
    SetOn { on: bool },
    SetPolicy { policy: Policy },
    /// The welcome card was skipped or finished (decision 18); `false`
    /// shows it again at the next start.
    SetWelcomed { welcomed: bool },

    Connect { id: String },
    Disconnect { id: String },
    SetConnectMode { id: String, mode: ConnectMode },
    SetDns { id: String, mode: DnsMode, server: Option<String> },
    SetLan { id: String, lan: LanMode },
    /// WireGuard and Proton routes carry the imported `.conf` (5.1),
    /// OpenVPN routes their `.ovpn` (7.2): its contents, never a path
    /// (decision 11).
    AddRoute {
        kind: RouteType,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        config: Option<ImportedConfig>,
    },
    /// An OpenVPN route's username and password (7.2). Kept by gated,
    /// never sent back; `Debug` hides the password.
    SetCredentials { id: String, credentials: crate::state::Credentials },
    DeleteRoute { id: String },
    RenameRoute { id: String, name: String },
    SetFallback { id: String, fallback: String },

    /// `route_id`: a route id, `""` for No route, `None` to reset to the app's group.
    MoveApp { app_id: String, route_id: Option<String> },
    SetLocked { app_id: String, locked: bool },

    AddGroup { name: String },
    DeleteGroup { id: String },
    RenameGroup { id: String, name: String },
    SetGroupRoute { id: String, route_id: String },
    SetGroupApps { id: String, app_ids: Vec<String> },
    MoveGroup { id: String, index: usize },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum Outcome {
    Ok { data: ReplyData },
    /// The command was refused; `message` is shown to the user as is.
    Err { message: String },
}

impl Outcome {
    pub fn from_result(r: Result<ReplyData, String>) -> Self {
        match r {
            Ok(data) => Outcome::Ok { data },
            Err(message) => Outcome::Err { message },
        }
    }

    pub fn into_result(self) -> Result<ReplyData, String> {
        match self {
            Outcome::Ok { data } => Ok(data),
            Outcome::Err { message } => Err(message),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
pub enum ReplyData {
    None,
    /// The id of a route or group that was just created.
    Id(String),
    Snapshot(Box<Snapshot>),
}

// ---- Handshake ---------------------------------------------------------------

/// The server's answer to a client's first message.
pub fn answer_hello(first: &ClientMsg) -> ServerMsg {
    match first {
        ClientMsg::Hello { protocol, .. } if *protocol == PROTOCOL_VERSION => ServerMsg::Welcome {
            protocol: PROTOCOL_VERSION,
            server: format!("gated {}", env!("CARGO_PKG_VERSION")),
        },
        ClientMsg::Hello { protocol, .. } => ServerMsg::Refused {
            reason: format!(
                "the Gate app speaks protocol {protocol} but the Gate service speaks {PROTOCOL_VERSION}; \
                 update both to the same version"
            ),
        },
        _ => ServerMsg::Refused { reason: "expected hello first".into() },
    }
}

// ---- Framing -----------------------------------------------------------------

/// Writes one message as a length-prefixed JSON frame.
pub fn write_frame<T: Serialize>(w: &mut impl Write, msg: &T) -> io::Result<()> {
    let body = serde_json::to_vec(msg).map_err(io::Error::other)?;
    let len = u32::try_from(body.len())
        .ok()
        .filter(|&n| n <= MAX_FRAME)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "message too large"))?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(&body)?;
    w.flush()
}

/// Reads one frame. `Ok(None)` means the peer closed the connection cleanly
/// between frames; closing mid-frame is an error.
pub fn read_frame<T: DeserializeOwned>(r: &mut impl Read) -> io::Result<Option<T>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len);
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("frame of {len} bytes is over the limit")));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body)?;
    serde_json::from_slice(&body).map(Some).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn round_trip<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(msg: T) {
        let mut buf = Vec::new();
        write_frame(&mut buf, &msg).unwrap();
        let back: T = read_frame(&mut Cursor::new(buf)).unwrap().unwrap();
        assert_eq!(back, msg);
    }

    fn every_command() -> Vec<Command> {
        use Command::*;
        let id = || "r1".to_string();
        vec![
            GetSnapshot,
            SetOn { on: false },
            SetPolicy { policy: Policy::Direct },
            SetWelcomed { welcomed: true },
            Connect { id: id() },
            Disconnect { id: id() },
            SetConnectMode { id: id(), mode: ConnectMode::Manual },
            SetDns { id: id(), mode: DnsMode::Custom, server: Some("9.9.9.9".into()) },
            SetDns { id: id(), mode: DnsMode::Tunnel, server: None },
            SetLan { id: id(), lan: LanMode::Block },
            AddRoute { kind: RouteType::Wg, name: "Home".into(), config: None },
            AddRoute { kind: RouteType::Proton, name: String::new(), config: Some(ImportedConfig { file_name: "ch-12.conf".into(), text: "[Interface]\n".into() }) },
            DeleteRoute { id: id() },
            RenameRoute { id: id(), name: "Work".into() },
            SetFallback { id: id(), fallback: String::new() },
            MoveApp { app_id: "a1".into(), route_id: Some("r2".into()) },
            MoveApp { app_id: "a1".into(), route_id: Some(String::new()) },
            MoveApp { app_id: "a1".into(), route_id: None },
            SetLocked { app_id: "a1".into(), locked: true },
            AddGroup { name: "Downloads".into() },
            DeleteGroup { id: "g1".into() },
            RenameGroup { id: "g1".into(), name: "DL".into() },
            SetGroupRoute { id: "g1".into(), route_id: id() },
            SetGroupApps { id: "g1".into(), app_ids: vec!["cli:curl".into()] },
            MoveGroup { id: "g1".into(), index: 2 },
        ]
    }

    #[test]
    fn every_command_round_trips() {
        for (i, command) in every_command().into_iter().enumerate() {
            round_trip(ClientMsg::Request { id: i as u64, command });
        }
        round_trip(ClientMsg::Hello { protocol: PROTOCOL_VERSION, client: "gate-app".into(), locale: Some("sv_SE.UTF-8".into()) });
        round_trip(ClientMsg::Subscribe);
    }

    #[test]
    fn server_messages_round_trip() {
        let mut snap = crate::sample::sample_engine().snapshot(1_700_000_000);
        // Engine-only bookkeeping isn't sent (`#[serde(skip)]`); clear it so the
        // comparison is about what crosses the wire.
        for r in &mut snap.routes {
            r.attempts = 0;
            r.idle_since = None;
        }
        round_trip(ServerMsg::Snapshot { snapshot: Box::new(snap.clone()) });
        round_trip(ServerMsg::Reply { id: 7, outcome: Outcome::Ok { data: ReplyData::None } });
        round_trip(ServerMsg::Reply { id: 8, outcome: Outcome::Ok { data: ReplyData::Id("r-new1".into()) } });
        round_trip(ServerMsg::Reply { id: 9, outcome: Outcome::Ok { data: ReplyData::Snapshot(Box::new(snap)) } });
        round_trip(ServerMsg::Reply { id: 10, outcome: Outcome::Err { message: "no route r9".into() } });
        round_trip(ServerMsg::Refused { reason: "x".into() });
    }

    #[test]
    fn imported_configs_dont_show_in_debug_output() {
        let cmd = Command::AddRoute { kind: RouteType::Wg, name: "x".into(), config: Some(ImportedConfig { file_name: "a.conf".into(), text: "PrivateKey = SECRET".into() }) };
        let dbg = format!("{cmd:?}");
        assert!(!dbg.contains("SECRET") && dbg.contains("\"a.conf\", 19 bytes"), "{dbg}");
        let cmd = Command::SetCredentials { id: "r1".into(), credentials: crate::state::Credentials { username: "me".into(), password: "HUNTER2".into() } };
        let dbg = format!("{cmd:?}");
        assert!(!dbg.contains("HUNTER2") && dbg.contains("\"me\""), "{dbg}");
        assert_eq!(
            serde_json::to_string(&cmd).unwrap(),
            r#"{"cmd":"setCredentials","id":"r1","credentials":{"username":"me","password":"HUNTER2"}}"#
        );
        // Older clients' AddRoute (no config) still parses.
        let old: Command = serde_json::from_str(r#"{"cmd":"addRoute","kind":"wg","name":"Home"}"#).unwrap();
        assert_eq!(old, Command::AddRoute { kind: RouteType::Wg, name: "Home".into(), config: None });
    }

    #[test]
    fn wire_format_is_camel_case_and_tagged() {
        // Pinned so a rename in Rust can't silently change what's on the wire.
        let msg = ClientMsg::Request {
            id: 1,
            command: Command::MoveApp { app_id: "a1".into(), route_id: None },
        };
        assert_eq!(
            serde_json::to_string(&msg).unwrap(),
            r#"{"type":"request","id":1,"command":{"cmd":"moveApp","appId":"a1","routeId":null}}"#
        );
        let reply = ServerMsg::Reply { id: 2, outcome: Outcome::Ok { data: ReplyData::Id("g1".into()) } };
        assert_eq!(
            serde_json::to_string(&reply).unwrap(),
            r#"{"type":"reply","id":2,"outcome":{"status":"ok","data":{"kind":"id","value":"g1"}}}"#
        );
    }

    #[test]
    fn handshake_checks_the_version() {
        let ok = answer_hello(&ClientMsg::Hello { protocol: PROTOCOL_VERSION, client: "t".into(), locale: None });
        assert!(matches!(ok, ServerMsg::Welcome { protocol: PROTOCOL_VERSION, .. }));
        let old = answer_hello(&ClientMsg::Hello { protocol: 0, client: "t".into(), locale: None });
        assert!(matches!(old, ServerMsg::Refused { reason } if reason.contains("protocol 0")));
        assert!(matches!(answer_hello(&ClientMsg::Subscribe), ServerMsg::Refused { .. }));
    }

    #[test]
    fn oversized_frame_is_refused_without_allocating() {
        // Claims 4 GB; must fail on the header alone.
        let mut r = Cursor::new(u32::MAX.to_be_bytes().to_vec());
        let err = read_frame::<ClientMsg>(&mut r).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn clean_close_vs_truncated_frame() {
        assert!(read_frame::<ClientMsg>(&mut Cursor::new(Vec::new())).unwrap().is_none());
        let mut buf = Vec::new();
        write_frame(&mut buf, &ClientMsg::Subscribe).unwrap();
        buf.truncate(buf.len() - 2);
        assert_eq!(read_frame::<ClientMsg>(&mut Cursor::new(buf)).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        let mut buf = 5u32.to_be_bytes().to_vec();
        buf.extend_from_slice(b"{nope");
        assert_eq!(read_frame::<ClientMsg>(&mut Cursor::new(buf)).unwrap_err().kind(), io::ErrorKind::InvalidData);
        let mut buf = Vec::new();
        write_frame(&mut buf, &serde_json::json!({"type": "request", "id": 1, "command": {"cmd": "formatDisk"}})).unwrap();
        assert!(read_frame::<ClientMsg>(&mut Cursor::new(buf)).is_err(), "unknown commands are rejected");
    }

    #[test]
    fn several_frames_in_one_stream() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &ClientMsg::Subscribe).unwrap();
        write_frame(&mut buf, &ClientMsg::Request { id: 1, command: Command::GetSnapshot }).unwrap();
        let mut r = Cursor::new(buf);
        assert_eq!(read_frame::<ClientMsg>(&mut r).unwrap(), Some(ClientMsg::Subscribe));
        assert!(matches!(read_frame::<ClientMsg>(&mut r).unwrap(), Some(ClientMsg::Request { id: 1, .. })));
        assert_eq!(read_frame::<ClientMsg>(&mut r).unwrap(), None);
    }
}

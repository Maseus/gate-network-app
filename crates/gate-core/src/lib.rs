//! Gate's core: the data model, the routing rules (engine), the seam to the OS
//! (driver) and sample data. No Tauri and no OS access, so the app and `gated`
//! share it.

pub mod b64;
pub mod client;
pub mod desktop;
pub mod driver;
pub mod engine;
pub mod icons;
pub mod model;
pub mod ovpnconf;
pub mod protocol;
pub mod sample;
pub mod service;
pub mod state;
pub mod sysdns;
pub mod units;
pub mod wgconf;

use std::time::{SystemTime, UNIX_EPOCH};

/// Current time in Unix seconds.
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

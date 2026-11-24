//! gated: Gate's privileged helper (decision 2). It will own the nftables
//! ruleset, the routing tables and the tunnels, and serve the UI over a Unix
//! socket (decision 11). For now it only proves the workspace builds; it starts
//! serving in roadmap step 2.4.

fn main() {
    let engine = gate_core::sample::sample_engine();
    println!(
        "gated {}: skeleton only ({} routes, {} apps in the sample). Serving starts in roadmap step 2.4.",
        env!("CARGO_PKG_VERSION"),
        engine.routes.len(),
        engine.apps.len(),
    );
}

//! Operating mode and kernel forwarding control.

use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Mode {
    /// Observe only, never transmit.
    Passive,
    /// ARP-poison targets so their traffic flows through us.
    Spoof,
    /// Assume a pre-configured bridge; we are already inline.
    Bridge,
}

pub fn enable_forwarding() -> anyhow::Result<()> {
    let out = std::process::Command::new("sysctl")
        .args(["-w", "net.inet.ip.forwarding=1"])
        .output()?;
    if !out.status.success() {
        anyhow::bail!("sysctl failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(())
}

pub fn disable_forwarding() {
    let _ = std::process::Command::new("sysctl")
        .args(["-w", "net.inet.ip.forwarding=0"])
        .output();
}

pub fn parse_ip(s: &str) -> anyhow::Result<Ipv4Addr> {
    s.parse::<Ipv4Addr>()
        .map_err(|_| anyhow::anyhow!("not a valid IPv4 address: {}", s))
}
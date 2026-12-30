//! Active attack modules.
//!
//! All of them work by injecting a competing packet that wins the race against
//! the legitimate answer. Nothing is edited in flight, so the kernel keeps
//! forwarding normally underneath.

pub mod dns_spoof;
pub mod http_forge;
pub mod llmnr;
pub mod rst_kill;

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

use dashmap::DashMap;

use crate::net::raw::Injector;
use crate::types::{DecodedPacket, FlowKey};

/// Remembers server initial sequence numbers so forged responses line up.
#[derive(Default)]
pub struct IsnTracker {
    map: DashMap<String, u32>,
}

impl IsnTracker {
    fn key(flow: &FlowKey) -> String {
        format!("{}:{}>{}:{}", flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port)
    }

    /// Called for every packet: records server ISNs from SYN-ACKs.
    pub fn observe(&self, p: &DecodedPacket) {
        let flow = match &p.flow_key {
            Some(f) => f,
            None => return,
        };
        if p.get_field("tcp.flags").map(|f| f.contains("SYN") && f.contains("ACK")).unwrap_or(false) {
            if let Some(seq) = p.get_field("tcp.seq").and_then(|s| s.parse::<u32>().ok()) {
                self.map.insert(Self::key(flow), seq.wrapping_add(1));
            }
        }
    }

    pub fn server_next(&self, flow: &FlowKey) -> Option<u32> {
        // Try the reverse direction key: we want server -> client.
        let reverse = FlowKey {
            src_ip: flow.dst_ip,
            dst_ip: flow.src_ip,
            src_port: flow.dst_port,
            dst_port: flow.src_port,
            protocol: flow.protocol,
        };
        self.map.get(&Self::key(&reverse)).map(|v| *v)
    }
}

pub struct AttackSet {
    pub enabled: bool,
    pub dns: Option<dns_spoof::DnsSpoofer>,
    pub llmnr: Option<llmnr::LlmnrPoisoner>,
    pub rst: Option<rst_kill::RstKiller>,
    pub http: Option<http_forge::HttpForger>,
    pub isn: IsnTracker,
    pub hit_count: Arc<std::sync::atomic::AtomicU64>,
}

impl AttackSet {
    pub fn new() -> Self {
        Self {
            enabled: false,
            dns: None,
            llmnr: None,
            rst: None,
            http: None,
            isn: IsnTracker::default(),
            hit_count: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    pub fn hits(&self) -> u64 {
        self.hit_count.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn bump(&self) {
        self.hit_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Feed every decoded packet through the armed attacks.
    pub fn on_packet(&mut self, p: &DecodedPacket, injector: &Injector) {
        if !self.enabled {
            return;
        }

        self.isn.observe(p);

        if let Some(ref mut d) = self.dns {
            if d.on_packet(p, injector) {
                self.bump();
            }
        }
        
        if let Some(ref mut l) = self.llmnr {
            if l.on_packet(p, injector) {
                self.bump();
            }
        }
        
        if let Some(ref mut r) = self.rst {
            if r.on_packet(p, injector) {
                self.bump();
            }
        }
        
        if let Some(ref mut h) = self.http {
            if h.on_packet(p, injector, &self.isn) {
                self.bump();
            }
        }
    }
}


impl Default for AttackSet {
    fn default() -> Self {
        Self::new()
    }
}

/// MAC lookup with a small cache so we are not shelling out per packet.
pub struct MacCache {
    inner: HashMap<Ipv4Addr, [u8; 6]>,
}

impl MacCache {
    pub fn new() -> Self {
        Self { inner: HashMap::new() }
    }

    pub fn get(&mut self, ip: Ipv4Addr) -> Option<[u8; 6]> {
        if let Some(m) = self.inner.get(&ip) {
            return Some(*m);
        }
        let mac = crate::net::raw::resolve_mac(ip)?;
        self.inner.insert(ip, mac);
        Some(mac)
    }
}

impl Default for MacCache {
    fn default() -> Self {
        Self::new()
    }
}
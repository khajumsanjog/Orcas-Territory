//! DeepHat — raw frame construction and transmission.
//!
//! Bypasses the kernel stack entirely: we build Ethernet/IP/TCP/UDP bytes with
//! correct checksums and hand them straight to libpcap. Whatever is in the
//! payload goes on the wire verbatim.

use std::net::Ipv4Addr;
use std::sync::Mutex;

pub type MacAddr = [u8; 6];

pub const BROADCAST_MAC: MacAddr = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff];

pub struct Injector {
    handle: Mutex<pcap::Capture<pcap::Active>>,
    pub our_mac: MacAddr,
    pub iface: String,
}

impl Injector {
    pub fn open(iface: &str) -> anyhow::Result<Self> {
        let our_mac = local_mac(iface)?;
        let cap = pcap::Capture::from_device(iface)?
            .promisc(true)
            .immediate_mode(true)
            .snaplen(65535)
            .timeout(100)
            .open()?;
        Ok(Self {
            handle: Mutex::new(cap),
            our_mac,
            iface: iface.to_string(),
        })
    }

    pub fn send(&self, frame: &[u8]) -> anyhow::Result<()> {
        let mut h = self.handle.lock().unwrap();
        h.sendpacket(frame)?;
        Ok(())
    }

    // ── Builders ─────────────────────────────────────────────────────────

    fn eth_header(dst: MacAddr, src: MacAddr, ethertype: u16) -> Vec<u8> {
        let mut v = Vec::with_capacity(14);
        v.extend_from_slice(&dst);
        v.extend_from_slice(&src);
        v.extend_from_slice(&ethertype.to_be_bytes());
        v
    }

    /// Transmit a raw IPv4 datagram inside an Ethernet frame.
    pub fn send_ip(
        &self,
        dst_mac: MacAddr,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        proto: u8,
        ttl: u8,
        payload: &[u8],
    ) -> anyhow::Result<()> {
        let total_len = 20 + payload.len();

        let mut ip = Vec::with_capacity(total_len);
        ip.push(0x45);
        ip.push(0x00);
        ip.extend_from_slice(&(total_len as u16).to_be_bytes());
        ip.extend_from_slice(&[0x00, 0x01]); // ID
        ip.extend_from_slice(&[0x40, 0x00]); // DF
        ip.push(ttl);
        ip.push(proto);
        ip.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
        ip.extend_from_slice(&src_ip.octets());
        ip.extend_from_slice(&dst_ip.octets());

        let csum = checksum(&ip);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());
        ip.extend_from_slice(payload);

        let mut frame = Self::eth_header(dst_mac, self.our_mac, 0x0800);
        frame.extend_from_slice(&ip);
        self.send(&frame)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send_tcp(
        &self,
        dst_mac: MacAddr,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> anyhow::Result<()> {
        let mut tcp = Vec::with_capacity(20 + payload.len());
        tcp.extend_from_slice(&src_port.to_be_bytes());
        tcp.extend_from_slice(&dst_port.to_be_bytes());
        tcp.extend_from_slice(&seq.to_be_bytes());
        tcp.extend_from_slice(&ack.to_be_bytes());
        tcp.push(0x50); // data offset 5
        tcp.push(flags);
        tcp.extend_from_slice(&0xFFFFu16.to_be_bytes()); // window
        tcp.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
        tcp.extend_from_slice(&[0x00, 0x00]); // urgent ptr
        tcp.extend_from_slice(payload);

        let csum = l4_checksum(src_ip, dst_ip, 6, &tcp);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());

        self.send_ip(dst_mac, src_ip, dst_ip, 6, 64, &tcp)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send_udp(
        &self,
        dst_mac: MacAddr,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> anyhow::Result<()> {
        let mut udp = Vec::with_capacity(8 + payload.len());
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0x00, 0x00]);
        udp.extend_from_slice(payload);

        let csum = l4_checksum(src_ip, dst_ip, 17, &udp);
        udp[6..8].copy_from_slice(&csum.to_be_bytes());

        self.send_ip(dst_mac, src_ip, dst_ip, 17, 64, &udp)
    }

    pub fn send_arp_reply(
        &self,
        dst_mac: MacAddr,
        dst_ip: Ipv4Addr,
        claimed_ip: Ipv4Addr,
    ) -> anyhow::Result<()> {
        let mut arp = Vec::with_capacity(28);
        arp.extend_from_slice(&[0x00, 0x01]); // ethernet
        arp.extend_from_slice(&[0x08, 0x00]); // IPv4
        arp.push(6);
        arp.push(4);
        arp.extend_from_slice(&[0x00, 0x02]); // reply
        arp.extend_from_slice(&self.our_mac);
        arp.extend_from_slice(&claimed_ip.octets());
        arp.extend_from_slice(&dst_mac);
        arp.extend_from_slice(&dst_ip.octets());

        let mut frame = Self::eth_header(dst_mac, self.our_mac, 0x0806);
        frame.extend_from_slice(&arp);
        self.send(&frame)
    }
}

// ─── Checksums ───────────────────────────────────────────────────────────────

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn l4_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(proto);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

// ─── Interface helpers ───────────────────────────────────────────────────────

pub fn local_mac(iface: &str) -> anyhow::Result<MacAddr> {
    let out = std::process::Command::new("ifconfig").arg(iface).output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("ether ") {
            if let Some(mac) = parse_mac(rest.split_whitespace().next().unwrap_or("")) {
                return Ok(mac);
            }
        }
    }
    anyhow::bail!("could not read MAC for interface {}", iface)
}

pub fn parse_mac(s: &str) -> Option<MacAddr> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

/// Look a MAC up in the system ARP cache.
pub fn resolve_mac(ip: Ipv4Addr) -> Option<MacAddr> {
    let out = std::process::Command::new("arp").arg("-an").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let needle = format!("({})", ip);
    for line in text.lines() {
        if line.contains(&needle) {
            if let Some(at) = line.find(" at ") {
                let rest = &line[at + 4..];
                if let Some(mac) = parse_mac(rest.split_whitespace().next().unwrap_or("")) {
                    return Some(mac);
                }
            }
        }
    }
    None
}
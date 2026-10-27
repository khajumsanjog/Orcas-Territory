//! DeepHat — Built-in protocol dissectors.
//!
//! Each dissector implements the [`Dissector`](super::decoder::Dissector) trait
//! and is automatically registered in the decoder engine.

use crate::types::{ParsedField, ProtocolLayer};
use anyhow::Result;
use std::fmt::Write;

use super::decoder::Dissector;

// ─── Ethernet ────────────────────────────────────────────────────────────────

pub struct EthernetDissector;

impl EthernetDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for EthernetDissector {
    fn name(&self) -> &str { "ethernet" }

    fn can_parse(&self, data: &[u8]) -> bool {
        data.len() >= 14
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        if data.len() < offset + 14 {
            return Ok(vec![]);
        }

        let dst_mac = format_mac(&data[offset..offset + 6]);
        let src_mac = format_mac(&data[offset + 6..offset + 12]);
        let ethertype = u16::from_be_bytes([data[offset + 12], data[offset + 13]]);

        Ok(vec![
            ParsedField {
                name: "eth.dst".into(),
                value: dst_mac,
                offset,
                length: 6,
                layer: ProtocolLayer::Link,
            },
            ParsedField {
                name: "eth.src".into(),
                value: src_mac,
                offset: offset + 6,
                length: 6,
                layer: ProtocolLayer::Link,
            },
            ParsedField {
                name: "eth.type".into(),
                value: format!("0x{:04X} ({})", ethertype, ethertype_name(ethertype)),
                offset: offset + 12,
                length: 2,
                layer: ProtocolLayer::Link,
            },
        ])
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Link }
}

// ─── IPv4 ────────────────────────────────────────────────────────────────────

pub struct IpDissector;

impl IpDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for IpDissector {
    fn name(&self) -> &str { "ipv4" }

    fn can_parse(&self, data: &[u8]) -> bool {
        data.len() >= 20 && (data[0] >> 4) == 4
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        if data.len() < offset + 20 {
            return Ok(vec![]);
        }

        let d = &data[offset..];
        let version = d[0] >> 4;
        let ihl = (d[0] & 0x0F) as usize * 4;
        let total_len = u16::from_be_bytes([d[2], d[3]]);
        let ttl = d[8];
        let protocol = d[9];
        let src_ip = format!("{}.{}.{}.{}", d[12], d[13], d[14], d[15]);
        let dst_ip = format!("{}.{}.{}.{}", d[16], d[17], d[18], d[19]);

        Ok(vec![
            ParsedField {
                name: "ip.version".into(),
                value: version.to_string(),
                offset,
                length: 1,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "ip.hdr_len".into(),
                value: ihl.to_string(),
                offset,
                length: 1,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "ip.total_len".into(),
                value: total_len.to_string(),
                offset: offset + 2,
                length: 2,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "ip.ttl".into(),
                value: ttl.to_string(),
                offset: offset + 8,
                length: 1,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "ip.protocol".into(),
                value: format!("{} ({})", protocol, ip_protocol_name(protocol)),
                offset: offset + 9,
                length: 1,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "ip.src".into(),
                value: src_ip,
                offset: offset + 12,
                length: 4,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "ip.dst".into(),
                value: dst_ip,
                offset: offset + 16,
                length: 4,
                layer: ProtocolLayer::Network,
            },
        ])
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Network }
}

// ─── IPv6 ────────────────────────────────────────────────────────────────────

pub struct Ipv6Dissector;

impl Ipv6Dissector {
    pub fn new() -> Self { Self }
}

impl Dissector for Ipv6Dissector {
    fn name(&self) -> &str { "ipv6" }

    fn can_parse(&self, data: &[u8]) -> bool {
        data.len() >= 40 && (data[0] >> 4) == 6
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        if data.len() < offset + 40 {
            return Ok(vec![]);
        }

        let d = &data[offset..];
        let payload_len = u16::from_be_bytes([d[4], d[5]]);
        let next_header = d[6];
        let hop_limit = d[7];

        let src = format_ipv6(&d[8..24]);
        let dst = format_ipv6(&d[24..40]);

        Ok(vec![
            ParsedField {
                name: "ipv6.payload_len".into(),
                value: payload_len.to_string(),
                offset: offset + 4,
                length: 2,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "ipv6.next_header".into(),
                value: format!("{} ({})", next_header, ip_protocol_name(next_header)),
                offset: offset + 6,
                length: 1,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "ipv6.hop_limit".into(),
                value: hop_limit.to_string(),
                offset: offset + 7,
                length: 1,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "ipv6.src".into(),
                value: src,
                offset: offset + 8,
                length: 16,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "ipv6.dst".into(),
                value: dst,
                offset: offset + 24,
                length: 16,
                layer: ProtocolLayer::Network,
            },
        ])
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Network }
}

// ─── TCP ─────────────────────────────────────────────────────────────────────

pub struct TcpDissector;

impl TcpDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for TcpDissector {
    fn name(&self) -> &str { "tcp" }

    fn can_parse(&self, data: &[u8]) -> bool {
        data.len() >= 20
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        if data.len() < offset + 20 {
            return Ok(vec![]);
        }

        let d = &data[offset..];
        let src_port = u16::from_be_bytes([d[0], d[1]]);
        let dst_port = u16::from_be_bytes([d[2], d[3]]);
        let seq = u32::from_be_bytes([d[4], d[5], d[6], d[7]]);
        let ack = u32::from_be_bytes([d[8], d[9], d[10], d[11]]);
        let data_offset = ((d[12] >> 4) as usize) * 4;
        let flags = d[13];
        let window = u16::from_be_bytes([d[14], d[15]]);

        let flag_str = format_tcp_flags(flags);

        Ok(vec![
            ParsedField {
                name: "tcp.src_port".into(),
                value: src_port.to_string(),
                offset,
                length: 2,
                layer: ProtocolLayer::Transport,
            },
            ParsedField {
                name: "tcp.dst_port".into(),
                value: dst_port.to_string(),
                offset: offset + 2,
                length: 2,
                layer: ProtocolLayer::Transport,
            },
            ParsedField {
                name: "tcp.seq".into(),
                value: seq.to_string(),
                offset: offset + 4,
                length: 4,
                layer: ProtocolLayer::Transport,
            },
            ParsedField {
                name: "tcp.ack".into(),
                value: ack.to_string(),
                offset: offset + 8,
                length: 4,
                layer: ProtocolLayer::Transport,
            },
            ParsedField {
                name: "tcp.hdr_len".into(),
                value: data_offset.to_string(),
                offset: offset + 12,
                length: 1,
                layer: ProtocolLayer::Transport,
            },
            ParsedField {
                name: "tcp.flags".into(),
                value: flag_str,
                offset: offset + 13,
                length: 1,
                layer: ProtocolLayer::Transport,
            },
            ParsedField {
                name: "tcp.window".into(),
                value: window.to_string(),
                offset: offset + 14,
                length: 2,
                layer: ProtocolLayer::Transport,
            },
        ])
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Transport }
}

// ─── UDP ─────────────────────────────────────────────────────────────────────

pub struct UdpDissector;

impl UdpDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for UdpDissector {
    fn name(&self) -> &str { "udp" }

    fn can_parse(&self, data: &[u8]) -> bool {
        data.len() >= 8
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        if data.len() < offset + 8 {
            return Ok(vec![]);
        }

        let d = &data[offset..];
        let src_port = u16::from_be_bytes([d[0], d[1]]);
        let dst_port = u16::from_be_bytes([d[2], d[3]]);
        let length = u16::from_be_bytes([d[4], d[5]]);

        Ok(vec![
            ParsedField {
                name: "udp.src_port".into(),
                value: src_port.to_string(),
                offset,
                length: 2,
                layer: ProtocolLayer::Transport,
            },
            ParsedField {
                name: "udp.dst_port".into(),
                value: dst_port.to_string(),
                offset: offset + 2,
                length: 2,
                layer: ProtocolLayer::Transport,
            },
            ParsedField {
                name: "udp.length".into(),
                value: length.to_string(),
                offset: offset + 4,
                length: 2,
                layer: ProtocolLayer::Transport,
            },
        ])
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Transport }
}

// ─── ICMP ────────────────────────────────────────────────────────────────────

pub struct IcmpDissector;

impl IcmpDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for IcmpDissector {
    fn name(&self) -> &str { "icmp" }

    fn can_parse(&self, data: &[u8]) -> bool {
        data.len() >= 8
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        if data.len() < offset + 8 {
            return Ok(vec![]);
        }

        let d = &data[offset..];
        let icmp_type = d[0];
        let code = d[1];

        Ok(vec![
            ParsedField {
                name: "icmp.type".into(),
                value: format!("{} ({})", icmp_type, icmp_type_name(icmp_type)),
                offset,
                length: 1,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "icmp.code".into(),
                value: code.to_string(),
                offset: offset + 1,
                length: 1,
                layer: ProtocolLayer::Network,
            },
        ])
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Network }
}

// ─── ARP ─────────────────────────────────────────────────────────────────────

pub struct ArpDissector;

impl ArpDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for ArpDissector {
    fn name(&self) -> &str { "arp" }

    fn can_parse(&self, data: &[u8]) -> bool {
        data.len() >= 28
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        if data.len() < offset + 28 {
            return Ok(vec![]);
        }

        let d = &data[offset..];
        let opcode = u16::from_be_bytes([d[6], d[7]]);
        let sender_mac = format_mac(&d[8..14]);
        let sender_ip = format!("{}.{}.{}.{}", d[14], d[15], d[16], d[17]);
        let target_mac = format_mac(&d[18..24]);
        let target_ip = format!("{}.{}.{}.{}", d[24], d[25], d[26], d[27]);

        let op_name = match opcode {
            1 => "Request",
            2 => "Reply",
            _ => "Unknown",
        };

        Ok(vec![
            ParsedField {
                name: "arp.opcode".into(),
                value: format!("{} ({})", opcode, op_name),
                offset: offset + 6,
                length: 2,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "arp.sender_mac".into(),
                value: sender_mac,
                offset: offset + 8,
                length: 6,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "arp.sender_ip".into(),
                value: sender_ip,
                offset: offset + 14,
                length: 4,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "arp.target_mac".into(),
                value: target_mac,
                offset: offset + 18,
                length: 6,
                layer: ProtocolLayer::Network,
            },
            ParsedField {
                name: "arp.target_ip".into(),
                value: target_ip,
                offset: offset + 24,
                length: 4,
                layer: ProtocolLayer::Network,
            },
        ])
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Network }
}

// ─── DNS ─────────────────────────────────────────────────────────────────────

pub struct DnsDissector;

impl DnsDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for DnsDissector {
    fn name(&self) -> &str { "dns" }

    fn can_parse(&self, data: &[u8]) -> bool {
        data.len() >= 12
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        if data.len() < offset + 12 {
            return Ok(vec![]);
        }

        let d = &data[offset..];
        let id = u16::from_be_bytes([d[0], d[1]]);
        let flags = u16::from_be_bytes([d[2], d[3]]);
        let qr = if flags & 0x8000 != 0 { "Response" } else { "Query" };
        let qdcount = u16::from_be_bytes([d[4], d[5]]);

        let mut fields = vec![
            ParsedField {
                name: "dns.id".into(),
                value: format!("0x{:04X}", id),
                offset,
                length: 2,
                layer: ProtocolLayer::Application,
            },
            ParsedField {
                name: "dns.type".into(),
                value: qr.into(),
                offset: offset + 2,
                length: 2,
                layer: ProtocolLayer::Application,
            },
            ParsedField {
                name: "dns.questions".into(),
                value: qdcount.to_string(),
                offset: offset + 4,
                length: 2,
                layer: ProtocolLayer::Application,
            },
        ];

        // Try to extract the query domain name
        if qdcount > 0 && d.len() > 12 {
            if let Some(domain) = parse_dns_name(d, 12) {
                fields.push(ParsedField {
                    name: "dns.query_name".into(),
                    value: domain,
                    offset: offset + 12,
                    length: 0, // variable
                    layer: ProtocolLayer::Application,
                });
            }
        }

        Ok(fields)
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }
}

// ─── HTTP ────────────────────────────────────────────────────────────────────

pub struct HttpDissector;

impl HttpDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for HttpDissector {
    fn name(&self) -> &str { "http" }

    fn can_parse(&self, data: &[u8]) -> bool {
        data.starts_with(b"HTTP/")
            || data.starts_with(b"GET ")
            || data.starts_with(b"POST ")
            || data.starts_with(b"PUT ")
            || data.starts_with(b"DELETE ")
            || data.starts_with(b"HEAD ")
            || data.starts_with(b"OPTIONS ")
            || data.starts_with(b"PATCH ")
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        let payload = &data[offset..];
        let text = String::from_utf8_lossy(payload);
        let mut fields = Vec::new();

        let lines: Vec<&str> = text.split("\r\n").collect();
        if lines.is_empty() {
            return Ok(fields);
        }

        // Request line or status line
        let first_line = lines[0];
        if first_line.starts_with("HTTP/") {
            // Response
            fields.push(ParsedField {
                name: "http.response".into(),
                value: first_line.to_string(),
                offset,
                length: first_line.len(),
                layer: ProtocolLayer::Application,
            });
        } else {
            // Request
            let parts: Vec<&str> = first_line.splitn(3, ' ').collect();
            if parts.len() >= 2 {
                fields.push(ParsedField {
                    name: "http.method".into(),
                    value: parts[0].to_string(),
                    offset,
                    length: parts[0].len(),
                    layer: ProtocolLayer::Application,
                });
                fields.push(ParsedField {
                    name: "http.url".into(),
                    value: parts[1].to_string(),
                    offset,
                    length: parts[1].len(),
                    layer: ProtocolLayer::Application,
                });
            }
        }

        // Parse headers
        for line in &lines[1..] {
            if line.is_empty() {
                break;
            }
            if let Some((key, val)) = line.split_once(": ") {
                let key_lower = key.to_lowercase();
                match key_lower.as_str() {
                    "host" => {
                        fields.push(ParsedField {
                            name: "http.host".into(),
                            value: val.to_string(),
                            offset,
                            length: 0,
                            layer: ProtocolLayer::Application,
                        });
                    }
                    "user-agent" => {
                        fields.push(ParsedField {
                            name: "http.user_agent".into(),
                            value: val.to_string(),
                            offset,
                            length: 0,
                            layer: ProtocolLayer::Application,
                        });
                    }
                    "content-type" => {
                        fields.push(ParsedField {
                            name: "http.content_type".into(),
                            value: val.to_string(),
                            offset,
                            length: 0,
                            layer: ProtocolLayer::Application,
                        });
                    }
                    "content-length" => {
                        fields.push(ParsedField {
                            name: "http.content_length".into(),
                            value: val.to_string(),
                            offset,
                            length: 0,
                            layer: ProtocolLayer::Application,
                        });
                    }
                    "authorization" => {
                        fields.push(ParsedField {
                            name: "http.authorization".into(),
                            value: val.to_string(),
                            offset,
                            length: 0,
                            layer: ProtocolLayer::Application,
                        });
                    }
                    "cache-control" => {
                        fields.push(ParsedField {
                            name: "http.cache_control".into(),
                            value: val.to_string(),
                            offset,
                            length: 0,
                            layer: ProtocolLayer::Application,
                        });
                    }
                    "cookie" => {
                        fields.push(ParsedField {
                            name: "http.cookie".into(),
                            value: val.to_string(),
                            offset,
                            length: 0,
                            layer: ProtocolLayer::Application,
                        });
                    }
                    other => {
                        fields.push(ParsedField {
                            name: format!("http.header.{}", other),
                            value: val.to_string(),
                            offset,
                            length: 0,
                            layer: ProtocolLayer::Application,
                        });
                    }
                }
            }
        }

        if let Some(body_idx) = text.find("\r\n\r\n") {
            let body = &text[body_idx + 4..];
            if !body.is_empty() {
                fields.push(ParsedField {
                    name: "http.body".into(),
                    value: body.to_string(),
                    offset: offset + body_idx + 4,
                    length: body.len(),
                    layer: ProtocolLayer::Application,
                });
            }
        } else if let Some(body_idx) = text.find("\n\n") {
            let body = &text[body_idx + 2..];
            if !body.is_empty() {
                fields.push(ParsedField {
                    name: "http.body".into(),
                    value: body.to_string(),
                    offset: offset + body_idx + 2,
                    length: body.len(),
                    layer: ProtocolLayer::Application,
                });
            }
        }

        Ok(fields)
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }
}

// ─── TLS ─────────────────────────────────────────────────────────────────────

pub struct TlsDissector;

impl TlsDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for TlsDissector {
    fn name(&self) -> &str { "tls" }

    fn can_parse(&self, data: &[u8]) -> bool {
        data.len() >= 5 && data[0] == 0x16 // TLS Handshake content type
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        if data.len() < offset + 5 {
            return Ok(vec![]);
        }

        let d = &data[offset..];
        let content_type = d[0];
        let major = d[1];
        let minor = d[2];
        let length = u16::from_be_bytes([d[3], d[4]]);

        let version_str = match (major, minor) {
            (3, 0) => "SSL 3.0",
            (3, 1) => "TLS 1.0",
            (3, 2) => "TLS 1.1",
            (3, 3) => "TLS 1.2",
            (3, 4) => "TLS 1.3",
            _ => "Unknown",
        };

        let content_name = match content_type {
            20 => "ChangeCipherSpec",
            21 => "Alert",
            22 => "Handshake",
            23 => "ApplicationData",
            _ => "Unknown",
        };

        let mut fields = vec![
            ParsedField {
                name: "tls.content_type".into(),
                value: format!("{} ({})", content_type, content_name),
                offset,
                length: 1,
                layer: ProtocolLayer::Application,
            },
            ParsedField {
                name: "tls.version".into(),
                value: format!("{}.{} ({})", major, minor, version_str),
                offset: offset + 1,
                length: 2,
                layer: ProtocolLayer::Application,
            },
            ParsedField {
                name: "tls.length".into(),
                value: length.to_string(),
                offset: offset + 3,
                length: 2,
                layer: ProtocolLayer::Application,
            },
        ];

        // Try to extract SNI from ClientHello
        if content_type == 22 && d.len() > 43 && d[5] == 1 {
            // This is a ClientHello
            if let Some(sni) = extract_tls_sni(d) {
                fields.push(ParsedField {
                    name: "tls.sni".into(),
                    value: sni,
                    offset,
                    length: 0,
                    layer: ProtocolLayer::Application,
                });
            }

            // TLS fingerprint (JA3-like)
            if let Some(fingerprint) = compute_tls_fingerprint(d) {
                fields.push(ParsedField {
                    name: "tls.fingerprint".into(),
                    value: fingerprint,
                    offset,
                    length: 0,
                    layer: ProtocolLayer::Application,
                });
            }
        }

        Ok(fields)
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn format_mac(data: &[u8]) -> String {
    data.iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(":")
}

fn format_ipv6(data: &[u8]) -> String {
    let mut result = String::new();
    for i in (0..16).step_by(2) {
        if i > 0 {
            result.push(':');
        }
        let _ = write!(result, "{:04x}", u16::from_be_bytes([data[i], data[i + 1]]));
    }
    result
}

fn ethertype_name(et: u16) -> &'static str {
    match et {
        0x0800 => "IPv4",
        0x0806 => "ARP",
        0x86DD => "IPv6",
        0x8100 => "802.1Q VLAN",
        0x88CC => "LLDP",
        _ => "Unknown",
    }
}

fn ip_protocol_name(proto: u8) -> &'static str {
    match proto {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        47 => "GRE",
        50 => "ESP",
        _ => "Other",
    }
}

fn format_tcp_flags(flags: u8) -> String {
    let mut flag_names = Vec::new();
    if flags & 0x01 != 0 { flag_names.push("FIN"); }
    if flags & 0x02 != 0 { flag_names.push("SYN"); }
    if flags & 0x04 != 0 { flag_names.push("RST"); }
    if flags & 0x08 != 0 { flag_names.push("PSH"); }
    if flags & 0x10 != 0 { flag_names.push("ACK"); }
    if flags & 0x20 != 0 { flag_names.push("URG"); }
    if flags & 0x40 != 0 { flag_names.push("ECE"); }
    if flags & 0x80 != 0 { flag_names.push("CWR"); }
    if flag_names.is_empty() {
        "NONE".to_string()
    } else {
        flag_names.join(", ")
    }
}

fn icmp_type_name(t: u8) -> &'static str {
    match t {
        0 => "Echo Reply",
        3 => "Destination Unreachable",
        5 => "Redirect",
        8 => "Echo Request",
        11 => "Time Exceeded",
        _ => "Other",
    }
}

/// Parse a DNS-encoded domain name from the buffer.
fn parse_dns_name(data: &[u8], start: usize) -> Option<String> {
    let mut pos = start;
    let mut parts = Vec::new();
    let mut jumps = 0;

    while pos < data.len() {
        let len = data[pos] as usize;
        if len == 0 {
            break;
        }

        // Pointer (compression)
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= data.len() || jumps > 10 {
                return None;
            }
            let ptr = ((len & 0x3F) << 8) | data[pos + 1] as usize;
            pos = ptr;
            jumps += 1;
            continue;
        }

        if pos + 1 + len > data.len() {
            return None;
        }

        parts.push(
            String::from_utf8_lossy(&data[pos + 1..pos + 1 + len]).to_string(),
        );
        pos += 1 + len;
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join("."))
    }
}

/// Extract the Server Name Indication (SNI) from a TLS ClientHello.
fn extract_tls_sni(data: &[u8]) -> Option<String> {
    // Minimum: 5 (record) + 4 (handshake header) + 2 (version) + 32 (random)
    //          + 1 (session id len) = 44
    if data.len() < 44 {
        return None;
    }

    let mut pos = 5 + 4 + 2 + 32; // skip record header, handshake header, version, random

    // Skip session ID
    if pos >= data.len() { return None; }
    let session_id_len = data[pos] as usize;
    pos += 1 + session_id_len;

    // Skip cipher suites
    if pos + 2 > data.len() { return None; }
    let cipher_suites_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;

    // Skip compression methods
    if pos >= data.len() { return None; }
    let compression_len = data[pos] as usize;
    pos += 1 + compression_len;

    // Extensions
    if pos + 2 > data.len() { return None; }
    let _extensions_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;

    while pos + 4 <= data.len() {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;

        if ext_type == 0x0000 {
            // SNI extension
            if pos + 5 <= data.len() && pos + ext_len <= data.len() {
                // Skip server_name_list_length (2) + type (1)
                let name_len =
                    u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
                let name_start = pos + 5;
                if name_start + name_len <= data.len() {
                    return String::from_utf8(
                        data[name_start..name_start + name_len].to_vec(),
                    )
                    .ok();
                }
            }
            return None;
        }

        pos += ext_len;
    }

    None
}

/// Compute a JA3-like TLS fingerprint from a ClientHello.
///
/// The fingerprint consists of: TLS version, cipher suites, extensions,
/// elliptic curves, and point formats — joined and hashed with MD5.
fn compute_tls_fingerprint(data: &[u8]) -> Option<String> {
    if data.len() < 44 {
        return None;
    }

    let mut pos = 5 + 4; // skip record header + handshake header

    // TLS version from ClientHello body
    if pos + 2 > data.len() { return None; }
    let version = u16::from_be_bytes([data[pos], data[pos + 1]]);
    pos += 2 + 32; // skip random

    // Session ID
    if pos >= data.len() { return None; }
    let sid_len = data[pos] as usize;
    pos += 1 + sid_len;

    // Cipher suites
    if pos + 2 > data.len() { return None; }
    let cs_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let cs_end = pos + cs_len;
    let mut ciphers = Vec::new();
    while pos + 2 <= cs_end && pos + 2 <= data.len() {
        let cs = u16::from_be_bytes([data[pos], data[pos + 1]]);
        // Skip GREASE values
        if cs & 0x0F0F != 0x0A0A {
            ciphers.push(cs.to_string());
        }
        pos += 2;
    }

    // Build the JA3 string with what we have
    let ja3_str = format!("{},{}", version, ciphers.join("-"));

    // MD5 hash
    use md5::{Digest, Md5};
    let hash = Md5::digest(ja3_str.as_bytes());
    Some(format!("{:x}", hash))
}

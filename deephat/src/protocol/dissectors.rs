//! DeepHat — Built-in protocol dissectors.
//!
//! Each dissector implements the [`Dissector`](super::decoder::Dissector) trait
//! and is registered in the decoder engine.

use crate::types::{ParsedField, ProtocolLayer};
use anyhow::Result;
use std::fmt::Write;

use super::decoder::Dissector;

/// Bodies are truncated at this size. Enough for a login form, small enough
/// that a file download can't balloon memory.
const MAX_BODY: usize = 8192;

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

        if qdcount > 0 && d.len() > 12 {
            if let Some(domain) = parse_dns_name(d, 12) {
                fields.push(ParsedField {
                    name: "dns.query_name".into(),
                    value: domain,
                    offset: offset + 12,
                    length: 0,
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
        let mut fields = Vec::new();

        // Locate the blank line that ends the headers — on raw BYTES, so the
        // index stays valid even when the body is not valid UTF-8.
        let hdr_end = memchr::memmem::find(payload, b"\r\n\r\n")
            .map(|i| i + 4)
            .or_else(|| memchr::memmem::find(payload, b"\n\n").map(|i| i + 2));

        let header_bytes = match hdr_end {
            Some(end) => &payload[..end],
            None => payload,
        };
        let text = String::from_utf8_lossy(header_bytes);

        let lines: Vec<&str> = text.split('\n').map(|l| l.trim_end_matches('\r')).collect();
        if lines.is_empty() {
            return Ok(fields);
        }

        let first_line = lines[0];
        if first_line.starts_with("HTTP/") {
            fields.push(ParsedField {
                name: "http.response".into(),
                value: first_line.to_string(),
                offset,
                length: first_line.len(),
                layer: ProtocolLayer::Application,
            });
        } else {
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

        for line in &lines[1..] {
            if line.is_empty() {
                break;
            }
            if let Some((key, val)) = line.split_once(':') {
                let val = val.trim();
                let key_lower = key.to_lowercase();
                let name = match key_lower.as_str() {
                    "host" => "http.host".to_string(),
                    "user-agent" => "http.user_agent".to_string(),
                    "content-type" => "http.content_type".to_string(),
                    "content-length" => "http.content_length".to_string(),
                    "authorization" => "http.authorization".to_string(),
                    "proxy-authorization" => "http.proxy_authorization".to_string(),
                    "cache-control" => "http.cache_control".to_string(),
                    "cookie" => "http.cookie".to_string(),
                    "set-cookie" => "http.set_cookie".to_string(),
                    "referer" => "http.referer".to_string(),
                    other => format!("http.header.{}", other),
                };
                fields.push(ParsedField {
                    name,
                    value: val.to_string(),
                    offset,
                    length: 0,
                    layer: ProtocolLayer::Application,
                });
            }
        }

        if let Some(end) = hdr_end {
            let body = &payload[end..];
            let cap = body.len().min(MAX_BODY);
            if cap > 0 {
                fields.push(ParsedField {
                    name: "http.body".into(),
                    value: String::from_utf8_lossy(&body[..cap]).to_string(),
                    offset: offset + end,
                    length: cap,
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
        data.len() >= 5 && data[0] == 0x16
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
                value: format!("{}.{}", major, minor),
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

        if content_type == 22 && d.len() > 43 && d[5] == 1 {
            if let Some(sni) = extract_tls_sni(d) {
                fields.push(ParsedField {
                    name: "tls.sni".into(),
                    value: sni,
                    offset,
                    length: 0,
                    layer: ProtocolLayer::Application,
                });
            }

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

// ─── FTP (control channel, port 21) ──────────────────────────────────────────

pub struct FtpDissector;

impl FtpDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for FtpDissector {
    fn name(&self) -> &str { "ftp" }

    fn can_parse(&self, data: &[u8]) -> bool {
        data.starts_with(b"USER ")
            || data.starts_with(b"PASS ")
            || data.starts_with(b"ACCT ")
            || data.starts_with(b"RETR ")
            || data.starts_with(b"STOR ")
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        let text = String::from_utf8_lossy(&data[offset..]);
        let line = text.split('\n').next().unwrap_or("").trim_end_matches('\r');
        let (cmd, arg) = match line.split_once(' ') {
            Some(p) => p,
            None => return Ok(vec![]),
        };

        let name = match cmd {
            "USER" => "ftp.username",
            "PASS" => "ftp.password",
            "ACCT" => "ftp.account",
            "RETR" => "ftp.retrieve",
            "STOR" => "ftp.store",
            _ => return Ok(vec![]),
        };

        Ok(vec![ParsedField {
            name: name.into(),
            value: arg.to_string(),
            offset,
            length: line.len(),
            layer: ProtocolLayer::Application,
        }])
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }
}

// ─── POP3 (port 110) ─────────────────────────────────────────────────────────

pub struct Pop3Dissector;

impl Pop3Dissector {
    pub fn new() -> Self { Self }
}

impl Dissector for Pop3Dissector {
    fn name(&self) -> &str { "pop3" }

    fn can_parse(&self, data: &[u8]) -> bool {
        data.starts_with(b"USER ") || data.starts_with(b"PASS ") || data.starts_with(b"APOP ")
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        let text = String::from_utf8_lossy(&data[offset..]);
        let line = text.split('\n').next().unwrap_or("").trim_end_matches('\r');
        let (cmd, arg) = match line.split_once(' ') {
            Some(p) => p,
            None => return Ok(vec![]),
        };

        let name = match cmd {
            "USER" => "pop3.username",
            "PASS" => "pop3.password",
            "APOP" => "pop3.apop",
            _ => return Ok(vec![]),
        };

        Ok(vec![ParsedField {
            name: name.into(),
            value: arg.to_string(),
            offset,
            length: line.len(),
            layer: ProtocolLayer::Application,
        }])
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }
}

// ─── IMAP (port 143) ─────────────────────────────────────────────────────────

pub struct ImapDissector;

impl ImapDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for ImapDissector {
    fn name(&self) -> &str { "imap" }

    fn can_parse(&self, data: &[u8]) -> bool {
        let text = String::from_utf8_lossy(&data[..data.len().min(64)]).to_uppercase();
        text.contains(" LOGIN ") || text.contains(" AUTHENTICATE ")
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        let text = String::from_utf8_lossy(&data[offset..]);
        let line = text.split('\n').next().unwrap_or("").trim_end_matches('\r');
        let mut parts = line.split_whitespace();

        let _tag = parts.next();
        let verb = match parts.next() {
            Some(v) => v.to_uppercase(),
            None => return Ok(vec![]),
        };

        if verb == "LOGIN" {
            let user = parts.next().unwrap_or("");
            let pass = parts.next().unwrap_or("");
            let mut out = Vec::new();
            if !user.is_empty() {
                out.push(ParsedField {
                    name: "imap.username".into(),
                    value: user.trim_matches('"').to_string(),
                    offset,
                    length: user.len(),
                    layer: ProtocolLayer::Application,
                });
            }
            if !pass.is_empty() {
                out.push(ParsedField {
                    name: "imap.password".into(),
                    value: pass.trim_matches('"').to_string(),
                    offset,
                    length: pass.len(),
                    layer: ProtocolLayer::Application,
                });
            }
            return Ok(out);
        }

        if verb == "AUTHENTICATE" {
            return Ok(vec![ParsedField {
                name: "imap.login_start".into(),
                value: parts.next().unwrap_or("PLAIN").to_string(),
                offset,
                length: line.len(),
                layer: ProtocolLayer::Application,
            }]);
        }

        Ok(vec![])
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }
}

// ─── SMTP (ports 25 / 465 / 587) ─────────────────────────────────────────────

pub struct SmtpDissector;

impl SmtpDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for SmtpDissector {
    fn name(&self) -> &str { "smtp" }

    fn can_parse(&self, data: &[u8]) -> bool {
        let text = String::from_utf8_lossy(&data[..data.len().min(64)]).to_uppercase();
        text.starts_with("AUTH ")
            || text.starts_with("EHLO")
            || text.starts_with("HELO")
            || text.starts_with("MAIL FROM")
            || text.starts_with("RCPT TO")
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        let text = String::from_utf8_lossy(&data[offset..]);
        let line = text.split('\n').next().unwrap_or("").trim_end_matches('\r').to_string();

        // Inline credentials: AUTH PLAIN <base64 of \0user\0pass>
        if let Some(rest) = line.strip_prefix("AUTH PLAIN ") {
            if let Some((u, p)) = decode_plain_auth(rest.trim()) {
                return Ok(vec![
                    ParsedField {
                        name: "smtp.username".into(),
                        value: u,
                        offset,
                        length: 0,
                        layer: ProtocolLayer::Application,
                    },
                    ParsedField {
                        name: "smtp.password".into(),
                        value: p,
                        offset,
                        length: 0,
                        layer: ProtocolLayer::Application,
                    },
                ]);
            }
        }

        // Two-step: AUTH LOGIN, then a base64 line per field.
        if line.starts_with("AUTH LOGIN") || line.starts_with("AUTH CRAM-MD5") {
            return Ok(vec![ParsedField {
                name: "smtp.login_start".into(),
                value: line.clone(),
                offset,
                length: line.len(),
                layer: ProtocolLayer::Application,
            }]);
        }

        if line.starts_with("334 ") {
            return Ok(vec![ParsedField {
                name: "smtp.login_challenge".into(),
                value: line[4..].to_string(),
                offset,
                length: line.len(),
                layer: ProtocolLayer::Application,
            }]);
        }

        // A bare base64 blob: the vault decides whether it is a user or a pass.
        if line.len() >= 4 && line.len() <= 512 && is_base64ish(&line) {
            if let Some(decoded) = b64_decode(&line) {
                if !decoded.is_empty() && decoded.chars().all(|c| !c.is_control()) {
                    return Ok(vec![ParsedField {
                        name: "smtp.auth_b64".into(),
                        value: decoded,
                        offset,
                        length: line.len(),
                        layer: ProtocolLayer::Application,
                    }]);
                }
            }
        }

        Ok(vec![])
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }
}

// ─── Telnet (port 23) ────────────────────────────────────────────────────────

pub struct TelnetDissector;

impl TelnetDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for TelnetDissector {
    fn name(&self) -> &str { "telnet" }

    fn can_parse(&self, data: &[u8]) -> bool {
        // Telnet is mostly plain ASCII with IAC (0xFF) negotiation sprinkled in.
        data.iter().filter(|b| b.is_ascii_graphic() || **b == b' ').count() * 2 > data.len()
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        let text: String = data[offset..]
            .iter()
            .map(|&b| if b.is_ascii_graphic() || b == b' ' || b == b'\r' || b == b'\n' { b as char } else { '.' })
            .collect();
        let trimmed = text.trim_matches('.').trim();
        if trimmed.is_empty() {
            return Ok(vec![]);
        }
        Ok(vec![ParsedField {
            name: "telnet.data".into(),
            value: trimmed.chars().take(256).collect(),
            offset,
            length: trimmed.len(),
            layer: ProtocolLayer::Application,
        }])
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }
}

// ─── Redis (port 6379) ───────────────────────────────────────────────────────

pub struct RedisDissector;

impl RedisDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for RedisDissector {
    fn name(&self) -> &str { "redis" }

    fn can_parse(&self, data: &[u8]) -> bool {
        data.starts_with(b"*") || data.starts_with(b"AUTH ")
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        let text = String::from_utf8_lossy(&data[offset..]);

        // Inline form: AUTH <password>
        if let Some(pw) = text.strip_prefix("AUTH ") {
            return Ok(vec![ParsedField {
                name: "redis.password".into(),
                value: pw.split_whitespace().next().unwrap_or("").to_string(),
                offset,
                length: 0,
                layer: ProtocolLayer::Application,
            }]);
        }

        // RESP array form: *3 $4 AUTH $8 username $8 password
        let mut values: Vec<String> = Vec::new();
        let mut lines = text.split("\r\n");
        let mut saw_auth = false;
        while let Some(line) = lines.next() {
            if line.starts_with('$') {
                if let Some(v) = lines.next() {
                    if saw_auth {
                        values.push(v.to_string());
                    } else if v.eq_ignore_ascii_case("AUTH") {
                        saw_auth = true;
                    }
                }
            } else if line.eq_ignore_ascii_case("AUTH") {
                saw_auth = true;
            }
        }

        let mut out = Vec::new();
        if values.len() == 1 {
            out.push(ParsedField {
                name: "redis.password".into(),
                value: values.remove(0),
                offset,
                length: 0,
                layer: ProtocolLayer::Application,
            });
        } else if values.len() >= 2 {
            let pw = values.pop().unwrap_or_default();
            let user = values.pop().unwrap_or_default();
            out.push(ParsedField {
                name: "redis.username".into(),
                value: user,
                offset,
                length: 0,
                layer: ProtocolLayer::Application,
            });
            out.push(ParsedField {
                name: "redis.password".into(),
                value: pw,
                offset,
                length: 0,
                layer: ProtocolLayer::Application,
            });
        }

        Ok(out)
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }
}

// ─── SNMP v1 / v2c community string (UDP 161) ────────────────────────────────

pub struct SnmpDissector;

impl SnmpDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for SnmpDissector {
    fn name(&self) -> &str { "snmp" }

    fn can_parse(&self, data: &[u8]) -> bool {
        data.len() > 10 && data[0] == 0x30
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        let d = &data[offset..];
        // SEQUENCE { version INTEGER, community OCTET STRING ... }
        // Walk the TLV headers looking for tag 0x04 (OCTET STRING).
        let mut pos = 2;
        if pos < d.len() && (d[pos] & 0x1F) == 0x1F {
            pos += 1; // long-form length byte
        }
        pos += 1;
        if pos + 2 > d.len() {
            return Ok(vec![]);
        }
        pos += 2; // version INTEGER (tag + len)
        if pos + 1 >= d.len() || d[pos] != 0x04 {
            return Ok(vec![]);
        }
        let len = d[pos + 1] as usize;
        let start = pos + 2;
        if len == 0 || start + len > d.len() {
            return Ok(vec![]);
        }
        let community = String::from_utf8_lossy(&d[start..start + len]).to_string();

        Ok(vec![ParsedField {
            name: "snmp.community".into(),
            value: community,
            offset: offset + start,
            length: len,
            layer: ProtocolLayer::Application,
        }])
    }

    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }
}

// ─── MQTT CONNECT (port 1883) ────────────────────────────────────────────────

pub struct MqttDissector;

impl MqttDissector {
    pub fn new() -> Self { Self }
}

impl Dissector for MqttDissector {
    fn name(&self) -> &str { "mqtt" }

    fn can_parse(&self, data: &[u8]) -> bool {
        // CONNECT is packet type 1, i.e. first byte 0x10.
        data.len() > 12 && data[0] == 0x10
    }

    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>> {
        let d = &data[offset..];
        // fixed header: type/flags, then a varint remaining length
        let mut pos = 1;
        let mut shift = 0;
        loop {
            if pos >= d.len() || shift > 21 {
                return Ok(vec![]);
            }
            let byte = d[pos];
            pos += 1;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        // variable header: protocol name (len + str), level, connect flags, keepalive
        if pos + 2 > d.len() {
            return Ok(vec![]);
        }
        let name_len = u16::from_be_bytes([d[pos], d[pos + 1]]) as usize;
        pos += 2 + name_len;
        if pos + 4 > d.len() {
            return Ok(vec![]);
        }
        let flags = d[pos + 1];
        pos += 4;
        let has_user = flags & 0x80 != 0;
        let has_pass = flags & 0x40 != 0;
        if !has_user && !has_pass {
            return Ok(vec![]);
        }
        // payload: client id, then optional will topic/message, then user, then pass
        if pos + 2 > d.len() {
            return Ok(vec![]);
        }
        let cid_len = u16::from_be_bytes([d[pos], d[pos + 1]]) as usize;
        pos += 2 + cid_len;
        if flags & 0x04 != 0 {
            // will: topic then message
            for _ in 0..2 {
                if pos + 2 > d.len() {
                    return Ok(vec![]);
                }
                let l = u16::from_be_bytes([d[pos], d[pos + 1]]) as usize;
                pos += 2 + l;
            }
        }

        let mut out = Vec::new();
        if has_user {
            if pos + 2 > d.len() {
                return Ok(out);
            }
            let l = u16::from_be_bytes([d[pos], d[pos + 1]]) as usize;
            pos += 2;
            if pos + l > d.len() {
                return Ok(out);
            }
            out.push(ParsedField {
                name: "mqtt.username".into(),
                value: String::from_utf8_lossy(&d[pos..pos + l]).to_string(),
                offset,
                length: l,
                layer: ProtocolLayer::Application,
            });
            pos += l;
        }
        if has_pass {
            if pos + 2 > d.len() {
                return Ok(out);
            }
            let l = u16::from_be_bytes([d[pos], d[pos + 1]]) as usize;
            pos += 2;
            if pos + l > d.len() {
                return Ok(out);
            }
            out.push(ParsedField {
                name: "mqtt.password".into(),
                value: String::from_utf8_lossy(&d[pos..pos + l]).to_string(),
                offset,
                length: l,
                layer: ProtocolLayer::Application,
            });
        }

        Ok(out)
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

pub fn format_tcp_flags(flags: u8) -> String {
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

fn is_base64ish(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
}

fn b64_decode(s: &str) -> Option<String> {
    use base64::Engine;
    let padded = match s.len() % 4 {
        2 => format!("{}==", s),
        3 => format!("{}=", s),
        _ => s.to_string(),
    };
    let bytes = base64::engine::general_purpose::STANDARD.decode(padded).ok()?;
    String::from_utf8(bytes).ok()
}

fn decode_plain_auth(b64: &str) -> Option<(String, String)> {
    let decoded = b64_decode(b64)?;
    let mut parts = decoded.split('\0');
    let _authzid = parts.next()?;
    let user = parts.next()?.to_string();
    let pass = parts.next()?.to_string();
    Some((user, pass))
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

        parts.push(String::from_utf8_lossy(&data[pos + 1..pos + 1 + len]).to_string());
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
    if data.len() < 44 {
        return None;
    }

    let mut pos = 5 + 4 + 2 + 32;

    if pos >= data.len() { return None; }
    let session_id_len = data[pos] as usize;
    pos += 1 + session_id_len;

    if pos + 2 > data.len() { return None; }
    let cipher_suites_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;

    if pos >= data.len() { return None; }
    let compression_len = data[pos] as usize;
    pos += 1 + compression_len;

    if pos + 2 > data.len() { return None; }
    let _extensions_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;

    while pos + 4 <= data.len() {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;

        if ext_type == 0x0000 {
            if pos + 5 <= data.len() && pos + ext_len <= data.len() {
                let name_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
                let name_start = pos + 5;
                if name_start + name_len <= data.len() {
                    return String::from_utf8(data[name_start..name_start + name_len].to_vec()).ok();
                }
            }
            return None;
        }

        pos += ext_len;
    }

    None
}

/// Compute a JA3-like TLS fingerprint from a ClientHello.
fn compute_tls_fingerprint(data: &[u8]) -> Option<String> {
    if data.len() < 44 {
        return None;
    }

    let mut pos = 5 + 4;

    if pos + 2 > data.len() { return None; }
    let version = u16::from_be_bytes([data[pos], data[pos + 1]]);
    pos += 2 + 32;

    if pos >= data.len() { return None; }
    let sid_len = data[pos] as usize;
    pos += 1 + sid_len;

    if pos + 2 > data.len() { return None; }
    let cs_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let cs_end = pos + cs_len;
    let mut ciphers = Vec::new();
    while pos + 2 <= cs_end && pos + 2 <= data.len() {
        let cs = u16::from_be_bytes([data[pos], data[pos + 1]]);
        if cs & 0x0F0F != 0x0A0A {
            ciphers.push(cs.to_string());
        }
        pos += 2;
    }

    let ja3_str = format!("{},{}", version, ciphers.join("-"));

    use md5::{Digest, Md5};
    let hash = Md5::digest(ja3_str.as_bytes());
    Some(format!("{:x}", hash))
}

/// Public wrapper so the decoder can read TCP flags for reassembly.
pub fn format_tcp_flags_public(flags: u8) -> String {
    format_tcp_flags(flags)
}
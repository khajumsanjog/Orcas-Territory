//! DeepHat — Protocol Decoder Engine
//!
//! Runs raw packets through registered dissectors layer by layer and produces
//! an annotated [`DecodedPacket`]. TCP payloads are reassembled first so that
//! application parsers see whole requests instead of fragments.

use std::net::IpAddr;

use anyhow::Result;

use crate::types::{DecodedPacket, FlowKey, ParsedField, ProtocolLayer};

use super::dissectors::*;
use super::reassembly::Reassembler;

// ─── Dissector Trait ─────────────────────────────────────────────────────────

pub trait Dissector: Send + Sync {
    fn name(&self) -> &str;
    fn can_parse(&self, data: &[u8]) -> bool;
    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>>;
    fn layer(&self) -> ProtocolLayer;
}

// ─── Protocol Decoder ────────────────────────────────────────────────────────

pub struct ProtocolDecoder {
    dissectors: Vec<Box<dyn Dissector>>,
    reassembler: Reassembler,
}

impl ProtocolDecoder {
    pub fn new() -> Self {
        let dissectors: Vec<Box<dyn Dissector>> = vec![
            Box::new(EthernetDissector::new()),
            Box::new(IpDissector::new()),
            Box::new(Ipv6Dissector::new()),
            Box::new(TcpDissector::new()),
            Box::new(UdpDissector::new()),
            Box::new(IcmpDissector::new()),
            Box::new(ArpDissector::new()),
            Box::new(DnsDissector::new()),
            Box::new(HttpDissector::new()),
            Box::new(TlsDissector::new()),
            Box::new(FtpDissector::new()),
            Box::new(Pop3Dissector::new()),
            Box::new(ImapDissector::new()),
            Box::new(SmtpDissector::new()),
            Box::new(TelnetDissector::new()),
            Box::new(RedisDissector::new()),
            Box::new(SnmpDissector::new()),
            Box::new(MqttDissector::new()),
        ];

        Self {
            dissectors,
            reassembler: Reassembler::default(),
        }
    }

    pub fn register_dissector(&mut self, dissector: Box<dyn Dissector>) {
        self.dissectors.push(dissector);
    }

    pub fn decode(&self, data: &[u8], timestamp_ns: u64) -> Result<DecodedPacket> {
        let mut fields = Vec::new();
        let mut layers = Vec::new();

        if data.len() < 14 {
            let hex_slice = &data[..data.len().min(256)];
            let raw_hex = Some(hex_slice.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" "));
            let payload_text = Some(hex_slice.iter().map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' }).collect());

            return Ok(DecodedPacket {
                timestamp_ns,
                fields,
                flow_key: None,
                summary: format!("Short frame ({} bytes)", data.len()),
                layers,
                raw_length: data.len(),
                raw_hex,
                payload_text,
            });
        }

        // ── Layer 2 ──────────────────────────────────────────────────────
        if let Some(eth) = self.find_dissector("ethernet") {
            if let Ok(eth_fields) = eth.parse(data, 0) {
                fields.extend(eth_fields);
                layers.push("Ethernet".to_string());
            }
        }

        // Needed for reassembly keys and port-based dispatch — compute it now.
        let flow_key = self.extract_flow_key(data);

        let ethertype = u16::from_be_bytes([data[12], data[13]]);
        let mut offset = 14usize;
        let mut ip_protocol: Option<u8> = None;

        // ── Layer 3 ──────────────────────────────────────────────────────
        match ethertype {
            0x0800 => {
                if let Some(ip) = self.find_dissector("ipv4") {
                    if let Ok(ip_fields) = ip.parse(data, offset) {
                        fields.extend(ip_fields);
                        layers.push("IPv4".to_string());
                    }
                }
                if data.len() > offset + 9 {
                    let ihl = (data[offset] & 0x0F) as usize * 4;
                    ip_protocol = Some(data[offset + 9]);
                    offset += ihl;
                }
            }
            0x86DD => {
                if let Some(ip6) = self.find_dissector("ipv6") {
                    if let Ok(ip6_fields) = ip6.parse(data, offset) {
                        fields.extend(ip6_fields);
                        layers.push("IPv6".to_string());
                    }
                }
                if data.len() > offset + 6 {
                    ip_protocol = Some(data[offset + 6]);
                }
                offset += 40;
            }
            0x0806 => {
                if let Some(arp) = self.find_dissector("arp") {
                    if let Ok(arp_fields) = arp.parse(data, offset) {
                        fields.extend(arp_fields);
                        layers.push("ARP".to_string());
                    }
                }
            }
            _ => {}
        }

        // ── Layer 4 ──────────────────────────────────────────────────────
        if let Some(proto) = ip_protocol {
            match proto {
                6 => {
                    if data.len() >= offset + 20 {
                        let src_port = u16::from_be_bytes([data[offset], data[offset + 1]]);
                        let dst_port = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
                        let seq = u32::from_be_bytes([
                            data[offset + 4], data[offset + 5], data[offset + 6], data[offset + 7],
                        ]);
                        let tcp_hdr_len = ((data[offset + 12] >> 4) as usize) * 4;
                        let flag_str = super::dissectors::format_tcp_flags(data[offset + 13]);

                        if let Some(tcp) = self.find_dissector("tcp") {
                            if let Ok(tcp_fields) = tcp.parse(data, offset) {
                                fields.extend(tcp_fields);
                                layers.push("TCP".to_string());
                            }
                        }

                        let payload_offset = offset + tcp_hdr_len;
                        if payload_offset < data.len() {
                            let payload = &data[payload_offset..];
                            let _ = (src_port, dst_port);

                            // Reassemble, then parse the whole stream prefix.
                            let stream = match &flow_key {
                                Some(key) => self.reassembler.feed(key, seq, &flag_str, payload),
                                None => None,
                            };

                            if let Some(buf) = stream {
                                self.decode_application(&buf, 0, dst_port, &mut fields, &mut layers);
                            }
                        }
                    }
                }
                17 => {
                    if data.len() >= offset + 8 {
                        let dst_port = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
                        if let Some(udp) = self.find_dissector("udp") {
                            if let Ok(udp_fields) = udp.parse(data, offset) {
                                fields.extend(udp_fields);
                                layers.push("UDP".to_string());
                            }
                        }
                        self.decode_application(data, offset + 8, dst_port, &mut fields, &mut layers);
                    }
                }
                1 | 58 => {
                    if let Some(icmp) = self.find_dissector("icmp") {
                        if let Ok(icmp_fields) = icmp.parse(data, offset) {
                            fields.extend(icmp_fields);
                            layers.push("ICMP".to_string());
                        }
                    }
                }
                _ => {}
            }
        }

        let summary = self.build_summary(&fields, &layers, data.len());

        let hex_slice = &data[..data.len().min(256)];
        let raw_hex = Some(hex_slice.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" "));
        let payload_text = Some(hex_slice.iter().map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' }).collect());

        Ok(DecodedPacket {
            timestamp_ns,
            fields,
            flow_key,
            summary,
            layers,
            raw_length: data.len(),
            raw_hex,
            payload_text,
        })
    }

    /// Application-layer dispatch: port first, then content heuristics.
    fn decode_application(
        &self,
        data: &[u8],
        offset: usize,
        dport: u16,
        fields: &mut Vec<ParsedField>,
        layers: &mut Vec<String>,
    ) {
        if offset >= data.len() {
            return;
        }

        let payload = &data[offset..];
        if payload.is_empty() {
            return;
        }

        // ── Known ports ──────────────────────────────────────────────────
        let by_port: Option<&str> = match dport {
            21 => Some("ftp"),
            23 => Some("telnet"),
            25 | 465 | 587 => Some("smtp"),
            110 => Some("pop3"),
            143 => Some("imap"),
            161 => Some("snmp"),
            1883 => Some("mqtt"),
            6379 => Some("redis"),
            53 => Some("dns"),
            _ => None,
        };

        if let Some(name) = by_port {
            if let Some(d) = self.find_dissector(name) {
                if d.can_parse(payload) {
                    if let Ok(f) = d.parse(data, offset) {
                        if !f.is_empty() {
                            fields.extend(f);
                            layers.push(name.to_uppercase());
                            return;
                        }
                    }
                }
            }
        }

        // ── TLS ──────────────────────────────────────────────────────────
        if payload.len() >= 5 && payload[0] == 0x16 {
            if let Some(tls) = self.find_dissector("tls") {
                if let Ok(tls_fields) = tls.parse(data, offset) {
                    fields.extend(tls_fields);
                    layers.push("TLS".to_string());
                }
            }
            return;
        }

        // ── HTTP ─────────────────────────────────────────────────────────
        if let Some(http) = self.find_dissector("http") {
            if http.can_parse(payload) {
                if let Ok(http_fields) = http.parse(data, offset) {
                    fields.extend(http_fields);
                    layers.push("HTTP".to_string());
                }
                return;
            }
        }

        // ── DNS fallback on non-standard ports ───────────────────────────
        if payload.len() >= 12 && payload.len() < 512 {
            if let Some(dns) = self.find_dissector("dns") {
                if let Ok(dns_fields) = dns.parse(data, offset) {
                    if !dns_fields.is_empty() {
                        fields.extend(dns_fields);
                        layers.push("DNS".to_string());
                    }
                }
            }
        }
    }

    fn find_dissector(&self, name: &str) -> Option<&dyn Dissector> {
        self.dissectors
            .iter()
            .find(|d| d.name() == name)
            .map(|d| d.as_ref())
    }

    fn extract_flow_key(&self, data: &[u8]) -> Option<FlowKey> {
        if data.len() < 14 {
            return None;
        }

        let ethertype = u16::from_be_bytes([data[12], data[13]]);
        match ethertype {
            0x0800 => {
                if data.len() < 34 {
                    return None;
                }
                let src_ip = IpAddr::V4(std::net::Ipv4Addr::new(data[26], data[27], data[28], data[29]));
                let dst_ip = IpAddr::V4(std::net::Ipv4Addr::new(data[30], data[31], data[32], data[33]));
                let protocol = data[23];
                let ihl = (data[14] & 0x0F) as usize * 4;
                let transport_offset = 14 + ihl;

                let (src_port, dst_port) = if data.len() >= transport_offset + 4 {
                    (
                        u16::from_be_bytes([data[transport_offset], data[transport_offset + 1]]),
                        u16::from_be_bytes([data[transport_offset + 2], data[transport_offset + 3]]),
                    )
                } else {
                    (0, 0)
                };

                Some(FlowKey { src_ip, dst_ip, src_port, dst_port, protocol })
            }
            0x86DD => {
                if data.len() < 58 {
                    return None;
                }
                let mut src_octets = [0u8; 16];
                let mut dst_octets = [0u8; 16];
                src_octets.copy_from_slice(&data[22..38]);
                dst_octets.copy_from_slice(&data[38..54]);

                let src_ip = IpAddr::V6(std::net::Ipv6Addr::from(src_octets));
                let dst_ip = IpAddr::V6(std::net::Ipv6Addr::from(dst_octets));
                let protocol = data[20];
                let transport_offset = 54;

                let (src_port, dst_port) = if data.len() >= transport_offset + 4 {
                    (
                        u16::from_be_bytes([data[transport_offset], data[transport_offset + 1]]),
                        u16::from_be_bytes([data[transport_offset + 2], data[transport_offset + 3]]),
                    )
                } else {
                    (0, 0)
                };

                Some(FlowKey { src_ip, dst_ip, src_port, dst_port, protocol })
            }
            _ => None,
        }
    }

    fn build_summary(&self, fields: &[ParsedField], layers: &[String], raw_len: usize) -> String {
        let get = |name: &str| -> Option<String> {
            fields.iter().find(|f| f.name == name).map(|f| f.value.clone())
        };

        if let Some(dns_name) = get("dns.query_name") {
            let dns_type = get("dns.type").unwrap_or_default();
            return format!("DNS {} → {}", dns_type, dns_name);
        }
        if let Some(method) = get("http.method") {
            let host = get("http.host").unwrap_or_default();
            let url = get("http.url").unwrap_or_default();
            return format!("HTTP {} {}{}", method, host, url);
        }
        if let Some(sni) = get("tls.sni") {
            let ver = get("tls.version").unwrap_or_default();
            return format!("TLS {} → {}", ver, sni);
        }
        if let Some(resp) = get("http.response") {
            return format!("HTTP {}", resp);
        }
        for (field, label) in [
            ("ftp.username", "FTP USER"),
            ("ftp.password", "FTP PASS"),
            ("pop3.password", "POP3 PASS"),
            ("imap.password", "IMAP LOGIN"),
            ("smtp.password", "SMTP AUTH"),
            ("redis.password", "REDIS AUTH"),
            ("snmp.community", "SNMP community"),
            ("mqtt.password", "MQTT CONNECT"),
        ] {
            if let Some(v) = get(field) {
                return format!("{} {}", label, v);
            }
        }

        let proto = layers.last().cloned().unwrap_or_else(|| "Unknown".into());
        let src = get("ip.src").or_else(|| get("ipv6.src")).unwrap_or_else(|| "?".into());
        let dst = get("ip.dst").or_else(|| get("ipv6.dst")).unwrap_or_else(|| "?".into());

        format!("{} {} → {} ({} bytes)", proto, src, dst, raw_len)
    }
}

impl Default for ProtocolDecoder {
    fn default() -> Self {
        Self::new()
    }
}
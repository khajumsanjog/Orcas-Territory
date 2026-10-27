//! DeepHat — Protocol Decoder Engine
//!
//! Orchestrates the modular Dissector pipeline.  Accepts raw packet bytes,
//! runs them through registered dissectors layer-by-layer, and produces a
//! fully annotated [`DecodedPacket`].

use std::net::IpAddr;

use anyhow::Result;

use crate::types::{DecodedPacket, FlowKey, ParsedField, ProtocolLayer};

use super::dissectors::*;

// ─── Dissector Trait ─────────────────────────────────────────────────────────

/// A protocol dissector that can parse raw bytes at a given offset.
pub trait Dissector: Send + Sync {
    /// Human-readable protocol name (e.g. "tcp", "dns").
    fn name(&self) -> &str;

    /// Quick heuristic: can this dissector parse `data`?
    fn can_parse(&self, data: &[u8]) -> bool;

    /// Parse `data` starting at `offset` and return a list of fields.
    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>>;

    /// The OSI layer this dissector operates on.
    fn layer(&self) -> ProtocolLayer;
}

// ─── Protocol Decoder ────────────────────────────────────────────────────────

/// The main decoder engine that chains dissectors together.
pub struct ProtocolDecoder {
    dissectors: Vec<Box<dyn Dissector>>,
}

impl ProtocolDecoder {
    /// Create a new decoder with all built-in dissectors registered.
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
        ];

        Self { dissectors }
    }

    /// Register an additional dissector (e.g. from a plugin).
    pub fn register_dissector(&mut self, dissector: Box<dyn Dissector>) {
        self.dissectors.push(dissector);
    }

    /// Decode a raw packet into a [`DecodedPacket`].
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

        // ── Layer 2: Ethernet ────────────────────────────────────────────
        if let Some(eth) = self.find_dissector("ethernet") {
            if let Ok(eth_fields) = eth.parse(data, 0) {
                fields.extend(eth_fields);
                layers.push("Ethernet".to_string());
            }
        }

        let ethertype = u16::from_be_bytes([data[12], data[13]]);
        let mut offset = 14usize;
        let mut ip_protocol: Option<u8> = None;

        // ── Layer 3: Network ─────────────────────────────────────────────
        match ethertype {
            0x0800 => {
                // IPv4
                if let Some(ip) = self.find_dissector("ipv4") {
                    if let Ok(ip_fields) = ip.parse(data, offset) {
                        fields.extend(ip_fields);
                        layers.push("IPv4".to_string());
                    }
                }
                if data.len() > offset {
                    let ihl = (data[offset] & 0x0F) as usize * 4;
                    ip_protocol = Some(data[offset + 9]);
                    offset += ihl;
                }
            }
            0x86DD => {
                // IPv6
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
                // ARP
                if let Some(arp) = self.find_dissector("arp") {
                    if let Ok(arp_fields) = arp.parse(data, offset) {
                        fields.extend(arp_fields);
                        layers.push("ARP".to_string());
                    }
                }
            }
            _ => {}
        }

        // ── Layer 4: Transport ───────────────────────────────────────────
        if let Some(proto) = ip_protocol {
            match proto {
                6 => {
                    // TCP
                    if data.len() > offset + 20 {
                        if let Some(tcp) = self.find_dissector("tcp") {
                            if let Ok(tcp_fields) = tcp.parse(data, offset) {
                                fields.extend(tcp_fields);
                                layers.push("TCP".to_string());
                            }
                        }
                        let tcp_hdr_len = ((data[offset + 12] >> 4) as usize) * 4;
                        let payload_offset = offset + tcp_hdr_len;
                        if payload_offset < data.len() {
                            self.decode_application(
                                data,
                                payload_offset,
                                &mut fields,
                                &mut layers,
                            );
                        }
                    }
                }
                17 => {
                    // UDP
                    if data.len() > offset + 8 {
                        if let Some(udp) = self.find_dissector("udp") {
                            if let Ok(udp_fields) = udp.parse(data, offset) {
                                fields.extend(udp_fields);
                                layers.push("UDP".to_string());
                            }
                        }
                        self.decode_application(
                            data,
                            offset + 8,
                            &mut fields,
                            &mut layers,
                        );
                    }
                }
                1 | 58 => {
                    // ICMP / ICMPv6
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

        let flow_key = self.extract_flow_key(data);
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

    /// Attempt application-layer decoding.
    fn decode_application(
        &self,
        data: &[u8],
        offset: usize,
        fields: &mut Vec<ParsedField>,
        layers: &mut Vec<String>,
    ) {
        if offset >= data.len() {
            return;
        }

        let payload = &data[offset..];

        // TLS
        if payload.len() >= 5 && payload[0] == 0x16 {
            if let Some(tls) = self.find_dissector("tls") {
                if let Ok(tls_fields) = tls.parse(data, offset) {
                    fields.extend(tls_fields);
                    layers.push("TLS".to_string());
                }
            }
            return;
        }

        // HTTP
        if let Some(http) = self.find_dissector("http") {
            if http.can_parse(payload) {
                if let Ok(http_fields) = http.parse(data, offset) {
                    fields.extend(http_fields);
                    layers.push("HTTP".to_string());
                }
                return;
            }
        }

        // DNS (on port 53 — detected heuristically by small payload)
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

    /// Find a dissector by name.
    fn find_dissector(&self, name: &str) -> Option<&dyn Dissector> {
        self.dissectors
            .iter()
            .find(|d| d.name() == name)
            .map(|d| d.as_ref())
    }

    /// Extract a 5-tuple [`FlowKey`] from the raw packet.
    fn extract_flow_key(&self, data: &[u8]) -> Option<FlowKey> {
        if data.len() < 14 {
            return None;
        }

        let ethertype = u16::from_be_bytes([data[12], data[13]]);
        match ethertype {
            0x0800 => {
                // IPv4
                if data.len() < 34 {
                    return None;
                }
                let src_ip = IpAddr::V4(std::net::Ipv4Addr::new(
                    data[26], data[27], data[28], data[29],
                ));
                let dst_ip = IpAddr::V4(std::net::Ipv4Addr::new(
                    data[30], data[31], data[32], data[33],
                ));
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

                Some(FlowKey {
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    protocol,
                })
            }
            0x86DD => {
                // IPv6
                if data.len() < 54 + 4 {
                    return None;
                }
                let mut src_octets = [0u8; 16];
                let mut dst_octets = [0u8; 16];
                src_octets.copy_from_slice(&data[22..38]);
                dst_octets.copy_from_slice(&data[38..54]);

                let src_ip = IpAddr::V6(std::net::Ipv6Addr::from(src_octets));
                let dst_ip = IpAddr::V6(std::net::Ipv6Addr::from(dst_octets));
                let protocol = data[20]; // next header
                let transport_offset = 54;

                let (src_port, dst_port) = if data.len() >= transport_offset + 4 {
                    (
                        u16::from_be_bytes([data[transport_offset], data[transport_offset + 1]]),
                        u16::from_be_bytes([data[transport_offset + 2], data[transport_offset + 3]]),
                    )
                } else {
                    (0, 0)
                };

                Some(FlowKey {
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    protocol,
                })
            }
            _ => None,
        }
    }

    /// Build a human-readable one-line summary for the packet.
    fn build_summary(
        &self,
        fields: &[ParsedField],
        layers: &[String],
        raw_len: usize,
    ) -> String {
        let get = |name: &str| -> Option<String> {
            fields.iter().find(|f| f.name == name).map(|f| f.value.clone())
        };

        // Try to build a useful summary from the deepest layer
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

        // Fallback: use the deepest layer name
        let proto = layers.last().cloned().unwrap_or_else(|| "Unknown".into());
        let src = get("ip.src")
            .or_else(|| get("ipv6.src"))
            .unwrap_or_else(|| "?".into());
        let dst = get("ip.dst")
            .or_else(|| get("ipv6.dst"))
            .unwrap_or_else(|| "?".into());

        format!("{} {} → {} ({} bytes)", proto, src, dst, raw_len)
    }
}

impl Default for ProtocolDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decoder_creation() {
        let decoder = ProtocolDecoder::new();
        assert!(decoder.find_dissector("ethernet").is_some());
        assert!(decoder.find_dissector("ipv4").is_some());
        assert!(decoder.find_dissector("ipv6").is_some());
        assert!(decoder.find_dissector("tcp").is_some());
        assert!(decoder.find_dissector("udp").is_some());
        assert!(decoder.find_dissector("dns").is_some());
        assert!(decoder.find_dissector("http").is_some());
        assert!(decoder.find_dissector("tls").is_some());
    }

    #[test]
    fn test_decode_short_packet() {
        let decoder = ProtocolDecoder::new();
        let data = vec![0u8; 10]; // Smaller than Ethernet header (14 bytes)
        let res = decoder.decode(&data, 1000).expect("Should handle gracefully");
        assert!(res.summary.contains("Short frame"));
        assert_eq!(res.raw_length, 10);
    }

    #[test]
    fn test_decode_synthetic_ipv4_udp_packet() {
        let decoder = ProtocolDecoder::new();
        // Construct a synthetic Ethernet + IPv4 + UDP packet
        let mut packet = Vec::new();
        // Ethernet Header: Dst MAC (6), Src MAC (6), EtherType 0x0800 (IPv4)
        packet.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        packet.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        packet.extend_from_slice(&[0x08, 0x00]);

        // IPv4 Header: 20 bytes, UDP protocol = 17
        packet.push(0x45); // Version 4, IHL 5
        packet.push(0x00); // DSCP/ECN
        packet.extend_from_slice(&[0x00, 0x24]); // Total length: 36 (20 IP + 8 UDP + 8 payload)
        packet.extend_from_slice(&[0x12, 0x34]); // Identification
        packet.extend_from_slice(&[0x40, 0x00]); // Flags (DF) + Fragment offset
        packet.push(64); // TTL
        packet.push(17); // Protocol: UDP
        packet.extend_from_slice(&[0x00, 0x00]); // Checksum dummy
        packet.extend_from_slice(&[192, 168, 1, 10]); // Src IP
        packet.extend_from_slice(&[8, 8, 8, 8]); // Dst IP

        // UDP Header: 8 bytes
        packet.extend_from_slice(&[0x1f, 0x90]); // Src port: 8080
        packet.extend_from_slice(&[0x00, 0x35]); // Dst port: 53 (DNS)
        packet.extend_from_slice(&[0x00, 0x10]); // Length: 16 (8 header + 8 payload)
        packet.extend_from_slice(&[0x00, 0x00]); // Checksum

        // Payload
        packet.extend_from_slice(b"testdata");

        let decoded = decoder.decode(&packet, 123456789).expect("Decode should succeed");
        assert_eq!(decoded.layers, vec!["Ethernet", "IPv4", "UDP"]);
        assert_eq!(decoded.raw_length, packet.len());
        assert!(decoded.fields.iter().any(|f| f.name == "ip.src" && f.value == "192.168.1.10"));
        assert!(decoded.fields.iter().any(|f| f.name == "ip.dst" && f.value == "8.8.8.8"));
        assert!(decoded.fields.iter().any(|f| f.name == "udp.src_port" && f.value == "8080"));
        assert!(decoded.fields.iter().any(|f| f.name == "udp.dst_port" && f.value == "53"));
    }
}

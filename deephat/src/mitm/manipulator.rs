//! Orcas-Territory by Khajumsanjog — Active Traffic Manipulation Engine
//!
//! Provides rule-based traffic manipulation, header rewriting, packet injection,
//! and filtering for active MITM security testing.

use crate::types::{DecodedPacket, ParsedField, ProtocolLayer};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Action {
    Inject(Vec<u8>),               // Append raw bytes to payload
    ReplaceHeader(String, String), // Replace HTTP header or field value
    Drop,                          // Silently drop the packet
    ModifyTtl(u8),                 // Change IP TTL
    SpoofSource(String),           // Change source IP
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManipulationRule {
    pub name: String,
    pub match_criteria: MatchCriteria,
    pub action: Action,
    pub priority: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MatchCriteria {
    pub url_contains: Option<String>,
    pub user_agent: Option<String>,
    pub tls_sni: Option<String>,
    pub dns_query: Option<String>,
    pub src_ip: Option<String>,
    pub dst_port: Option<u16>,
}

#[derive(Debug, Clone, Default)]
pub struct TrafficManipulator {
    rules: Vec<ManipulationRule>,
}

impl TrafficManipulator {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    pub fn add_rule(&mut self, rule: ManipulationRule) {
        self.rules.push(rule);
        self.rules.sort_by(|a, b| b.priority.cmp(&a.priority));
    }

    pub fn rules(&self) -> &[ManipulationRule] {
        &self.rules
    }

    pub fn clear_rules(&mut self) {
        self.rules.clear();
    }

    /// Applies matching rules to a decoded packet.
    /// Returns Some(modified_packet) or None if the packet should be dropped.
    pub fn process(&self, mut packet: DecodedPacket) -> Option<DecodedPacket> {
        for rule in &self.rules {
            if self.matches(&packet, &rule.match_criteria) {
                match &rule.action {
                    Action::Drop => return None,

                    Action::Inject(payload) => {
                        if let Some(text) = &mut packet.payload_text {
                            if let Ok(s) = std::str::from_utf8(payload) {
                                text.push_str(s);
                            }
                        }
                        packet.raw_length += payload.len();
                    }

                    Action::ReplaceHeader(key, value) => {
                        let mut replaced = false;
                        for f in &mut packet.fields {
                            if f.name.eq_ignore_ascii_case(key) {
                                f.value = value.clone();
                                replaced = true;
                            }
                        }
                        if !replaced {
                            packet.fields.push(ParsedField {
                                name: key.clone(),
                                value: value.clone(),
                                offset: 0,
                                length: value.len(),
                                layer: ProtocolLayer::Application,
                            });
                        }
                    }

                    Action::SpoofSource(new_ip) => {
                        packet.set_source_ip(new_ip);
                    }

                    Action::ModifyTtl(ttl) => {
                        packet.set_ttl(*ttl);
                    }
                }
            }
        }
        Some(packet)
    }

    fn matches(&self, packet: &DecodedPacket, criteria: &MatchCriteria) -> bool {
        if let Some(sni) = &criteria.tls_sni {
            if !packet.tls_sni().as_deref().map(|s| s.contains(sni)).unwrap_or(false) {
                return false;
            }
        }
        if let Some(ua) = &criteria.user_agent {
            if !packet.http_user_agent().as_deref().map(|u| u.contains(ua)).unwrap_or(false) {
                return false;
            }
        }
        if let Some(url_part) = &criteria.url_contains {
            if !packet.http_uri().as_deref().map(|u| u.contains(url_part)).unwrap_or(false) {
                return false;
            }
        }
        if let Some(dns_target) = &criteria.dns_query {
            if !packet.dns_query().as_deref().map(|q| q.contains(dns_target)).unwrap_or(false) {
                return false;
            }
        }
        if let Some(src) = &criteria.src_ip {
            if !packet.get_field("ip.src").map(|s| s == src).unwrap_or(false) {
                return false;
            }
        }
        if let Some(port) = criteria.dst_port {
            let port_str = port.to_string();
            let matches_port = packet.get_field("tcp.dst_port").map(|p| p == port_str).unwrap_or(false)
                || packet.get_field("udp.dst_port").map(|p| p == port_str).unwrap_or(false);
            if !matches_port {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_traffic_manipulator_drop_and_spoof() {
        let mut manipulator = TrafficManipulator::new();
        manipulator.add_rule(ManipulationRule {
            name: "Drop Evil Host".into(),
            match_criteria: MatchCriteria {
                tls_sni: Some("evil.com".into()),
                ..Default::default()
            },
            action: Action::Drop,
            priority: 10,
        });

        manipulator.add_rule(ManipulationRule {
            name: "Spoof Internal".into(),
            match_criteria: MatchCriteria {
                url_contains: Some("/admin".into()),
                ..Default::default()
            },
            action: Action::SpoofSource("10.0.0.1".into()),
            priority: 5,
        });

        // Test 1: Drop
        let pkt1 = DecodedPacket {
            timestamp_ns: 0,
            fields: vec![ParsedField {
                name: "tls.sni".into(),
                value: "evil.com".into(),
                offset: 0,
                length: 8,
                layer: ProtocolLayer::Application,
            }],
            flow_key: None,
            summary: "TLS test".into(),
            layers: vec!["TLS".into()],
            raw_length: 100,
            raw_hex: None,
            payload_text: None,
        };
        assert!(manipulator.process(pkt1).is_none());

        // Test 2: Spoof
        let pkt2 = DecodedPacket {
            timestamp_ns: 0,
            fields: vec![
                ParsedField {
                    name: "http.uri".into(),
                    value: "/admin/dashboard".into(),
                    offset: 0,
                    length: 16,
                    layer: ProtocolLayer::Application,
                },
                ParsedField {
                    name: "ip.src".into(),
                    value: "192.168.1.50".into(),
                    offset: 0,
                    length: 12,
                    layer: ProtocolLayer::Network,
                },
            ],
            flow_key: None,
            summary: "HTTP test".into(),
            layers: vec!["HTTP".into()],
            raw_length: 200,
            raw_hex: None,
            payload_text: None,
        };

        let processed = manipulator.process(pkt2).expect("Should not be dropped");
        assert_eq!(processed.get_field("ip.src"), Some("10.0.0.1"));
    }
}

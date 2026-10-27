//! DeepHat — Shared type definitions used across all modules.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;

// ─── Flow Key (5-tuple) ──────────────────────────────────────────────────────

/// Identifies a unique network flow via the classic 5-tuple.
#[derive(Debug, Clone, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlowKey {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
}

impl fmt::Display for FlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{} → {}:{} [{}]",
            self.src_ip,
            self.src_port,
            self.dst_ip,
            self.dst_port,
            protocol_name(self.protocol),
        )
    }
}

/// Returns a human-readable protocol name for common IP protocol numbers.
pub fn protocol_name(proto: u8) -> &'static str {
    match proto {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        _ => "OTHER",
    }
}

// ─── Captured Packet ─────────────────────────────────────────────────────────

/// A raw packet captured from the wire.
#[derive(Debug, Clone)]
pub struct CapturedPacket {
    /// Nanosecond-precision timestamp (Unix epoch).
    pub timestamp_ns: u64,
    /// Raw packet bytes.
    pub data: Vec<u8>,
    /// Name of the interface the packet was captured on.
    pub iface: String,
}

// ─── Decoded Packet ──────────────────────────────────────────────────────────

/// A fully decoded packet with parsed fields and optional flow key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedPacket {
    pub timestamp_ns: u64,
    pub fields: Vec<ParsedField>,
    pub flow_key: Option<FlowKey>,
    pub summary: String,
    pub layers: Vec<String>,
    pub raw_length: usize,
    #[serde(default)]
    pub raw_hex: Option<String>,
    #[serde(default)]
    pub payload_text: Option<String>,
}

impl DecodedPacket {
    pub fn get_field(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|f| f.name == name).map(|f| f.value.as_str())
    }

    pub fn get_field_mut(&mut self, name: &str) -> Option<&mut ParsedField> {
        self.fields.iter_mut().find(|f| f.name == name)
    }

    pub fn set_field(&mut self, name: &str, value: String) {
        if let Some(f) = self.get_field_mut(name) {
            f.value = value;
        } else {
            self.fields.push(ParsedField {
                name: name.to_string(),
                value,
                offset: 0,
                length: 0,
                layer: ProtocolLayer::Application,
            });
        }
    }

    pub fn is_dns(&self) -> bool {
        self.layers.iter().any(|l| l.eq_ignore_ascii_case("dns"))
    }

    pub fn dns_query(&self) -> Option<String> {
        self.get_field("dns.query_name")
            .or_else(|| self.get_field("dns.query"))
            .map(|s| s.to_string())
    }

    pub fn is_tls_handshake(&self) -> bool {
        self.layers.iter().any(|l| l.eq_ignore_ascii_case("tls"))
    }

    pub fn tls_sni(&self) -> Option<String> {
        self.get_field("tls.sni").map(|s| s.to_string())
    }

    pub fn http_user_agent(&self) -> Option<String> {
        self.get_field("http.user_agent").map(|s| s.to_string())
    }

    pub fn http_uri(&self) -> Option<String> {
        self.get_field("http.uri")
            .or_else(|| self.get_field("http.url"))
            .or_else(|| self.get_field("http.path"))
            .map(|s| s.to_string())
    }

    pub fn is_tls(&self) -> bool {
        self.layers.iter().any(|l| l.eq_ignore_ascii_case("tls"))
    }

    pub fn http_method(&self) -> Option<&str> {
        self.get_field("http.method")
    }

    pub fn http_host(&self) -> Option<&str> {
        self.get_field("http.host")
    }

    pub fn http_path(&self) -> Option<&str> {
        self.get_field("http.url")
            .or_else(|| self.get_field("http.uri"))
            .or_else(|| self.get_field("http.path"))
    }

    pub fn http_url(&self) -> Option<String> {
        let scheme = if self.is_tls() { "https" } else { "http" };
        let host = self.http_host().unwrap_or("localhost");
        let path = self.http_path().unwrap_or("/");
        Some(format!("{}://{}{}", scheme, host, path))
    }

    pub fn http_query(&self) -> Option<String> {
        if let Some(path) = self.http_path() {
            if let Some(pos) = path.find('?') {
                return Some(path[pos + 1..].to_string());
            }
        }
        None
    }

    pub fn http_body(&self) -> Option<&str> {
        self.get_field("http.body")
            .or_else(|| self.payload_text.as_deref())
    }

    pub fn is_response(&self) -> bool {
        self.get_field("http.response").is_some()
    }

    pub fn get_header(&self, name: &str) -> Option<String> {
        let direct_key = format!("http.{}", name.to_lowercase().replace('-', "_"));
        if let Some(val) = self.get_field(&direct_key) {
            return Some(val.to_string());
        }
        let header_key = format!("http.header.{}", name.to_lowercase());
        if let Some(val) = self.get_field(&header_key) {
            return Some(val.to_string());
        }
        // Fallback search through payload text if available
        if let Some(ref text) = self.payload_text {
            for line in text.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case(name) {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
        None
    }

    pub fn source_ip(&self) -> IpAddr {
        if let Some(flow) = &self.flow_key {
            return flow.src_ip;
        }
        if let Some(s) = self.get_field("ip.src").or_else(|| self.get_field("ipv6.src")) {
            if let Ok(ip) = s.parse::<IpAddr>() {
                return ip;
            }
        }
        IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))
    }

    pub fn dest_ip(&self) -> IpAddr {
        if let Some(flow) = &self.flow_key {
            return flow.dst_ip;
        }
        if let Some(s) = self.get_field("ip.dst").or_else(|| self.get_field("ipv6.dst")) {
            if let Ok(ip) = s.parse::<IpAddr>() {
                return ip;
            }
        }
        IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))
    }

    pub fn source_addr(&self) -> String {
        let ip = self.get_field("ip.src")
            .or_else(|| self.get_field("ipv6.src"))
            .unwrap_or("0.0.0.0");
        let port = self.get_field("tcp.src_port")
            .or_else(|| self.get_field("udp.src_port"));
        if let Some(p) = port {
            format!("{}:{}", ip, p)
        } else {
            ip.to_string()
        }
    }

    pub fn dest_addr(&self) -> String {
        let ip = self.get_field("ip.dst")
            .or_else(|| self.get_field("ipv6.dst"))
            .unwrap_or("0.0.0.0");
        let port = self.get_field("tcp.dst_port")
            .or_else(|| self.get_field("udp.dst_port"));
        if let Some(p) = port {
            format!("{}:{}", ip, p)
        } else {
            ip.to_string()
        }
    }

    pub fn set_source_ip(&mut self, new_ip: &str) {
        self.set_field("ip.src", new_ip.to_string());
    }

    pub fn set_ttl(&mut self, ttl: u8) {
        self.set_field("ip.ttl", ttl.to_string());
    }
}

/// A single parsed field from a protocol dissector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedField {
    pub name: String,
    pub value: String,
    pub offset: usize,
    pub length: usize,
    pub layer: ProtocolLayer,
}

/// Enumeration of OSI-model-inspired protocol layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolLayer {
    Link,
    Network,
    Transport,
    Application,
}

impl fmt::Display for ProtocolLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Link => write!(f, "Link"),
            Self::Network => write!(f, "Network"),
            Self::Transport => write!(f, "Transport"),
            Self::Application => write!(f, "Application"),
        }
    }
}

// ─── Flow Record ─────────────────────────────────────────────────────────────

/// Aggregated statistics for a single network flow.
#[derive(Debug, Clone, Serialize)]
pub struct FlowRecord {
    pub key: FlowKey,
    pub start_time: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub packet_count: u64,
    pub byte_count: u64,
    pub flags_seen: Vec<String>,
    pub application_protocol: Option<String>,
    pub metadata: FlowMetadata,
}

/// Human-readable metadata extracted from the flow (URLs, domains, etc.).
#[derive(Debug, Clone, Default, Serialize)]
pub struct FlowMetadata {
    pub dns_queries: Vec<String>,
    pub http_hosts: Vec<String>,
    pub http_urls: Vec<String>,
    pub http_user_agents: Vec<String>,
    pub tls_sni: Option<String>,
    pub tls_fingerprint: Option<String>,
    pub content_types: Vec<String>,
}

// ─── Anomaly ─────────────────────────────────────────────────────────────────

/// Severity levels for detected anomalies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Info => write!(f, "INFO"),
            Self::Warning => write!(f, "WARNING"),
            Self::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// An anomaly detected by the analysis engine.
#[derive(Debug, Clone, Serialize)]
pub struct Anomaly {
    pub id: uuid::Uuid,
    pub timestamp: DateTime<Utc>,
    pub severity: Severity,
    pub category: String,
    pub description: String,
    pub flow_key: Option<FlowKey>,
    pub evidence: Vec<String>,
}

// ─── Capture Stats ───────────────────────────────────────────────────────────

/// Live statistics about the capture session.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CaptureStats {
    pub packets_captured: u64,
    pub packets_dropped: u64,
    pub bytes_captured: u64,
    pub active_flows: u64,
    pub anomalies_detected: u64,
    pub uptime_secs: f64,
}

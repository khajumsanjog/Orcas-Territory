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

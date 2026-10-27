//! DeepHat — Intelligence Layer
//!
//! Real-time flow correlation, behavioral profiling, and anomaly detection.
//! This module tracks 5-tuple flows, correlates user sessions via IP + MAC +
//! TLS fingerprints, and flags suspicious patterns (DNS tunneling, data
//! exfiltration spikes, port scans).

use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use dashmap::DashMap;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::config::AnalysisConfig;
use crate::types::*;

// ─── Flow Tracker ────────────────────────────────────────────────────────────

/// Tracks active network flows in a lock-free concurrent map.
pub struct FlowTracker {
    /// Active flows keyed by 5-tuple.
    flows: Arc<DashMap<FlowKey, FlowState>>,
    config: AnalysisConfig,
}

/// Internal mutable state for a single flow.
#[derive(Debug, Clone)]
struct FlowState {
    pub record: FlowRecord,
    /// Rolling byte counts per second for rate detection.
    pub byte_rate_history: Vec<u64>,
    /// Count of unique destination ports (for port scan detection).
    pub dst_ports_seen: Vec<u16>,
}

impl FlowTracker {
    pub fn new(config: &AnalysisConfig) -> Self {
        Self {
            flows: Arc::new(DashMap::with_capacity(config.max_flows)),
            config: config.clone(),
        }
    }

    /// Update (or create) the flow associated with a decoded packet.
    pub fn update(&self, packet: &DecodedPacket) {
        let flow_key = match &packet.flow_key {
            Some(k) => k.clone(),
            None => return,
        };

        let now = Utc::now();

        self.flows
            .entry(flow_key.clone())
            .and_modify(|state| {
                state.record.last_seen = now;
                state.record.packet_count += 1;
                state.record.byte_count += packet.raw_length as u64;

                // Accumulate metadata
                Self::extract_metadata(packet, &mut state.record.metadata);

                // Track byte rate
                state.byte_rate_history.push(packet.raw_length as u64);
                if state.byte_rate_history.len() > 300 {
                    state.byte_rate_history.remove(0);
                }

                // Track destination ports for port-scan detection
                if !state.dst_ports_seen.contains(&flow_key.dst_port)
                    && state.dst_ports_seen.len() < 1000
                {
                    state.dst_ports_seen.push(flow_key.dst_port);
                }
            })
            .or_insert_with(|| {
                let mut metadata = FlowMetadata::default();
                Self::extract_metadata(packet, &mut metadata);

                // Detect application protocol from the deepest layer
                let app_proto = packet
                    .layers
                    .last()
                    .cloned();

                FlowState {
                    record: FlowRecord {
                        key: flow_key.clone(),
                        start_time: now,
                        last_seen: now,
                        packet_count: 1,
                        byte_count: packet.raw_length as u64,
                        flags_seen: Vec::new(),
                        application_protocol: app_proto,
                        metadata,
                    },
                    byte_rate_history: vec![packet.raw_length as u64],
                    dst_ports_seen: vec![flow_key.dst_port],
                }
            });
    }

    /// Extract user-readable metadata from parsed fields into the flow record.
    fn extract_metadata(packet: &DecodedPacket, meta: &mut FlowMetadata) {
        for field in &packet.fields {
            match field.name.as_str() {
                "dns.query_name" => {
                    if !meta.dns_queries.contains(&field.value) {
                        meta.dns_queries.push(field.value.clone());
                    }
                }
                "http.host" => {
                    if !meta.http_hosts.contains(&field.value) {
                        meta.http_hosts.push(field.value.clone());
                    }
                }
                "http.url" => {
                    if !meta.http_urls.contains(&field.value) {
                        meta.http_urls.push(field.value.clone());
                    }
                }
                "http.user_agent" => {
                    if !meta.http_user_agents.contains(&field.value) {
                        meta.http_user_agents.push(field.value.clone());
                    }
                }
                "tls.sni" => {
                    meta.tls_sni = Some(field.value.clone());
                }
                "tls.fingerprint" => {
                    meta.tls_fingerprint = Some(field.value.clone());
                }
                "http.content_type" => {
                    if !meta.content_types.contains(&field.value) {
                        meta.content_types.push(field.value.clone());
                    }
                }
                _ => {}
            }
        }
    }

    /// Get all active flow records.
    pub fn active_flows(&self) -> Vec<FlowRecord> {
        self.flows
            .iter()
            .map(|entry| entry.value().record.clone())
            .collect()
    }

    /// Get the number of active flows.
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    /// Expire flows that haven't been seen within the timeout window.
    pub fn expire_stale_flows(&self) -> Vec<FlowRecord> {
        let now = Utc::now();
        let timeout = chrono::Duration::seconds(self.config.flow_timeout_secs as i64);
        let mut expired = Vec::new();

        self.flows.retain(|_key, state| {
            if now - state.record.last_seen > timeout {
                expired.push(state.record.clone());
                false
            } else {
                true
            }
        });

        expired
    }

    /// Get flow state reference for anomaly checking.
    fn get_flow_state(&self, key: &FlowKey) -> Option<dashmap::mapref::one::Ref<'_, FlowKey, FlowState>> {
        self.flows.get(key)
    }
}

// ─── Anomaly Detector ────────────────────────────────────────────────────────

/// Detects anomalous traffic patterns and sensitive data leaks.
pub struct AnomalyDetector {
    config: AnalysisConfig,
    /// Baseline DNS query lengths for tunneling detection.
    dns_query_length_baseline: Vec<f64>,
    /// Byte rate baselines per source IP.
    byte_rate_baselines: HashMap<String, Vec<f64>>,
    /// Port scan tracking: src_ip → set of dst_ports in recent window.
    port_scan_tracker: HashMap<String, Vec<u16>>,
    /// Defensive secrets and DLP sentinel engine
    pub secrets_sentinel: crate::analysis::secrets_sentinel::SecretsSentinel,
}

impl AnomalyDetector {
    pub fn new(config: &AnalysisConfig) -> Self {
        let (secrets_sentinel, _) = crate::analysis::secrets_sentinel::SecretsSentinel::new();
        Self {
            config: config.clone(),
            dns_query_length_baseline: Vec::new(),
            byte_rate_baselines: HashMap::new(),
            port_scan_tracker: HashMap::new(),
            secrets_sentinel,
        }
    }

    /// Analyze a decoded packet for anomalies and security vulnerabilities.
    pub fn analyze(
        &mut self,
        packet: &DecodedPacket,
        flow_tracker: &FlowTracker,
    ) -> Vec<Anomaly> {
        let mut anomalies = Vec::new();

        // 1. Secrets & Data Leak Sentinel
        let secret_alerts = self.secrets_sentinel.analyze(packet);
        for alert in secret_alerts {
            anomalies.push(alert.to_anomaly());
        }

        if self.config.detect_dns_tunneling {
            if let Some(a) = self.check_dns_tunneling(packet) {
                anomalies.push(a);
            }
        }

        if self.config.detect_exfiltration {
            if let Some(a) = self.check_data_exfiltration(packet, flow_tracker) {
                anomalies.push(a);
            }
        }

        if self.config.detect_port_scan {
            if let Some(a) = self.check_port_scan(packet) {
                anomalies.push(a);
            }
        }

        anomalies
    }

    /// DNS Tunneling Detection
    ///
    /// DNS tunneling encodes data in DNS queries, resulting in unusually long
    /// subdomain labels and high query entropy.
    fn check_dns_tunneling(&mut self, packet: &DecodedPacket) -> Option<Anomaly> {
        let dns_name = packet
            .fields
            .iter()
            .find(|f| f.name == "dns.query_name")?;

        let query = &dns_name.value;
        let labels: Vec<&str> = query.split('.').collect();

        // Heuristic 1: Unusually long labels (normal labels are typically < 20 chars)
        let max_label_len = labels.iter().map(|l| l.len()).max().unwrap_or(0);

        // Heuristic 2: Many subdomains (> 4 levels is suspicious)
        let label_count = labels.len();

        // Heuristic 3: High entropy in the query name
        let entropy = self.calculate_entropy(query);

        // Update baseline
        self.dns_query_length_baseline.push(query.len() as f64);
        if self.dns_query_length_baseline.len() > 1000 {
            self.dns_query_length_baseline.remove(0);
        }

        let is_suspicious = max_label_len > 30
            || (label_count > 5 && entropy > 3.5)
            || query.len() > 100;

        if is_suspicious {
            Some(Anomaly {
                id: uuid::Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::Warning,
                category: "DNS Tunneling".to_string(),
                description: format!(
                    "Suspicious DNS query detected: '{}' (label_len={}, labels={}, entropy={:.2})",
                    query, max_label_len, label_count, entropy
                ),
                flow_key: packet.flow_key.clone(),
                evidence: vec![
                    format!("Query: {}", query),
                    format!("Max label length: {}", max_label_len),
                    format!("Entropy: {:.2}", entropy),
                ],
            })
        } else {
            None
        }
    }

    /// Data Exfiltration Detection
    ///
    /// Flags flows with unusually high outbound byte rates compared to baseline.
    fn check_data_exfiltration(
        &mut self,
        packet: &DecodedPacket,
        flow_tracker: &FlowTracker,
    ) -> Option<Anomaly> {
        let flow_key = packet.flow_key.as_ref()?;
        let flow_state = flow_tracker.get_flow_state(flow_key)?;

        let total_bytes = flow_state.record.byte_count;
        let duration_secs = (flow_state.record.last_seen - flow_state.record.start_time)
            .num_seconds()
            .max(1) as f64;
        let byte_rate = total_bytes as f64 / duration_secs;

        let src_key = flow_key.src_ip.to_string();
        let baseline = self
            .byte_rate_baselines
            .entry(src_key.clone())
            .or_default();

        baseline.push(byte_rate);
        if baseline.len() > 100 {
            baseline.remove(0);
        }

        // Only flag after we have enough baseline data
        if baseline.len() < 10 {
            return None;
        }

        let mean = baseline.iter().sum::<f64>() / baseline.len() as f64;
        let variance = baseline
            .iter()
            .map(|x| (x - mean).powi(2))
            .sum::<f64>()
            / baseline.len() as f64;
        let stddev = variance.sqrt();

        // Flag if current rate is > 3 standard deviations above mean
        let threshold = mean + 3.0 * stddev;

        if byte_rate > threshold && byte_rate > 1_000_000.0 {
            // >1 MB/s minimum
            Some(Anomaly {
                id: uuid::Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::Critical,
                category: "Data Exfiltration".to_string(),
                description: format!(
                    "Abnormal outbound data rate from {}: {:.2} MB/s (baseline: {:.2} MB/s ± {:.2})",
                    flow_key.src_ip,
                    byte_rate / 1_000_000.0,
                    mean / 1_000_000.0,
                    stddev / 1_000_000.0,
                ),
                flow_key: Some(flow_key.clone()),
                evidence: vec![
                    format!("Current rate: {:.2} bytes/s", byte_rate),
                    format!("Baseline mean: {:.2} bytes/s", mean),
                    format!("Threshold: {:.2} bytes/s", threshold),
                    format!("Total bytes: {}", total_bytes),
                ],
            })
        } else {
            None
        }
    }

    /// Port Scan Detection
    ///
    /// Flags sources that contact an unusually large number of distinct destination ports.
    fn check_port_scan(&mut self, packet: &DecodedPacket) -> Option<Anomaly> {
        let flow_key = packet.flow_key.as_ref()?;
        let src_key = flow_key.src_ip.to_string();

        let ports = self
            .port_scan_tracker
            .entry(src_key.clone())
            .or_default();

        if !ports.contains(&flow_key.dst_port) {
            ports.push(flow_key.dst_port);
        }

        // Flag if > 50 unique ports contacted
        let port_threshold = 50;
        if ports.len() > port_threshold {
            let anomaly = Anomaly {
                id: uuid::Uuid::new_v4(),
                timestamp: Utc::now(),
                severity: Severity::Warning,
                category: "Port Scan".to_string(),
                description: format!(
                    "Possible port scan from {}: {} unique destination ports contacted",
                    flow_key.src_ip,
                    ports.len()
                ),
                flow_key: Some(flow_key.clone()),
                evidence: vec![
                    format!("Source: {}", flow_key.src_ip),
                    format!("Unique ports: {}", ports.len()),
                    format!(
                        "Sample ports: {:?}",
                        &ports[..std::cmp::min(10, ports.len())]
                    ),
                ],
            };

            // Reset to avoid repeated alerts
            ports.clear();

            Some(anomaly)
        } else {
            None
        }
    }

    /// Calculate Shannon entropy of a string (used for DNS tunneling detection).
    fn calculate_entropy(&self, s: &str) -> f64 {
        if s.is_empty() {
            return 0.0;
        }

        let mut freq = HashMap::new();
        for c in s.chars() {
            *freq.entry(c).or_insert(0u64) += 1;
        }

        let len = s.len() as f64;
        freq.values()
            .map(|&count| {
                let p = count as f64 / len;
                -p * p.log2()
            })
            .sum()
    }
}

// ─── Intelligence Engine ─────────────────────────────────────────────────────

/// The main intelligence engine that ties together flow tracking and anomaly
/// detection.  Runs as an async task consuming decoded packets.
pub struct IntelligenceEngine {
    pub flow_tracker: Arc<FlowTracker>,
    anomaly_detector: AnomalyDetector,
    anomaly_log: Vec<Anomaly>,
}

impl IntelligenceEngine {
    pub fn new(config: &AnalysisConfig) -> Self {
        Self {
            flow_tracker: Arc::new(FlowTracker::new(config)),
            anomaly_detector: AnomalyDetector::new(config),
            anomaly_log: Vec::new(),
        }
    }

    /// Process a single decoded packet: update flows and check for anomalies.
    pub fn process(&mut self, packet: &DecodedPacket) -> Vec<Anomaly> {
        self.flow_tracker.update(packet);
        let anomalies = self.anomaly_detector.analyze(packet, &self.flow_tracker);

        for a in &anomalies {
            match a.severity {
                Severity::Critical => warn!("🚨 {}: {}", a.category, a.description),
                Severity::Warning => warn!("⚠️  {}: {}", a.category, a.description),
                Severity::Info => info!("ℹ️  {}: {}", a.category, a.description),
            }
        }

        self.anomaly_log.extend(anomalies.clone());
        anomalies
    }

    /// Run the intelligence engine as an async consumer of decoded packets.
    pub async fn run(
        mut self,
        mut rx: mpsc::Receiver<DecodedPacket>,
        anomaly_tx: mpsc::Sender<Anomaly>,
    ) {
        info!("Intelligence engine started");

        let mut expire_interval = tokio::time::interval(tokio::time::Duration::from_secs(30));

        loop {
            tokio::select! {
                Some(packet) = rx.recv() => {
                    let anomalies = self.process(&packet);
                    for a in anomalies {
                        let _ = anomaly_tx.send(a).await;
                    }
                }
                _ = expire_interval.tick() => {
                    let expired = self.flow_tracker.expire_stale_flows();
                    if !expired.is_empty() {
                        info!("Expired {} stale flows", expired.len());
                    }
                }
            }
        }
    }

    /// Get all detected anomalies.
    pub fn anomalies(&self) -> &[Anomaly] {
        &self.anomaly_log
    }

    /// Get current flow count.
    pub fn flow_count(&self) -> usize {
        self.flow_tracker.flow_count()
    }

    /// Get all active flow records.
    pub fn active_flows(&self) -> Vec<FlowRecord> {
        self.flow_tracker.active_flows()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AnalysisConfig;
    use crate::types::{DecodedPacket, FlowKey, ParsedField, ProtocolLayer};
    use std::net::IpAddr;

    #[test]
    fn test_entropy_calculation() {
        let detector = AnomalyDetector::new(&AnalysisConfig::default());
        // Empty string has 0 entropy
        assert_eq!(detector.calculate_entropy(""), 0.0);

        // Repetitive single character has 0 entropy
        assert_eq!(detector.calculate_entropy("aaaaaaa"), 0.0);

        // Random-looking domain label has high entropy
        let high_ent = detector.calculate_entropy("a8f9c1d2e3b4a5");
        assert!(high_ent > 3.0);
    }

    #[test]
    fn test_flow_tracking_lifecycle() {
        let tracker = FlowTracker::new(&AnalysisConfig::default());
        let key = FlowKey {
            src_ip: "192.168.1.100".parse().unwrap(),
            dst_ip: "1.1.1.1".parse().unwrap(),
            src_port: 45678,
            dst_port: 443,
            protocol: 6,
        };

        let decoded = DecodedPacket {
            timestamp_ns: 1_000_000_000,
            fields: vec![],
            flow_key: Some(key.clone()),
            summary: "TCP 45678 -> 443".into(),
            layers: vec!["Ethernet".into(), "IPv4".into(), "TCP".into()],
            raw_length: 128,
            raw_hex: None,
            payload_text: None,
        };

        tracker.update(&decoded);
        assert_eq!(tracker.flow_count(), 1);

        let flows = tracker.active_flows();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].packet_count, 1);
        assert_eq!(flows[0].byte_count, 128);

        // Second packet updates counts
        let decoded2 = DecodedPacket {
            timestamp_ns: 2_000_000_000,
            fields: vec![],
            flow_key: Some(key.clone()),
            summary: "TCP 45678 -> 443".into(),
            layers: vec!["Ethernet".into(), "IPv4".into(), "TCP".into()],
            raw_length: 256,
            raw_hex: None,
            payload_text: None,
        };
        tracker.update(&decoded2);
        let flows = tracker.active_flows();
        assert_eq!(flows[0].packet_count, 2);
        assert_eq!(flows[0].byte_count, 384);
    }

    #[test]
    fn test_dns_tunneling_detection() {
        let config = AnalysisConfig {
            detect_dns_tunneling: true,
            ..Default::default()
        };
        let mut engine = IntelligenceEngine::new(&config);

        // Suspiciously long DNS tunnel query
        let tunnel_query = "v2-base64data-exfiltration-payload-encoded-stream-segment.subdomain.attacker-c2.evil.com";
        let pkt = DecodedPacket {
            timestamp_ns: 1000000000,
            raw_length: 200,
            layers: vec!["Ethernet".into(), "IPv4".into(), "UDP".into(), "DNS".into()],
            fields: vec![
                ParsedField {
                    name: "dns.query_name".into(),
                    value: tunnel_query.into(),
                    offset: 0,
                    length: tunnel_query.len(),
                    layer: ProtocolLayer::Application,
                },
            ],
            flow_key: None,
            summary: format!("DNS Query {}", tunnel_query),
            raw_hex: None,
            payload_text: None,
        };

        let anomalies = engine.process(&pkt);
        assert!(!anomalies.is_empty());
        assert_eq!(anomalies[0].category, "DNS Tunneling");
    }

    #[test]
    fn test_port_scan_detection() {
        let config = AnalysisConfig {
            detect_port_scan: true,
            ..Default::default()
        };
        let mut engine = IntelligenceEngine::new(&config);

        let mut anomalies = Vec::new();
        // Port scan threshold in check_port_scan is > 50 ports
        let src_ip: IpAddr = "10.10.10.5".parse().unwrap();
        let target_ip: IpAddr = "192.168.1.1".parse().unwrap();

        for port in 1..=55 {
            let key = FlowKey {
                src_ip,
                dst_ip: target_ip,
                src_port: 50000,
                dst_port: port,
                protocol: 6,
            };

            let pkt = DecodedPacket {
                timestamp_ns: 1_000_000_000 + (port as u64) * 10_000,
                raw_length: 64,
                layers: vec!["Ethernet".into(), "IPv4".into(), "TCP".into()],
                fields: vec![],
                flow_key: Some(key),
                summary: format!("TCP SYN 50000 -> {}", port),
                raw_hex: None,
                payload_text: None,
            };

            anomalies.extend(engine.process(&pkt));
        }

        assert!(!anomalies.is_empty());
        assert!(anomalies.iter().any(|a| a.category == "Port Scan"));
    }
}

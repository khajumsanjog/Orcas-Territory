//! DeepHat — Intelligence Layer
//!
//! Flow correlation, behavioural profiling, anomaly detection, and credential
//! harvesting.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use dashmap::DashMap;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::analysis::credential_vault::CredentialVault;
use crate::config::AnalysisConfig;
use crate::types::*;

// ─── Flow Tracker ────────────────────────────────────────────────────────────

pub struct FlowTracker {
    flows: Arc<DashMap<FlowKey, FlowState>>,
    config: AnalysisConfig,
}

#[derive(Debug, Clone)]
struct FlowState {
    pub record: FlowRecord,
    pub byte_rate_history: Vec<u64>,
    pub dst_ports_seen: Vec<u16>,
}

impl FlowTracker {
    pub fn new(config: &AnalysisConfig) -> Self {
        Self {
            flows: Arc::new(DashMap::with_capacity(config.max_flows)),
            config: config.clone(),
        }
    }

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

                Self::extract_metadata(packet, &mut state.record.metadata);

                state.byte_rate_history.push(packet.raw_length as u64);
                if state.byte_rate_history.len() > 300 {
                    state.byte_rate_history.remove(0);
                }

                if !state.dst_ports_seen.contains(&flow_key.dst_port)
                    && state.dst_ports_seen.len() < 1000
                {
                    state.dst_ports_seen.push(flow_key.dst_port);
                }
            })
            .or_insert_with(|| {
                let mut metadata = FlowMetadata::default();
                Self::extract_metadata(packet, &mut metadata);

                let app_proto = packet.layers.last().cloned();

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

    pub fn active_flows(&self) -> Vec<FlowRecord> {
        self.flows.iter().map(|entry| entry.value().record.clone()).collect()
    }

    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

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

    fn get_flow_state(&self, key: &FlowKey) -> Option<dashmap::mapref::one::Ref<'_, FlowKey, FlowState>> {
        self.flows.get(key)
    }
}

// ─── Anomaly Detector ────────────────────────────────────────────────────────

pub struct AnomalyDetector {
    config: AnalysisConfig,
    dns_query_length_baseline: Vec<f64>,
    byte_rate_baselines: HashMap<String, Vec<f64>>,
    port_scan_tracker: HashMap<String, Vec<u16>>,
    pub secrets_sentinel: crate::analysis::secrets_sentinel::SecretsSentinel,
    pub vault: Arc<CredentialVault>,
}

impl AnomalyDetector {
    pub fn new(config: &AnalysisConfig, vault: Arc<CredentialVault>) -> Self {
        let (secrets_sentinel, _) = crate::analysis::secrets_sentinel::SecretsSentinel::new();
        Self {
            config: config.clone(),
            dns_query_length_baseline: Vec::new(),
            byte_rate_baselines: HashMap::new(),
            port_scan_tracker: HashMap::new(),
            secrets_sentinel,
            vault,
        }
    }

    pub fn analyze(&mut self, packet: &DecodedPacket, flow_tracker: &FlowTracker) -> Vec<Anomaly> {
        let mut anomalies = Vec::new();

        // Credential harvesting runs first — it is independent of the rest.
        self.vault.observe(packet);

        for alert in self.secrets_sentinel.analyze(packet) {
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

    fn check_dns_tunneling(&mut self, packet: &DecodedPacket) -> Option<Anomaly> {
        let dns_name = packet.fields.iter().find(|f| f.name == "dns.query_name")?;
        let query = &dns_name.value;
        let labels: Vec<&str> = query.split('.').collect();

        let max_label_len = labels.iter().map(|l| l.len()).max().unwrap_or(0);
        let label_count = labels.len();
        let entropy = self.calculate_entropy(query);

        self.dns_query_length_baseline.push(query.len() as f64);
        if self.dns_query_length_baseline.len() > 1000 {
            self.dns_query_length_baseline.remove(0);
        }

        let is_suspicious =
            max_label_len > 30 || (label_count > 5 && entropy > 3.5) || query.len() > 100;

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
        let baseline = self.byte_rate_baselines.entry(src_key).or_default();

        baseline.push(byte_rate);
        if baseline.len() > 100 {
            baseline.remove(0);
        }

        if baseline.len() < 10 {
            return None;
        }

        let mean = baseline.iter().sum::<f64>() / baseline.len() as f64;
        let variance = baseline.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / baseline.len() as f64;
        let stddev = variance.sqrt();
        let threshold = mean + 3.0 * stddev;

        if byte_rate > threshold && byte_rate > 1_000_000.0 {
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

    fn check_port_scan(&mut self, packet: &DecodedPacket) -> Option<Anomaly> {
        let flow_key = packet.flow_key.as_ref()?;
        let src_key = flow_key.src_ip.to_string();

        #[allow(unused_mut)]
        let mut ports = self.port_scan_tracker.entry(src_key).or_default();

        if !ports.contains(&flow_key.dst_port) {
            ports.push(flow_key.dst_port);
        }

        if ports.len() > 50 {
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
                    format!("Sample ports: {:?}", &ports[..std::cmp::min(10, ports.len())]),
                ],
            };

            ports.clear();
            Some(anomaly)
        } else {
            None
        }
    }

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

pub struct IntelligenceEngine {
    pub flow_tracker: Arc<FlowTracker>,
    anomaly_detector: AnomalyDetector,
    anomaly_log: Vec<Anomaly>,
    pub vault: Arc<CredentialVault>,
}

impl IntelligenceEngine {
    pub fn new(config: &AnalysisConfig, vault: Arc<CredentialVault>) -> Self {
        Self {
            flow_tracker: Arc::new(FlowTracker::new(config)),
            anomaly_detector: AnomalyDetector::new(config, Arc::clone(&vault)),
            anomaly_log: Vec::new(),
            vault,
        }
    }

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

    pub async fn run(mut self, mut rx: mpsc::Receiver<DecodedPacket>, anomaly_tx: mpsc::Sender<Anomaly>) {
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

    pub fn anomalies(&self) -> &[Anomaly] {
        &self.anomaly_log
    }

    pub fn flow_count(&self) -> usize {
        self.flow_tracker.flow_count()
    }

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

    fn engine(config: AnalysisConfig) -> IntelligenceEngine {
        let (vault, _rx) = CredentialVault::new();
        IntelligenceEngine::new(&config, vault)
    }

    #[test]
    fn test_entropy_calculation() {
        let e = engine(AnalysisConfig::default());
        let d = &e.anomaly_detector;
        assert_eq!(d.calculate_entropy(""), 0.0);
        assert_eq!(d.calculate_entropy("aaaaaaa"), 0.0);
        assert!(d.calculate_entropy("a8f9c1d2e3b4a5") > 3.0);
    }

    #[test]
    fn test_flow_tracking_lifecycle() {
        let e = engine(AnalysisConfig::default());
        let key = FlowKey {
            src_ip: "192.168.1.100".parse().unwrap(),
            dst_ip: "1.1.1.1".parse().unwrap(),
            src_port: 45678,
            dst_port: 443,
            protocol: 6,
        };
        let pkt = DecodedPacket {
            timestamp_ns: 1_000_000_000,
            fields: vec![],
            flow_key: Some(key.clone()),
            summary: "TCP".into(),
            layers: vec!["Ethernet".into(), "IPv4".into(), "TCP".into()],
            raw_length: 128,
            raw_hex: None,
            payload_text: None,
        };
        e.flow_tracker.update(&pkt);
        assert_eq!(e.flow_tracker.flow_count(), 1);
    }

    #[test]
    fn test_dns_tunneling_detection() {
        let config = AnalysisConfig {
            detect_dns_tunneling: true,
            ..Default::default()
        };
        let mut e = engine(config);
        let q = "v2-base64data-exfiltration-payload-encoded-stream-segment.subdomain.attacker-c2.evil.com";
        let pkt = DecodedPacket {
            timestamp_ns: 1_000_000_000,
            raw_length: 200,
            layers: vec!["Ethernet".into(), "IPv4".into(), "UDP".into(), "DNS".into()],
            fields: vec![ParsedField {
                name: "dns.query_name".into(),
                value: q.into(),
                offset: 0,
                length: q.len(),
                layer: ProtocolLayer::Application,
            }],
            flow_key: None,
            summary: format!("DNS Query {}", q),
            raw_hex: None,
            payload_text: None,
        };
        let a = e.process(&pkt);
        assert!(a.iter().any(|x| x.category == "DNS Tunneling"));
    }

    #[test]
    fn test_port_scan_detection() {
        let config = AnalysisConfig {
            detect_port_scan: true,
            ..Default::default()
        };
        let mut e = engine(config);
        let src_ip: IpAddr = "10.10.10.5".parse().unwrap();
        let target_ip: IpAddr = "192.168.1.1".parse().unwrap();
        let mut all = Vec::new();
        for port in 1..=55u16 {
            let pkt = DecodedPacket {
                timestamp_ns: 1_000_000_000 + (port as u64) * 10_000,
                raw_length: 64,
                layers: vec!["Ethernet".into(), "IPv4".into(), "TCP".into()],
                fields: vec![],
                flow_key: Some(FlowKey {
                    src_ip,
                    dst_ip: target_ip,
                    src_port: 50000,
                    dst_port: port,
                    protocol: 6,
                }),
                summary: "TCP SYN".into(),
                raw_hex: None,
                payload_text: None,
            };
            all.extend(e.process(&pkt));
        }
        assert!(all.iter().any(|a| a.category == "Port Scan"));
    }
}
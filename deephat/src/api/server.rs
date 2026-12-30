//! Orcas-Territory by Khajumsanjog — REST API & Web Dashboard Server
//!
//! Exposes live capture stats, packet streams, flow records, anomaly alerts,
//! and an embedded browser dashboard via Axum and GraphQL.

use std::sync::Arc;

use axum::{
    extract::State,
    http::StatusCode,
    response::{Html, Json},
    routing::{get, post},
    Router,
};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tower_http::cors::CorsLayer;
use tracing::info;

use crate::capture::engine::CaptureEngine;
use crate::config::ApiConfig;
use crate::types::{Anomaly, CaptureStats, DecodedPacket, FlowRecord};

use super::graphql::build_graphql_routes;

// ─── Shared State ────────────────────────────────────────────────────────────

/// Application state shared across all API and Dashboard handlers.
pub struct AppState {
    pub capture_engine: Arc<CaptureEngine>,
    pub packets: Arc<RwLock<Vec<DecodedPacket>>>,
    pub flow_records: Arc<RwLock<Vec<FlowRecord>>>,
    pub anomalies: Arc<RwLock<Vec<Anomaly>>>,
    pub stats: Arc<RwLock<CaptureStats>>,
    pub credentials: Arc<crate::analysis::credential_vault::CredentialVault>,
}

// ─── REST Responses ──────────────────────────────────────────────────────────

#[derive(Serialize)]
struct HealthResponse {
    status: String,
    application: String,
    version: String,
    uptime_secs: f64,
}

#[derive(Serialize)]
struct StatsResponse {
    packets_captured: u64,
    packets_dropped: u64,
    bytes_captured: u64,
    active_flows: u64,
    anomalies_detected: u64,
    uptime_secs: f64,
}

#[derive(Serialize)]
struct InterfacesResponse {
    interfaces: Vec<crate::capture::engine::InterfaceInfo>,
}

// ─── Server ──────────────────────────────────────────────────────────────────

/// Start the Web Dashboard and REST/GraphQL API server.
pub async fn start_server(config: &ApiConfig, state: Arc<AppState>) -> anyhow::Result<()> {
    let cors = CorsLayer::permissive();

    let graphql_routes = build_graphql_routes(Arc::clone(&state));

    let app = Router::new()
        .route("/", get(index_handler))
        .route("/health", get(health_handler))
        .route("/api/v1/stats", get(stats_handler))
        .route("/api/v1/packets", get(packets_handler))
        .route("/api/v1/flows", get(flows_handler))
        .route("/api/v1/anomalies", get(anomalies_handler))
        .route("/api/v1/interfaces", get(interfaces_handler))
        .merge(super::credentials_routes::router())
        .route("/api/v1/clean-data", post(clean_data_handler))
        .route("/api/v1/inject-packet", post(inject_packet_handler))
        .merge(graphql_routes)
        .layer(cors)
        .with_state(state);

    let addr = format!("{}:{}", config.host, config.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    info!("🐋 Orcas-Territory Web Dashboard listening on http://{}", addr);

    axum::serve(listener, app).await?;
    Ok(())
}

// ─── Handlers ────────────────────────────────────────────────────────────────

async fn index_handler() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn health_handler(
    State(state): State<Arc<AppState>>,
) -> Json<HealthResponse> {
    let stats = state.stats.read().await;
    Json(HealthResponse {
        status: "ok".into(),
        application: "Orcas-Territory by Khajumsanjog".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        uptime_secs: stats.uptime_secs,
    })
}

async fn stats_handler(
    State(state): State<Arc<AppState>>,
) -> Json<StatsResponse> {
    let stats = state.stats.read().await;
    Json(StatsResponse {
        packets_captured: stats.packets_captured,
        packets_dropped: stats.packets_dropped,
        bytes_captured: stats.bytes_captured,
        active_flows: stats.active_flows,
        anomalies_detected: stats.anomalies_detected,
        uptime_secs: stats.uptime_secs,
    })
}

async fn packets_handler(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<DecodedPacket>> {
    let pkts = state.packets.read().await;
    let slice_len = pkts.len().min(100);
    let start = pkts.len().saturating_sub(slice_len);
    Json(pkts[start..].to_vec())
}

async fn flows_handler(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<FlowRecord>> {
    let flows = state.flow_records.read().await;
    Json(flows.clone())
}

async fn anomalies_handler(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<Anomaly>> {
    let anomalies = state.anomalies.read().await;
    Json(anomalies.clone())
}

async fn interfaces_handler() -> Result<Json<InterfacesResponse>, (StatusCode, String)> {
    match CaptureEngine::list_interfaces() {
        Ok(ifaces) => Ok(Json(InterfacesResponse {
            interfaces: ifaces,
        })),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to list interfaces: {}", e),
        )),
    }
}

#[derive(Serialize)]
struct CleanDataResponse {
    status: String,
    files_removed: usize,
    freed_bytes: u64,
    directory: String,
}

async fn clean_data_handler() -> Json<CleanDataResponse> {
    let mut files_removed = 0;
    let mut freed_bytes = 0;
    let dirs = vec!["./data", "./deephat/data", "../data"];

    for dir in dirs {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("parquet") {
                    if let Ok(meta) = entry.metadata() {
                        freed_bytes += meta.len();
                    }
                    if std::fs::remove_file(path).is_ok() {
                        files_removed += 1;
                    }
                }
            }
        }
    }

    Json(CleanDataResponse {
        status: "ok".into(),
        files_removed,
        freed_bytes,
        directory: "./deephat/data".into(),
    })
}

#[derive(Deserialize)]
struct InjectPacketRequest {
    src_ip: String,
    dst_ip: String,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    protocol: String,
    summary: Option<String>,
    payload: String,
    ttl: Option<u8>,
}

#[derive(Serialize)]
struct InjectPacketResponse {
    status: String,
    message: String,
    packet_id: usize,
    injected_bytes: usize,
}

async fn inject_packet_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<InjectPacketRequest>,
) -> Json<InjectPacketResponse> {
    use std::time::SystemTime;
    let now_ns = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;

    let payload_bytes = req.payload.as_bytes();
    let raw_len = 54 + payload_bytes.len();
    let proto_upper = req.protocol.to_uppercase();

    let mut fields = Vec::new();
    fields.push(crate::types::ParsedField {
        name: "ip.src".into(),
        value: req.src_ip.clone(),
        offset: 12,
        length: 4,
        layer: crate::types::ProtocolLayer::Network,
    });
    fields.push(crate::types::ParsedField {
        name: "ip.dst".into(),
        value: req.dst_ip.clone(),
        offset: 16,
        length: 4,
        layer: crate::types::ProtocolLayer::Network,
    });
    if let Some(ttl) = req.ttl {
        fields.push(crate::types::ParsedField {
            name: "ip.ttl".into(),
            value: format!("{}", ttl),
            offset: 8,
            length: 1,
            layer: crate::types::ProtocolLayer::Network,
        });
    }
    if let Some(sp) = req.src_port {
        let name = if proto_upper == "UDP" || proto_upper == "DNS" { "udp.src_port" } else { "tcp.src_port" };
        fields.push(crate::types::ParsedField {
            name: name.into(),
            value: format!("{}", sp),
            offset: 20,
            length: 2,
            layer: crate::types::ProtocolLayer::Transport,
        });
    }
    if let Some(dp) = req.dst_port {
        let name = if proto_upper == "UDP" || proto_upper == "DNS" { "udp.dst_port" } else { "tcp.dst_port" };
        fields.push(crate::types::ParsedField {
            name: name.into(),
            value: format!("{}", dp),
            offset: 22,
            length: 2,
            layer: crate::types::ProtocolLayer::Transport,
        });
    }

    if proto_upper.contains("HTTP") {
        if req.payload.starts_with("GET") || req.payload.starts_with("POST") || req.payload.starts_with("PUT") {
            let mut parts = req.payload.split_whitespace();
            if let Some(method) = parts.next() {
                fields.push(crate::types::ParsedField {
                    name: "http.method".into(),
                    value: method.into(),
                    offset: 0,
                    length: method.len(),
                    layer: crate::types::ProtocolLayer::Application,
                });
            }
            if let Some(uri) = parts.next() {
                fields.push(crate::types::ParsedField {
                    name: "http.uri".into(),
                    value: uri.into(),
                    offset: 0,
                    length: uri.len(),
                    layer: crate::types::ProtocolLayer::Application,
                });
            }
        }
        fields.push(crate::types::ParsedField {
            name: "http.host".into(),
            value: req.dst_ip.clone(),
            offset: 0,
            length: req.dst_ip.len(),
            layer: crate::types::ProtocolLayer::Application,
        });
    } else if proto_upper.contains("DNS") {
        fields.push(crate::types::ParsedField {
            name: "dns.query_name".into(),
            value: if req.payload.trim().is_empty() { "injected.target.local".into() } else { req.payload.trim().into() },
            offset: 0,
            length: 0,
            layer: crate::types::ProtocolLayer::Application,
        });
    }

    let summary = req.summary.unwrap_or_else(|| {
        format!(
            "Injected {} from {}:{} to {}:{}",
            proto_upper,
            req.src_ip,
            req.src_port.unwrap_or(0),
            req.dst_ip,
            req.dst_port.unwrap_or(0)
        )
    });

    let hex_bytes = payload_bytes.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");

    let layers = match proto_upper.as_str() {
        "HTTP" => vec!["Ethernet".into(), "IPv4".into(), "TCP".into(), "HTTP".into()],
        "DNS" => vec!["Ethernet".into(), "IPv4".into(), "UDP".into(), "DNS".into()],
        "TLS" => vec!["Ethernet".into(), "IPv4".into(), "TCP".into(), "TLS".into()],
        "UDP" => vec!["Ethernet".into(), "IPv4".into(), "UDP".into()],
        "ICMP" => vec!["Ethernet".into(), "IPv4".into(), "ICMP".into()],
        _ => vec!["Ethernet".into(), "IPv4".into(), "TCP".into()],
    };

    let decoded = DecodedPacket {
        timestamp_ns: now_ns,
        fields,
        flow_key: None,
        summary,
        layers,
        raw_length: raw_len,
        raw_hex: Some(hex_bytes),
        payload_text: Some(req.payload.clone()),
    };

    let mut pkts = state.packets.write().await;
    pkts.push(decoded);
    let packet_id = pkts.len();

    let mut stats = state.stats.write().await;
    stats.packets_captured += 1;
    stats.bytes_captured += raw_len as u64;

    Json(InjectPacketResponse {
        status: "ok".into(),
        message: "Packet crafted and injected into live stream successfully!".into(),
        packet_id,
        injected_bytes: raw_len,
    })
}

// ─── Embedded Modern Web Dashboard ──────────────────────────────────────────

const INDEX_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Orcas-Territory by Khajumsanjog — Next-Gen Network Analyzer</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg: #07090e;
      --card-bg: rgba(15, 23, 42, 0.75);
      --card-border: rgba(255, 255, 255, 0.08);
      --card-hover: rgba(30, 41, 59, 0.8);
      --accent: #06b6d4;
      --accent-glow: rgba(6, 182, 212, 0.35);
      --primary: #6366f1;
      --success: #10b981;
      --warning: #f59e0b;
      --danger: #f43f5e;
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --font: 'Outfit', sans-serif;
      --mono: 'JetBrains Mono', monospace;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background-color: var(--bg);
      background-image: 
        radial-gradient(at 0% 0%, rgba(6, 182, 212, 0.12) 0px, transparent 50%),
        radial-gradient(at 100% 0%, rgba(99, 102, 241, 0.12) 0px, transparent 50%),
        radial-gradient(at 50% 100%, rgba(16, 185, 129, 0.08) 0px, transparent 50%);
      color: var(--text);
      font-family: var(--font);
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    header {
      background: rgba(11, 15, 25, 0.85);
      backdrop-filter: blur(20px);
      border-bottom: 1px solid var(--card-border);
      position: sticky;
      top: 0;
      z-index: 100;
      padding: 0.85rem 2rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 0.75rem;
    }
    .brand-icon {
      font-size: 2rem;
      filter: drop-shadow(0 0 12px var(--accent-glow));
    }
    .brand-title h1 {
      font-size: 1.35rem;
      font-weight: 800;
      background: linear-gradient(135deg, #38bdf8 0%, #818cf8 100%);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      letter-spacing: -0.02em;
    }
    .brand-title p {
      font-size: 0.75rem;
      color: var(--accent);
      font-weight: 600;
      letter-spacing: 0.08em;
      text-transform: uppercase;
    }
    .header-actions {
      display: flex;
      align-items: center;
      gap: 1rem;
    }
    .status-badge {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      background: rgba(16, 185, 129, 0.15);
      border: 1px solid rgba(16, 185, 129, 0.3);
      color: var(--success);
      padding: 0.35rem 0.85rem;
      border-radius: 9999px;
      font-size: 0.8rem;
      font-weight: 600;
    }
    .pulse-dot {
      width: 8px;
      height: 8px;
      background: var(--success);
      border-radius: 50%;
      box-shadow: 0 0 8px var(--success);
      animation: pulse 1.8s infinite;
    }
    @keyframes pulse {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.4; transform: scale(1.3); }
    }
    .btn {
      background: rgba(255, 255, 255, 0.06);
      border: 1px solid var(--card-border);
      color: var(--text);
      padding: 0.45rem 1rem;
      border-radius: 8px;
      font-size: 0.85rem;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      text-decoration: none;
      transition: all 0.2s ease;
    }
    .btn:hover {
      background: rgba(255, 255, 255, 0.12);
      border-color: var(--accent);
      transform: translateY(-1px);
    }
    .btn-primary {
      background: linear-gradient(135deg, var(--accent) 0%, var(--primary) 100%);
      color: #fff;
      border: none;
      box-shadow: 0 4px 14px var(--accent-glow);
    }
    .btn-primary:hover {
      opacity: 0.95;
      box-shadow: 0 6px 20px var(--accent-glow);
    }
    main {
      flex: 1;
      padding: 2rem;
      max-width: 1600px;
      width: 100%;
      margin: 0 auto;
      display: flex;
      flex-direction: column;
      gap: 1.75rem;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 1.25rem;
    }
    .kpi-card {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 14px;
      padding: 1.25rem 1.5rem;
      display: flex;
      flex-direction: column;
      gap: 0.5rem;
      backdrop-filter: blur(16px);
      transition: transform 0.2s ease, border-color 0.2s ease;
    }
    .kpi-card:hover {
      transform: translateY(-2px);
      border-color: rgba(6, 182, 212, 0.3);
    }
    .kpi-label {
      font-size: 0.8rem;
      color: var(--text-muted);
      font-weight: 500;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .kpi-value {
      font-size: 1.85rem;
      font-weight: 700;
      font-family: var(--mono);
      letter-spacing: -0.03em;
    }
    .kpi-sub {
      font-size: 0.75rem;
      color: var(--text-muted);
    }
    .tabs-nav {
      display: flex;
      gap: 0.5rem;
      border-bottom: 1px solid var(--card-border);
      padding-bottom: 0.5rem;
    }
    .tab-btn {
      background: transparent;
      border: none;
      color: var(--text-muted);
      padding: 0.6rem 1.25rem;
      border-radius: 8px;
      font-size: 0.9rem;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      transition: all 0.2s;
    }
    .tab-btn.active {
      background: rgba(6, 182, 212, 0.15);
      color: var(--accent);
      border: 1px solid rgba(6, 182, 212, 0.3);
    }
    .tab-pane {
      display: none;
      flex-direction: column;
      gap: 1.25rem;
    }
    .tab-pane.active {
      display: flex;
    }
    .card {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 14px;
      overflow: hidden;
      backdrop-filter: blur(16px);
    }
    .card-header {
      padding: 1rem 1.5rem;
      border-bottom: 1px solid var(--card-border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      background: rgba(255, 255, 255, 0.02);
    }
    .card-title {
      font-size: 1.05rem;
      font-weight: 700;
      display: flex;
      align-items: center;
      gap: 0.6rem;
    }
    .search-box {
      background: rgba(255, 255, 255, 0.05);
      border: 1px solid var(--card-border);
      border-radius: 8px;
      padding: 0.45rem 0.85rem;
      color: var(--text);
      font-size: 0.85rem;
      font-family: var(--font);
      outline: none;
      width: 280px;
      transition: border-color 0.2s;
    }
    .search-box:focus {
      border-color: var(--accent);
    }
    .table-container {
      overflow-x: auto;
      max-height: 520px;
      overflow-y: auto;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      text-align: left;
      font-size: 0.85rem;
    }
    th {
      background: rgba(15, 23, 42, 0.9);
      position: sticky;
      top: 0;
      padding: 0.85rem 1rem;
      color: var(--text-muted);
      font-weight: 600;
      border-bottom: 1px solid var(--card-border);
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }
    td {
      padding: 0.75rem 1rem;
      border-bottom: 1px solid rgba(255, 255, 255, 0.04);
      font-family: var(--mono);
      font-size: 0.8rem;
    }
    tr:hover td {
      background: rgba(255, 255, 255, 0.03);
    }
    .badge {
      display: inline-block;
      padding: 0.2rem 0.55rem;
      border-radius: 6px;
      font-size: 0.7rem;
      font-weight: 700;
      font-family: var(--font);
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }
    .badge-tcp { background: rgba(59, 130, 246, 0.2); color: #60a5fa; border: 1px solid rgba(59, 130, 246, 0.3); }
    .badge-udp { background: rgba(168, 85, 247, 0.2); color: #c084fc; border: 1px solid rgba(168, 85, 247, 0.3); }
    .badge-dns { background: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.3); }
    .badge-http { background: rgba(245, 158, 11, 0.2); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.3); }
    .badge-tls { background: rgba(6, 182, 212, 0.2); color: #22d3ee; border: 1px solid rgba(6, 182, 212, 0.3); }
    .badge-icmp { background: rgba(244, 63, 94, 0.2); color: #fb7185; border: 1px solid rgba(244, 63, 94, 0.3); }
    .badge-other { background: rgba(148, 163, 184, 0.2); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.3); }
    .badge-critical { background: rgba(244, 63, 94, 0.25); color: #f43f5e; border: 1px solid rgba(244, 63, 94, 0.4); }
    .badge-warning { background: rgba(245, 158, 11, 0.25); color: #f59e0b; border: 1px solid rgba(245, 158, 11, 0.4); }
    .badge-info { background: rgba(59, 130, 246, 0.25); color: #60a5fa; border: 1px solid rgba(59, 130, 246, 0.4); }
    .anomaly-list {
      display: flex;
      flex-direction: column;
      gap: 1rem;
      padding: 1.25rem;
    }
    .anomaly-card {
      background: rgba(244, 63, 94, 0.05);
      border: 1px solid rgba(244, 63, 94, 0.25);
      border-radius: 10px;
      padding: 1rem 1.25rem;
      display: flex;
      flex-direction: column;
      gap: 0.5rem;
    }
    .anomaly-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .anomaly-title {
      font-weight: 700;
      color: #fda4af;
      font-size: 0.95rem;
    }
    .anomaly-desc {
      color: var(--text);
      font-size: 0.85rem;
      line-height: 1.4;
    }
    .evidence-tag {
      display: inline-block;
      background: rgba(0, 0, 0, 0.3);
      padding: 0.2rem 0.5rem;
      border-radius: 4px;
      font-size: 0.75rem;
      font-family: var(--mono);
      margin-right: 0.5rem;
      margin-top: 0.3rem;
      color: #cbd5e1;
    }
    .remediation-tag {
      display: block;
      background: rgba(16, 185, 129, 0.12);
      border: 1px solid rgba(16, 185, 129, 0.35);
      color: #34d399;
      padding: 0.4rem 0.6rem;
      border-radius: 6px;
      font-size: 0.8rem;
      margin-top: 0.5rem;
      line-height: 1.4;
    }
    .modal-overlay {
      position: fixed;
      top: 0; left: 0; right: 0; bottom: 0;
      background: rgba(0, 0, 0, 0.75);
      backdrop-filter: blur(10px);
      z-index: 999;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 1.5rem;
    }
    .modal-content {
      background: #0f172a;
      border: 1px solid var(--card-border);
      border-radius: 14px;
      width: 100%;
      max-width: 850px;
      box-shadow: 0 24px 48px rgba(0, 0, 0, 0.7);
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }
    .modal-header {
      padding: 1rem 1.25rem;
      border-bottom: 1px solid var(--card-border);
      display: flex;
      justify-content: space-between;
      align-items: center;
      background: rgba(255, 255, 255, 0.02);
    }
    .guide-modal-content {
      max-width: 960px;
      max-height: 88vh;
    }
    .guide-body {
      padding: 1.5rem;
      overflow-y: auto;
      max-height: 70vh;
      display: flex;
      flex-direction: column;
      gap: 1.25rem;
      font-size: 0.9rem;
      line-height: 1.6;
    }
    .guide-section {
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid var(--card-border);
      border-radius: 10px;
      padding: 1.25rem;
    }
    .guide-code-box {
      background: #070a13;
      border: 1px solid rgba(255, 255, 255, 0.08);
      border-radius: 8px;
      padding: 1rem;
      font-family: var(--mono);
      font-size: 0.8rem;
      color: #38bdf8;
      position: relative;
      overflow-x: auto;
      margin: 0.75rem 0;
      white-space: pre;
    }
    .copy-btn-float {
      position: absolute;
      top: 0.5rem;
      right: 0.5rem;
      padding: 0.25rem 0.6rem;
      font-size: 0.75rem;
      background: rgba(255, 255, 255, 0.1);
      border: 1px solid var(--card-border);
      color: #fff;
      border-radius: 6px;
      cursor: pointer;
      transition: all 0.2s;
    }
    .copy-btn-float:hover {
      background: var(--accent);
      color: #07090e;
      font-weight: 700;
    }
    .guide-card-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 1rem;
      margin-top: 0.75rem;
    }
    .guide-mini-card {
      background: rgba(15, 23, 42, 0.6);
      border: 1px solid var(--card-border);
      border-radius: 8px;
      padding: 0.85rem 1rem;
    }
    .clickable-row {
      cursor: pointer;
      transition: background-color 0.15s ease;
    }
    .clickable-row:hover td {
      background: rgba(6, 182, 212, 0.12) !important;
      color: #fff;
    }
    .clickable-row.selected td {
      background: rgba(99, 102, 241, 0.22) !important;
      border-bottom-color: var(--accent);
    }
    .layer-card {
      background: rgba(15, 23, 42, 0.65);
      border: 1px solid var(--card-border);
      border-radius: 10px;
      overflow: hidden;
    }
    .layer-card-header {
      padding: 0.6rem 1rem;
      background: rgba(255, 255, 255, 0.03);
      border-bottom: 1px solid var(--card-border);
      font-weight: 700;
      font-size: 0.85rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .layer-fields-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.8rem;
    }
    .layer-fields-table td {
      padding: 0.4rem 1rem;
      border-bottom: 1px solid rgba(255, 255, 255, 0.03);
    }
    .layer-field-name {
      color: var(--text-muted);
      width: 32%;
      font-family: var(--mono);
      font-size: 0.75rem;
    }
    .layer-field-val {
      color: #38bdf8;
      font-family: var(--mono);
      font-weight: 500;
      word-break: break-all;
    }
    footer {
      border-top: 1px solid var(--card-border);
      padding: 1.25rem 2rem;
      text-align: center;
      font-size: 0.8rem;
      color: var(--text-muted);
      background: rgba(11, 15, 25, 0.5);
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <div class="brand-icon">🐋</div>
      <div class="brand-title">
        <h1>Orcas-Territory</h1>
        <p>by Khajumsanjog</p>
      </div>
    </div>
    <div class="header-actions">
      <div class="status-badge">
        <div class="pulse-dot"></div>
        <span id="liveStatus">Engine Active</span>
      </div>
      <button class="btn" id="pauseBtn" onclick="togglePause()">⏸️ Pause</button>
      <button class="btn btn-primary" onclick="openCraftModal()" style="background: linear-gradient(135deg, #06b6d4 0%, #3b82f6 100%); font-weight:700;" title="Craft, edit, and inject custom packets into live stream">✏️ Craft / Edit Packet</button>
      <button class="btn" onclick="openGuideModal()">📖 Beginner Guide</button>
      <a href="/graphql" target="_blank" class="btn">⚡ GraphQL IDE</a>
      <button class="btn" onclick="openJsonModal()">📊 API JSON</button>
      <button class="btn" onclick="cleanDataVolume()" style="border-color:rgba(244,63,94,0.4); color:#fda4af;" title="Clean .parquet files from disk">🧹 Clean Data</button>
      <a href="/api/v1/stats" target="_blank" class="btn" style="color:var(--text-muted); font-size:0.75rem;" title="Raw API JSON Endpoint">↗ /stats</a>
    </div>
  </header>

  <main>
    <!-- Top KPI Metrics -->
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Total Packets <span>📦</span></div>
        <div class="kpi-value" id="kpiPackets">0</div>
        <div class="kpi-sub" id="kpiPps">Rate: 0 pps</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Data Volume <span>💾</span></div>
        <div class="kpi-value" id="kpiBytes">0 B</div>
        <div style="display:flex; justify-content:space-between; align-items:center; margin-top:2px;">
          <div class="kpi-sub" id="kpiBps">Throughput: 0 KB/s</div>
          <button onclick="cleanDataVolume()" style="background:none; border:none; color:#f43f5e; font-size:0.72rem; cursor:pointer; text-decoration:underline;" title="Stored in ./deephat/data/*.parquet">[🧹 Clean Disk]</button>
        </div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Active Flows <span>🔀</span></div>
        <div class="kpi-value" id="kpiFlows" style="color: var(--accent);">0</div>
        <div class="kpi-sub">5-Tuple Streams</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Anomalies Detected <span>🚨</span></div>
        <div class="kpi-value" id="kpiAnomalies" style="color: var(--danger);">0</div>
        <div class="kpi-sub">Threat Events</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">System Uptime <span>⏱️</span></div>
        <div class="kpi-value" id="kpiUptime">0s</div>
        <div class="kpi-sub">Orcas Engine</div>
      </div>
    </div>

    <!-- Navigation Tabs -->
    <div class="tabs-nav">
      <button class="tab-btn active" onclick="switchTab('packetsTab', this)">📦 Live Packets</button>
      <button class="tab-btn" onclick="switchTab('flowsTab', this)">🔀 Active Flows</button>
      <button class="tab-btn" onclick="switchTab('anomaliesTab', this)">🚨 Threat Anomalies (<span id="tabAnomalyCount">0</span>)</button>
    </div>

    <!-- Tab 1: Live Packets -->
    <div id="packetsTab" class="tab-pane active">
      <div class="card">
        <div class="card-header">
          <div class="card-title" style="display:flex; align-items:center; gap:0.75rem; flex-wrap:wrap;">
            <span>📦 Real-Time Packet Stream</span>
            <span style="font-size:0.75rem; font-weight:600; color:var(--accent); background:rgba(6,182,212,0.12); padding:0.25rem 0.65rem; border-radius:6px; border:1px solid rgba(6,182,212,0.25); letter-spacing:0.02em;">💡 Click any row or [🔍 Inspect] to decode payload &amp; see what they are seeing</span>
          </div>
          <div style="display:flex; gap:0.5rem; align-items:center; flex-wrap:wrap;">
            <input type="text" id="packetFilter" class="search-box" placeholder="Filter by IP, Protocol, Port, URL..." oninput="renderPackets()">
            <button class="btn btn-primary" onclick="openCraftModal()" style="font-size:0.8rem; padding:0.4rem 0.8rem; white-space:nowrap; background:linear-gradient(135deg, #06b6d4 0%, #3b82f6 100%);">✏️ Craft Packet</button>
          </div>
        </div>
        <div class="table-container">
          <table>
            <thead>
              <tr>
                <th style="width: 48px;">#</th>
                <th style="width: 145px; text-align: center;">Action</th>
                <th>Time</th>
                <th>Source</th>
                <th>Destination</th>
                <th>Protocol</th>
                <th>Length</th>
                <th>Summary & Extracted Metadata</th>
              </tr>
            </thead>
            <tbody id="packetsTableBody">
              <tr><td colspan="8" style="text-align:center; padding: 2rem; color: var(--text-muted);">Waiting for packet stream...</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- Tab 2: Active Flows -->
    <div id="flowsTab" class="tab-pane">
      <div class="card">
        <div class="card-header">
          <div class="card-title">🔀 Active 5-Tuple Network Flows</div>
          <input type="text" id="flowFilter" class="search-box" placeholder="Filter flows..." oninput="renderFlows()">
        </div>
        <div class="table-container">
          <table>
            <thead>
              <tr>
                <th>Source</th>
                <th>Destination</th>
                <th>Proto</th>
                <th>Packets</th>
                <th>Bytes</th>
                <th>Application</th>
                <th>Duration</th>
              </tr>
            </thead>
            <tbody id="flowsTableBody">
              <tr><td colspan="7" style="text-align:center; padding: 2rem; color: var(--text-muted);">No active flows recorded yet.</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- Tab 3: Anomalies -->
    <div id="anomaliesTab" class="tab-pane">
      <div class="card">
        <div class="card-header">
          <div class="card-title">🚨 Threat & Anomaly Detection Center</div>
        </div>
        <div id="anomaliesContainer" class="anomaly-list">
          <p style="text-align:center; padding: 2rem; color: var(--text-muted);">No security anomalies detected. System running normally.</p>
        </div>
      </div>
    </div>
  </main>

  <!-- Deep Packet Inspector Modal ("What they are seeing") -->
  <div id="packetModal" class="modal-overlay" style="display:none;" onclick="if(event.target===this)closePacketModal()">
    <div class="modal-content" style="max-width:1050px; max-height:90vh; border-color: rgba(6,182,212,0.3); box-shadow: 0 25px 60px rgba(0,0,0,0.8);">
      <div class="modal-header">
        <div style="display:flex; align-items:center; gap:0.75rem;">
          <span style="font-size:1.5rem;">🔍</span>
          <div>
            <div style="display:flex; align-items:center; gap:0.6rem; flex-wrap:wrap;">
              <span style="font-weight:700; font-size:1.15rem;" id="modalPktTitle">Packet #1 Inspector</span>
              <span id="modalPktBadgeChain"></span>
            </div>
            <div style="font-size:0.78rem; color:var(--text-muted); margin-top:2px;" id="modalPktMeta">Timestamp • Size</div>
          </div>
        </div>
        <div style="display:flex; align-items:center; gap:0.5rem;">
          <button class="btn" onclick="navigatePacket(-1)" title="Previous packet">◀ Prev</button>
          <button class="btn" onclick="navigatePacket(1)" title="Next packet">Next ▶</button>
          <button class="btn" onclick="closePacketModal()">✕ Close</button>
        </div>
      </div>

      <div class="guide-body" style="padding:1.25rem; max-height:75vh; overflow-y:auto; gap:1.25rem;">
        <!-- "What They Are Seeing" Plain-English Banner -->
        <div style="background: linear-gradient(135deg, rgba(6,182,212,0.15) 0%, rgba(99,102,241,0.15) 100%); border: 1px solid rgba(6,182,212,0.35); border-radius: 12px; padding: 1.25rem; box-shadow: inset 0 0 20px rgba(6,182,212,0.05);">
          <div style="display:flex; align-items:center; gap:0.5rem; margin-bottom:0.4rem;">
            <span style="font-size:1.3rem;">👁️</span>
            <strong style="color:var(--accent); font-size:0.95rem; text-transform:uppercase; letter-spacing:0.05em;">What They Are Seeing (Human Translation)</strong>
          </div>
          <div id="modalWhatTheySee" style="font-size:0.95rem; color:#f1f5f9; line-height:1.6; font-weight:500;"></div>
        </div>

        <!-- Layer Breakdown Grid -->
        <div style="display:flex; flex-direction:column; gap:0.75rem;">
          <div style="font-weight:700; font-size:0.85rem; color:var(--text-muted); text-transform:uppercase; letter-spacing:0.05em;">Decoded Protocol Stack (Layer by Layer)</div>
          <div id="modalLayerStack" style="display:flex; flex-direction:column; gap:0.75rem;"></div>
        </div>

        <!-- In-Place Live Decoder & Payload Inspection -->
        <div style="display:flex; flex-direction:column; gap:0.6rem;">
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
            <div>
              <div style="font-weight:700; font-size:0.85rem; color:var(--text-muted); text-transform:uppercase; letter-spacing:0.05em;">⚡ In-Place Live Decoder (Decode Right Here)</div>
              <div style="font-size:0.75rem; color:var(--text-muted);">Switch views to instantly decode readable text, Base64, URLs, or JSON without copying</div>
            </div>
            <div style="display:flex; gap:0.4rem; flex-wrap:wrap;">
              <button class="btn btn-primary" style="font-size:0.75rem; padding:0.25rem 0.6rem; background:linear-gradient(135deg, #06b6d4 0%, #3b82f6 100%);" onclick="editCurrentPacket()">✏️ Edit &amp; Resend</button>
              <button class="btn" style="font-size:0.75rem; padding:0.25rem 0.6rem;" onclick="copyPacketHex()">📋 Copy Hex</button>
              <button class="btn" style="font-size:0.75rem; padding:0.25rem 0.6rem;" onclick="copyPacketText()">📋 Copy Text</button>
              <button class="btn btn-primary" style="font-size:0.75rem; padding:0.25rem 0.6rem;" onclick="copyPacketJson()">📋 Copy JSON</button>
            </div>
          </div>

          <!-- Decoder View Selector Tabs -->
          <div style="display:flex; gap:0.4rem; background:rgba(255,255,255,0.03); padding:0.35rem; border-radius:8px; border:1px solid var(--card-border); flex-wrap:wrap; align-items:center;">
            <button class="btn btn-primary" id="btnModeText" onclick="setDecoderMode('text')" style="font-size:0.75rem; padding:0.3rem 0.75rem;">✨ Decoded Plain Text</button>
            <button class="btn" id="btnModeEdit" onclick="setDecoderMode('edit')" style="font-size:0.75rem; padding:0.3rem 0.75rem; border-color:var(--accent); color:#38bdf8; font-weight:700;">✏️ Live Edit &amp; Rewrite</button>
            <button class="btn" id="btnModeBase64" onclick="setDecoderMode('base64')" style="font-size:0.75rem; padding:0.3rem 0.75rem;">🔓 Base64 &amp; URL Decode</button>
            <button class="btn" id="btnModeJson" onclick="setDecoderMode('json')" style="font-size:0.75rem; padding:0.3rem 0.75rem;">📦 Formatted JSON</button>
            <button class="btn" id="btnModeHex" onclick="setDecoderMode('hex')" style="font-size:0.75rem; padding:0.3rem 0.75rem;">💻 Wireshark Hex Dump</button>
          </div>

          <!-- Live Decoded Output Container -->
          <div id="modalHexDump" style="background:#070a13; border:1px solid rgba(255,255,255,0.08); border-radius:8px; padding:0.85rem; font-family:var(--mono); font-size:0.8rem; overflow-x:auto; white-space:pre-wrap; word-break:break-all; color:#38bdf8; line-height:1.5; min-height:160px; max-height:260px;"></div>

          <!-- Beginner Decoder Tip Box -->
          <div id="decoderTipBox" style="background:rgba(16,185,129,0.08); border:1px solid rgba(16,185,129,0.25); border-radius:8px; padding:0.6rem 0.85rem; font-size:0.78rem; color:#6ee7b7; display:flex; align-items:center; gap:0.5rem;">
            <span>💡</span>
            <span id="decoderTipText">✨ Decoded Plain Text: Strips non-printable bytes and presents readable HTTP requests, URLs, queries, and headers right on screen.</span>
          </div>
        </div>
      </div>
    </div>
  </div>

  <!-- Beginner's Guide & Packet 101 Modal -->
  <div id="guideModal" class="modal-overlay" style="display:none;" onclick="if(event.target===this)closeGuideModal()">
    <div class="modal-content guide-modal-content">
      <div class="modal-header">
        <div style="display:flex; align-items:center; gap:0.6rem;">
          <span style="font-size:1.4rem;">📖</span>
          <div>
            <div style="font-weight:700; font-size:1.05rem;">Beginner's Handbook: Packets, GraphQL &amp; Custom Tools</div>
            <div style="font-size:0.75rem; color:var(--text-muted);">Master network traffic, write GraphQL queries, and build your own tools</div>
          </div>
        </div>
        <button class="btn" onclick="closeGuideModal()">✕ Close</button>
      </div>

      <!-- Guide Sub-tabs -->
      <div style="display:flex; gap:0.5rem; padding:0.6rem 1.25rem; border-bottom:1px solid var(--card-border); background:rgba(255,255,255,0.02); flex-wrap:wrap;">
        <button class="btn btn-primary" id="btnGuideTab1" onclick="switchGuideTab('guideTab1', 'btnGuideTab1')">📦 1. Packet 101 (What is a Packet?)</button>
        <button class="btn" id="btnGuideTab2" onclick="switchGuideTab('guideTab2', 'btnGuideTab2')">⚡ 2. GraphQL IDE &amp; Ready Queries</button>
        <button class="btn" id="btnGuideTab3" onclick="switchGuideTab('guideTab3', 'btnGuideTab3')">🛠️ 3. Build Your Own Tools (Python/cURL)</button>
      </div>

      <div class="guide-body">
        <!-- Sub-tab 1: Packet 101 -->
        <div id="guideTab1" class="guide-tab-pane">
          <div class="guide-section">
            <h3 style="color:var(--accent); margin-bottom:0.5rem;">💌 The Postal Letter Analogy: What is a Packet?</h3>
            <p>Whenever you load a website, send a message, or stream a video, your operating system slices the data into small chunks called <strong>Packets</strong> (usually 64 to 1500 bytes each).</p>
            <div class="guide-card-grid">
              <div class="guide-mini-card">
                <div style="font-weight:700; color:#38bdf8; margin-bottom:0.25rem;">🏠 Source IP &amp; Port</div>
                <div style="font-size:0.8rem; color:var(--text-muted);"><strong>Sender's Address &amp; Apartment:</strong> e.g., <code>192.168.1.42:54210</code>. The IP is your device; the port is your specific browser tab.</div>
              </div>
              <div class="guide-mini-card">
                <div style="font-weight:700; color:#818cf8; margin-bottom:0.25rem;">🏢 Destination IP &amp; Port</div>
                <div style="font-size:0.8rem; color:var(--text-muted);"><strong>Recipient's Server &amp; Service:</strong> e.g., <code>142.250.190.46:443</code>. Google's web server listening on Port 443 (HTTPS).</div>
              </div>
              <div class="guide-mini-card">
                <div style="font-weight:700; color:#34d399; margin-bottom:0.25rem;">📜 Protocol (Rules)</div>
                <div style="font-size:0.8rem; color:var(--text-muted);"><strong>Delivery Method:</strong> <strong>TCP</strong> = Certified Mail (guaranteed delivery); <strong>UDP</strong> = Postcard (ultra fast, live video/DNS).</div>
              </div>
              <div class="guide-mini-card">
                <div style="font-weight:700; color:#fbbf24; margin-bottom:0.25rem;">📝 Payload (Letter Body)</div>
                <div style="font-size:0.8rem; color:var(--text-muted);"><strong>The actual content:</strong> A web request (HTTP GET), a DNS query asking "What is google.com?", or encrypted TLS crypto data.</div>
              </div>
            </div>
          </div>

          <div class="guide-section">
            <h3 style="color:#a78bfa; margin-bottom:0.5rem;">🔀 What is a Network Flow?</h3>
            <p>A single packet is just one letter. A <strong>Flow</strong> is the entire back-and-forth phone call or conversation between two computers, identified by the <strong>5-Tuple</strong>: <code>(Source IP, Destination IP, Source Port, Destination Port, Protocol)</code>.</p>
          </div>

          <div class="guide-section">
            <h3 style="color:#f43f5e; margin-bottom:0.5rem;">🚨 What is an Anomaly / Threat?</h3>
            <p>Orcas-Territory monitors traffic in real-time. If an attacker performs a <strong>Port Scan</strong> (testing thousands of closed doors) or attempts <strong>DNS Tunneling</strong> (smuggling encrypted data inside domain lookups), an anomaly is instantly flagged!</p>
          </div>
        </div>

        <!-- Sub-tab 2: GraphQL Guide -->
        <div id="guideTab2" class="guide-tab-pane" style="display:none;">
          <div class="guide-section">
            <h3 style="color:var(--accent); margin-bottom:0.5rem;">⚡ What is http://localhost:8080/graphql?</h3>
            <p>GraphQL is an interactive query language. Unlike standard APIs where you get massive dumped files, GraphQL lets you <strong>ask for only the exact fields you want</strong>. The screen you opened is <strong>GraphiQL</strong>, an in-browser sandbox!</p>
            <div style="margin-top:0.75rem; display:flex; gap:0.75rem; align-items:center; flex-wrap:wrap;">
              <a href="/graphql" target="_blank" class="btn btn-primary">🚀 Launch GraphiQL in New Tab</a>
              <span style="font-size:0.8rem; color:var(--text-muted);">Copy any query below, paste it on the left editor, and click the <strong>Play (▶)</strong> button!</span>
            </div>
          </div>

          <div class="guide-section">
            <div style="display:flex; justify-content:space-between; align-items:center;">
              <strong style="color:#38bdf8;">Query 1: Overall Capture Engine Statistics</strong>
              <button class="btn" onclick="copySnippet('qStats')">📋 Copy Query</button>
            </div>
            <pre class="guide-code-box" id="qStats">query {
  stats {
    packetsCaptured
    bytesCaptured
    activeFlows
    anomaliesDetected
    uptimeSecs
  }
}</pre>
          </div>

          <div class="guide-section">
            <div style="display:flex; justify-content:space-between; align-items:center;">
              <strong style="color:#34d399;">Query 2: Active Network Conversations (Flows)</strong>
              <button class="btn" onclick="copySnippet('qFlows')">📋 Copy Query</button>
            </div>
            <pre class="guide-code-box" id="qFlows">query {
  flows {
    srcIp
    dstIp
    srcPort
    dstPort
    protocol
    packetCount
    byteCount
    applicationProtocol
    dnsQueries
    httpHosts
    tlsSni
  }
}</pre>
          </div>

          <div class="guide-section">
            <div style="display:flex; justify-content:space-between; align-items:center;">
              <strong style="color:#f43f5e;">Query 3: Security Threats &amp; Detected Anomalies</strong>
              <button class="btn" onclick="copySnippet('qAnomalies')">📋 Copy Query</button>
            </div>
            <pre class="guide-code-box" id="qAnomalies">query {
  anomalies {
    id
    severity
    category
    description
    evidence
    timestamp
  }
}</pre>
          </div>
        </div>

        <!-- Sub-tab 3: Build Your Own Tools -->
        <div id="guideTab3" class="guide-tab-pane" style="display:none;">
          <div class="guide-section">
            <h3 style="color:var(--accent); margin-bottom:0.5rem;">🐍 1. Python Script (Read Stats &amp; Flows)</h3>
            <p>Save this as <code>my_sniffer.py</code> and run with <code>python3 my_sniffer.py</code>:</p>
            <div style="position:relative;">
              <button class="copy-btn-float" onclick="copySnippet('codePy')">Copy Python</button>
              <pre class="guide-code-box" id="codePy">import requests

BASE_URL = "http://localhost:8080"

# 1. Fetch High-Level Stats
stats = requests.get(f"{BASE_URL}/api/v1/stats").json()
print(f"📦 Total Packets: {stats['packets_captured']}")
print(f"🔀 Active Flows:   {stats['active_flows']}")
print(f"🚨 Threats:        {stats['anomalies_detected']}")

# 2. Query specific data using GraphQL
query = """
query {
  flows {
    srcIp
    dstIp
    protocol
    packetCount
  }
}
"""
res = requests.post(f"{BASE_URL}/graphql", json={"query": query}).json()
for flow in res.get("data", {}).get("flows", [])[:5]:
    print(f"Flow: {flow['srcIp']} -> {flow['dstIp']} ({flow['protocol']}) | Pkts: {flow['packetCount']}")
</pre>
            </div>
          </div>

          <div class="guide-section">
            <h3 style="color:#34d399; margin-bottom:0.5rem;">⚡ 2. Terminal / cURL One-Liner</h3>
            <div style="position:relative;">
              <button class="copy-btn-float" onclick="copySnippet('codeCurl')">Copy cURL</button>
              <pre class="guide-code-box" id="codeCurl"># Query GraphQL directly from your terminal:
curl -s -X POST http://localhost:8080/graphql \
  -H "Content-Type: application/json" \
  -d '{"query": "{ stats { packetsCaptured activeFlows anomaliesDetected } }"}' | jq .
</pre>
            </div>
          </div>

          <div class="guide-section">
            <h3 style="color:#fbbf24; margin-bottom:0.5rem;">💾 3. Data Volume Storage &amp; How to Remove It</h3>
            <p>Orcas-Territory streams captured packets to high-speed Apache Parquet columnar files stored on your local disk at:</p>
            <div style="background:#070a13; border:1px solid rgba(255,255,255,0.08); border-radius:8px; padding:0.85rem 1rem; font-family:var(--mono); color:#38bdf8; font-size:0.85rem; margin:0.6rem 0;">
              📁 ./deephat/data/*.parquet (or ./data/*.parquet)
            </div>
            <div style="background:rgba(244,63,94,0.08); border:1px solid rgba(244,63,94,0.25); border-radius:8px; padding:0.85rem 1rem; margin-top:0.75rem;">
              <strong style="color:#fda4af; display:block; margin-bottom:0.4rem;">🧹 How to Remove &amp; Free Disk Space When Finished:</strong>
              <ul style="padding-left:1.25rem; font-size:0.85rem; line-height:1.6; color:#f1f5f9;">
                <li><strong>Option A (1-Click Web):</strong> Click the <code style="color:#fda4af; font-weight:700;">[🧹 Clean Data]</code> button in the top navigation bar or the <code style="color:#fda4af;">[🧹 Clean Disk]</code> link on the Data Volume card.</li>
                <li><strong>Option B (Launcher Script):</strong> Run <code style="color:#38bdf8;">./run.sh</code> and select option <code style="color:#34d399; font-weight:700;">[7] Clean &amp; Remove Stored Data</code>.</li>
                <li><strong>Option C (Direct Command):</strong> Run <code style="color:#f59e0b;">rm -f deephat/data/*.parquet data/*.parquet</code> in your terminal.</li>
              </ul>
            </div>
            <div style="margin-top:1rem;">
              <p style="font-size:0.85rem; color:var(--text-muted); margin-bottom:0.3rem;"><strong>Query Data with DuckDB / Python:</strong></p>
              <div style="position:relative;">
                <button class="copy-btn-float" onclick="copySnippet('codeDuck')">Copy SQL</button>
                <pre class="guide-code-box" id="codeDuck"># Query captured parquet directly with DuckDB:
duckdb -c "SELECT src_ip, dst_ip, count(*) AS pkts 
           FROM 'deephat/data/*.parquet' 
           GROUP BY 1, 2 ORDER BY pkts DESC LIMIT 10;"</pre>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  <!-- Interactive Packet Crafter & In-Flight Editor Modal -->
  <div id="craftModal" class="modal-overlay" style="display:none;" onclick="if(event.target===this)closeCraftModal()">
    <div class="modal-content" style="max-width:920px; max-height:90vh; border-color: rgba(6,182,212,0.4); box-shadow: 0 25px 60px rgba(0,0,0,0.85);">
      <div class="modal-header">
        <div style="display:flex; align-items:center; gap:0.6rem;">
          <span style="font-size:1.4rem;">✏️</span>
          <div>
            <div style="font-weight:700; font-size:1.1rem; color:var(--accent);">Interactive Packet Crafter &amp; In-Flight Editor</div>
            <div style="font-size:0.75rem; color:var(--text-muted);">Construct, rewrite, or replay network frames and inject them directly into the live stream</div>
          </div>
        </div>
        <button class="btn" onclick="closeCraftModal()">✕ Close</button>
      </div>

      <!-- Presets Toolbar -->
      <div style="display:flex; gap:0.5rem; padding:0.6rem 1.25rem; border-bottom:1px solid var(--card-border); background:rgba(255,255,255,0.02); align-items:center; flex-wrap:wrap;">
        <span style="font-size:0.75rem; font-weight:700; color:var(--text-muted); text-transform:uppercase;">Quick Templates:</span>
        <button class="btn" style="font-size:0.75rem; padding:0.2rem 0.6rem;" onclick="applyCraftPreset('http_get')">🌐 HTTP GET</button>
        <button class="btn" style="font-size:0.75rem; padding:0.2rem 0.6rem;" onclick="applyCraftPreset('http_post')">📦 HTTP POST (JSON)</button>
        <button class="btn" style="font-size:0.75rem; padding:0.2rem 0.6rem;" onclick="applyCraftPreset('dns_query')">🔎 DNS Lookup</button>
        <button class="btn" style="font-size:0.75rem; padding:0.2rem 0.6rem;" onclick="applyCraftPreset('tls_client_hello')">🔒 TLS Handshake</button>
        <button class="btn" style="font-size:0.75rem; padding:0.2rem 0.6rem;" onclick="applyCraftPreset('icmp_ping')">📡 ICMP Ping</button>
      </div>

      <div class="guide-body" style="padding:1.25rem; max-height:72vh; overflow-y:auto; gap:1rem;">
        <!-- 5-Tuple & Protocol Specification Grid -->
        <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap:0.75rem;">
          <div>
            <label style="font-size:0.75rem; color:var(--text-muted); font-weight:600; display:block; margin-bottom:4px;">SOURCE IP</label>
            <input type="text" id="craftSrcIp" class="search-box" value="192.168.1.105" style="width:100%; font-family:var(--mono);">
          </div>
          <div>
            <label style="font-size:0.75rem; color:var(--text-muted); font-weight:600; display:block; margin-bottom:4px;">SOURCE PORT</label>
            <input type="number" id="craftSrcPort" class="search-box" value="54321" style="width:100%; font-family:var(--mono);">
          </div>
          <div>
            <label style="font-size:0.75rem; color:var(--text-muted); font-weight:600; display:block; margin-bottom:4px;">DESTINATION IP</label>
            <input type="text" id="craftDstIp" class="search-box" value="93.184.216.34" style="width:100%; font-family:var(--mono);">
          </div>
          <div>
            <label style="font-size:0.75rem; color:var(--text-muted); font-weight:600; display:block; margin-bottom:4px;">DESTINATION PORT</label>
            <input type="number" id="craftDstPort" class="search-box" value="80" style="width:100%; font-family:var(--mono);">
          </div>
        </div>

        <div style="display:grid; grid-template-columns: 2fr 1fr 3fr; gap:0.75rem;">
          <div>
            <label style="font-size:0.75rem; color:var(--text-muted); font-weight:600; display:block; margin-bottom:4px;">PROTOCOL</label>
            <select id="craftProto" class="search-box" style="width:100%; background:#0f172a; color:#fff;">
              <option value="HTTP">HTTP (Application)</option>
              <option value="DNS">DNS (Domain)</option>
              <option value="TLS">TLS (Encrypted)</option>
              <option value="TCP">TCP (Stream)</option>
              <option value="UDP">UDP (Datagram)</option>
              <option value="ICMP">ICMP (Ping)</option>
            </select>
          </div>
          <div>
            <label style="font-size:0.75rem; color:var(--text-muted); font-weight:600; display:block; margin-bottom:4px;">TTL (HOPS)</label>
            <input type="number" id="craftTtl" class="search-box" value="64" style="width:100%; font-family:var(--mono);">
          </div>
          <div>
            <label style="font-size:0.75rem; color:var(--text-muted); font-weight:600; display:block; margin-bottom:4px;">PACKET SUMMARY / LABEL</label>
            <input type="text" id="craftSummary" class="search-box" value="Custom Injected Packet" style="width:100%;">
          </div>
        </div>

        <!-- Editable Payload Area -->
        <div>
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
            <label style="font-size:0.75rem; color:var(--text-muted); font-weight:600;">APPLICATION PAYLOAD / DATA (EDITABLE)</label>
            <span style="font-size:0.72rem; color:var(--text-muted);">Plain text, HTTP headers, JSON, or parameters</span>
          </div>
          <textarea id="craftPayload" rows="7" style="width:100%; background:#070a13; border:1px solid rgba(255,255,255,0.1); border-radius:8px; padding:0.85rem; font-family:var(--mono); font-size:0.82rem; color:#38bdf8; outline:none; resize:vertical;">GET /index.html HTTP/1.1
Host: example.com
User-Agent: Orcas-Territory-Injector/1.0
Accept: */*</textarea>
        </div>

        <!-- Action / Inject Bar -->
        <div style="display:flex; justify-content:space-between; align-items:center; background:rgba(6,182,212,0.06); border:1px solid rgba(6,182,212,0.25); border-radius:10px; padding:0.85rem 1.25rem; flex-wrap:wrap; gap:0.75rem;">
          <div>
            <div style="font-weight:700; color:#38bdf8; font-size:0.85rem;">⚡ In-Flight Stream Injection</div>
            <div style="font-size:0.75rem; color:var(--text-muted);">Transmits edited packet into the live decode pipeline and updates flows &amp; storage</div>
          </div>
          <div style="display:flex; gap:0.5rem;">
            <button class="btn" onclick="applyCraftPreset('http_get')">↺ Reset</button>
            <button class="btn btn-primary" onclick="submitInjectedPacket()" style="background: linear-gradient(135deg, #10b981 0%, #06b6d4 100%); font-weight:700;">🚀 Transmit &amp; Inject Packet</button>
          </div>
        </div>
      </div>
    </div>
  </div>

  <!-- Live API JSON Inspector Modal -->
  <div id="jsonModal" class="modal-overlay" style="display:none;" onclick="if(event.target===this)closeJsonModal()">
    <div class="modal-content">
      <div class="modal-header">
        <div style="display:flex; align-items:center; gap:0.6rem;">
          <span style="font-size:1.3rem;">📊</span>
          <span style="font-weight:700; font-size:1.05rem;">Live API JSON Inspector</span>
        </div>
        <button class="btn" onclick="closeJsonModal()">✕ Close</button>
      </div>
      <div style="display:flex; flex-wrap:wrap; gap:0.5rem; padding:0.75rem 1.25rem; border-bottom:1px solid var(--card-border); background:rgba(255,255,255,0.02); align-items:center;">
        <button class="btn" id="btnJsonStats" onclick="loadJsonEndpoint('/api/v1/stats', 'btnJsonStats')">Stats</button>
        <button class="btn" id="btnJsonPackets" onclick="loadJsonEndpoint('/api/v1/packets', 'btnJsonPackets')">Packets</button>
        <button class="btn" id="btnJsonFlows" onclick="loadJsonEndpoint('/api/v1/flows', 'btnJsonFlows')">Flows</button>
        <button class="btn" id="btnJsonAnomalies" onclick="loadJsonEndpoint('/api/v1/anomalies', 'btnJsonAnomalies')">Anomalies</button>
        <button class="btn" id="btnJsonHealth" onclick="loadJsonEndpoint('/health', 'btnJsonHealth')">Health</button>
        <a id="rawLink" href="/api/v1/stats" target="_blank" class="btn" style="margin-left:auto; color:var(--accent);">↗ Open Raw URL</a>
        <button class="btn btn-primary" onclick="copyJson()">📋 Copy</button>
      </div>
      <pre id="jsonPre" style="padding:1.25rem; overflow:auto; max-height:460px; font-family:var(--mono); font-size:0.8rem; color:#38bdf8; background:#070a13;"></pre>
    </div>
  </div>

  <footer>
    <p>🐋 <strong>Orcas-Territory by Khajumsanjog</strong> — Ultra High-Performance Rust Network Analyzer Engine</p>
  </footer>

  <script>
    let isPaused = false;
    let packetsData = [];
    let flowsData = [];
    let anomaliesData = [];
    let lastPackets = 0;
    let lastBytes = 0;
    let lastTime = Date.now();

    function togglePause() {
      isPaused = !isPaused;
      const btn = document.getElementById('pauseBtn');
      const status = document.getElementById('liveStatus');
      if (isPaused) {
        btn.innerHTML = '▶️ Resume';
        status.innerHTML = 'Paused';
        status.parentElement.style.color = 'var(--warning)';
      } else {
        btn.innerHTML = '⏸️ Pause';
        status.innerHTML = 'Engine Active';
        status.parentElement.style.color = 'var(--success)';
      }
    }

    function switchTab(tabId, btn) {
      document.querySelectorAll('.tab-pane').forEach(el => el.classList.remove('active'));
      document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
      const targetPane = document.getElementById(tabId);
      if (targetPane) targetPane.classList.add('active');
      if (btn) {
        btn.classList.add('active');
      } else if (window.event && window.event.currentTarget) {
        window.event.currentTarget.classList.add('active');
      }
    }

    function formatBytes(bytes) {
      if (bytes === 0) return '0 B';
      const k = 1024;
      const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
      const i = Math.floor(Math.log(bytes) / Math.log(k));
      return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
    }

    function formatTime(ns) {
      if (!ns) return '-';
      const d = new Date(ns / 1_000_000);
      return d.toTimeString().split(' ')[0] + '.' + String(d.getMilliseconds()).padStart(3, '0');
    }

    function protoBadge(proto) {
      let p = 'OTHER';
      if (typeof proto === 'number') {
        if (proto === 6) p = 'TCP';
        else if (proto === 17) p = 'UDP';
        else if (proto === 1) p = 'ICMP';
        else if (proto === 58) p = 'ICMPv6';
        else p = 'PROTO-' + proto;
      } else if (proto !== undefined && proto !== null) {
        p = String(proto).toUpperCase();
      }
      let cls = 'badge-other';
      if (p.includes('TCP')) cls = 'badge-tcp';
      else if (p.includes('UDP')) cls = 'badge-udp';
      else if (p.includes('DNS')) cls = 'badge-dns';
      else if (p.includes('HTTP')) cls = 'badge-http';
      else if (p.includes('TLS')) cls = 'badge-tls';
      else if (p.includes('ICMP')) cls = 'badge-icmp';
      return `<span class="badge ${cls}">${escapeHtml(p)}</span>`;
    }

    let displayedPackets = [];
    let selectedPacketIndex = -1;

    function renderPackets() {
      const filter = document.getElementById('packetFilter').value.toLowerCase();
      const tbody = document.getElementById('packetsTableBody');
      if (!packetsData || packetsData.length === 0) {
        tbody.innerHTML = '<tr><td colspan="8" style="text-align:center; padding: 2rem; color: var(--text-muted);">No packets captured yet.</td></tr>';
        displayedPackets = [];
        return;
      }

      const filtered = packetsData.filter(p => {
        if (!filter) return true;
        const text = (p.summary + ' ' + p.layers.join(' ') + ' ' + (p.fields || []).map(f => f.value).join(' ')).toLowerCase();
        return text.includes(filter);
      });

      displayedPackets = filtered.slice(-60).reverse();

      tbody.innerHTML = displayedPackets.map((p, idx) => {
        const getField = (name) => {
          const f = (p.fields || []).find(f => f.name === name);
          return f ? f.value : '';
        };
        const src = getField('ip.src') || getField('ipv6.src') || '—';
        const dst = getField('ip.dst') || getField('ipv6.dst') || '—';
        const srcPort = getField('tcp.src_port') || getField('udp.src_port') || '';
        const dstPort = getField('tcp.dst_port') || getField('udp.dst_port') || '';
        const srcFormatted = srcPort ? `${src}:${srcPort}` : src;
        const dstFormatted = dstPort ? `${dst}:${dstPort}` : dst;
        const proto = p.layers[p.layers.length - 1] || 'Unknown';
        const isSelected = selectedPacketIndex === idx ? ' selected' : '';

        return `<tr class="clickable-row${isSelected}" data-idx="${idx}" onclick="inspectPacket(${idx})" title="Click row or [🔍 Inspect] to view decoded payload & what they are seeing">
          <td style="color: var(--text-muted); font-weight:700;">${idx + 1}</td>
          <td style="text-align: center; white-space: nowrap;">
            <button class="btn btn-primary" style="padding:0.2rem 0.45rem; font-size:0.75rem; border-radius:6px;" onclick="event.stopPropagation(); inspectPacket(${idx});" title="Inspect & Decode">🔍 Inspect</button>
            <button class="btn" style="padding:0.2rem 0.45rem; font-size:0.75rem; border-radius:6px; border-color:rgba(6,182,212,0.4); color:var(--accent);" onclick="event.stopPropagation(); editPacketByIndex(${idx});" title="Edit & Replay this packet">✏️ Edit</button>
          </td>
          <td>${formatTime(p.timestamp_ns)}</td>
          <td>${srcFormatted}</td>
          <td>${dstFormatted}</td>
          <td>${protoBadge(proto)}</td>
          <td>${p.raw_length} B</td>
          <td style="color: #e2e8f0; font-family: var(--mono); font-size:0.8rem;">${p.summary}</td>
        </tr>`;
      }).join('');
    }

    function inspectPacket(idx) {
      if (!displayedPackets || idx < 0 || idx >= displayedPackets.length) return;
      selectedPacketIndex = idx;
      const p = displayedPackets[idx];
      const getField = (name) => {
        const f = (p.fields || []).find(f => f.name === name);
        return f ? f.value : '';
      };
      const src = getField('ip.src') || getField('ipv6.src') || 'Local Device';
      const dst = getField('ip.dst') || getField('ipv6.dst') || 'Remote Host';
      const srcPort = getField('tcp.src_port') || getField('udp.src_port') || '';
      const dstPort = getField('tcp.dst_port') || getField('udp.dst_port') || '';
      const srcFormatted = srcPort ? `${src}:${srcPort}` : src;
      const dstFormatted = dstPort ? `${dst}:${dstPort}` : dst;

      // Update Header Titles
      document.getElementById('modalPktTitle').innerText = `Packet #${idx + 1} Detailed Inspector`;
      document.getElementById('modalPktBadgeChain').innerHTML = (p.layers || []).map(l => protoBadge(l)).join(' <span style="color:var(--text-muted); font-size:0.75rem;">▶</span> ');
      document.getElementById('modalPktMeta').innerText = `Timestamp: ${formatTime(p.timestamp_ns)} • Frame Size: ${p.raw_length} bytes • Stream: ${srcFormatted} ➔ ${dstFormatted}`;

      // Generate "What They Are Seeing" Plain-English Explanation
      document.getElementById('modalWhatTheySee').innerHTML = generateHumanExplanation(p, src, dst, srcPort, dstPort);

      // Decoded Protocol Layers Tree
      renderProtocolLayers(p);

      // In-Place Decoder & Payload Inspection
      setDecoderMode(currentDecoderMode || 'text');

      // Open Modal
      document.getElementById('packetModal').style.display = 'flex';
      renderPackets(); // update row highlight
    }

    function closePacketModal() {
      document.getElementById('packetModal').style.display = 'none';
      selectedPacketIndex = -1;
      renderPackets();
    }

    function navigatePacket(delta) {
      if (!displayedPackets.length) return;
      let next = selectedPacketIndex + delta;
      if (next < 0) next = displayedPackets.length - 1;
      if (next >= displayedPackets.length) next = 0;
      inspectPacket(next);
    }

    function generateHumanExplanation(p, src, dst, srcPort, dstPort) {
      const getField = (name) => {
        const f = (p.fields || []).find(f => f.name === name);
        return f ? f.value : '';
      };

      const layers = p.layers || [];
      const httpMethod = getField('http.method');
      const httpUri = getField('http.uri') || getField('http.path');
      const httpHost = getField('http.host');
      const httpStatus = getField('http.status') || getField('http.status_code');
      const httpUa = getField('http.user_agent');
      const dnsQuery = getField('dns.query_name') || getField('dns.query');
      const dnsAnswer = getField('dns.answers');
      const tlsSni = getField('tls.sni');
      const tcpFlags = getField('tcp.flags');

      if (layers.includes('HTTP')) {
        if (httpMethod) {
          return `<strong>🌐 Web Browsing Traffic (HTTP Request):</strong><br>The client on <code style="color:#38bdf8;">${src}</code> is loading the web page <code style="color:#34d399; font-weight:700;">${httpMethod} ${httpUri || '/'}</code> on server <code style="color:#fbbf24;">${httpHost || dst}</code>.<br><span style="color:var(--text-muted); font-size:0.85rem;">Client Browser / User-Agent: "${httpUa || 'Standard Browser'}". Anyone watching this traffic in transit can see the exact unencrypted web page and URL they are reading!</span>`;
        } else if (httpStatus) {
          return `<strong>🌐 Web Server Reply (HTTP Response):</strong><br>The server at <code style="color:#38bdf8;">${src}</code> answered client <code style="color:#fbbf24;">${dst}</code> with HTTP Status <code style="color:#34d399; font-weight:700;">${httpStatus}</code>, sending web page HTML/API response data (${p.raw_length} bytes).`;
        }
      }

      if (layers.includes('DNS')) {
        if (dnsQuery) {
          return `<strong>🔎 Internet Address Book Lookup (DNS Query):</strong><br>The device <code style="color:#38bdf8;">${src}</code> is asking DNS server <code style="color:#fbbf24;">${dst}</code> to look up the IP address for website domain <code style="color:#34d399; font-weight:700;">${dnsQuery}</code>.${dnsAnswer ? `<br><span style="color:var(--text-muted); font-size:0.85rem;">Resolved Server IP: <strong style="color:#a78bfa;">${dnsAnswer}</strong></span>` : '<br><span style="color:var(--text-muted); font-size:0.85rem;">The device cannot contact the site until this DNS address translation completes.</span>'}`;
        }
      }

      if (layers.includes('TLS')) {
        return `<strong>🔒 Secure Encrypted Session (HTTPS / TLS 1.3):</strong><br>The device <code style="color:#38bdf8;">${src}</code> is communicating with secure web server <code style="color:#34d399; font-weight:700;">${tlsSni || httpHost || dst}</code> over port ${dstPort || 443}.<br><span style="color:var(--text-muted); font-size:0.85rem;">The connection has successfully negotiated end-to-end cryptographic keys. All payloads, passwords, and form submissions inside this packet are encrypted and safe from eavesdropping.</span>`;
      }

      if (layers.includes('TCP')) {
        let action = 'exchanging data';
        if (tcpFlags && tcpFlags.includes('SYN') && !tcpFlags.includes('ACK')) {
          action = 'initiating a new TCP connection (SYN 3-way handshake)';
        } else if (tcpFlags && tcpFlags.includes('FIN')) {
          action = 'gracefully closing the connection (FIN packet)';
        } else if (tcpFlags && tcpFlags.includes('RST')) {
          action = 'abruptly resetting/terminating the connection (RST)';
        } else {
          action = `streaming ${p.raw_length} bytes of application payload`;
        }
        return `<strong>🤝 Reliable TCP Connection Stream:</strong><br><code style="color:#38bdf8;">${src}:${srcPort}</code> is ${action} with <code style="color:#fbbf24;">${dst}:${dstPort}</code>.<br><span style="color:var(--text-muted); font-size:0.85rem;">TCP guarantees that every single packet arrives in exact sequence. Flags: [${tcpFlags || 'DATA'}]. Summary: ${p.summary}</span>`;
      }

      if (layers.includes('UDP')) {
        return `<strong>⚡ Fast UDP Datagram:</strong><br><code style="color:#38bdf8;">${src}:${srcPort}</code> is sending a rapid datagram to <code style="color:#fbbf24;">${dst}:${dstPort}</code>.<br><span style="color:var(--text-muted); font-size:0.85rem;">UDP transfers data without waiting for acknowledgements, making it optimal for live streaming, gaming, and real-time DNS queries.</span>`;
      }

      if (layers.includes('ICMP')) {
        return `<strong>📡 Network Ping / Diagnostic (ICMP):</strong><br>Echo diagnostic test between <code style="color:#38bdf8;">${src}</code> and <code style="color:#fbbf24;">${dst}</code> measuring round-trip connectivity.`;
      }

      if (layers.includes('ARP')) {
        return `<strong>🔗 Local Hardware Discovery (ARP):</strong><br>Address Resolution Protocol broadcast on the local Ethernet switch mapping physical MAC addresses to IP addresses.`;
      }

      return `<strong>📦 Raw Network Packet:</strong> ${p.summary}. Transferring ${p.raw_length} bytes across layer stack [${layers.join(' ➔ ')}].`;
    }

    function renderProtocolLayers(p) {
      const container = document.getElementById('modalLayerStack');
      const fields = p.fields || [];

      const layerGroups = {
        'Link': { title: '📦 Layer 2 — Data Link (Ethernet Frame)', fields: [] },
        'Network': { title: '🌐 Layer 3 — Network Protocol (IPv4 / IPv6 / ARP)', fields: [] },
        'Transport': { title: '🔀 Layer 4 — Transport Protocol (TCP / UDP / ICMP)', fields: [] },
        'Application': { title: '📄 Layer 7 — Application Layer (HTTP / DNS / TLS)', fields: [] },
      };

      fields.forEach(f => {
        const group = layerGroups[f.layer] || layerGroups['Application'];
        group.fields.push(f);
      });

      let html = '';
      for (const [key, grp] of Object.entries(layerGroups)) {
        if (grp.fields.length === 0) continue;
        html += `<div class="layer-card">
          <div class="layer-card-header">
            <span>${grp.title}</span>
            <span style="font-size:0.75rem; color:var(--text-muted); font-weight:normal;">${grp.fields.length} parsed fields</span>
          </div>
          <table class="layer-fields-table">
            <tbody>
              ${grp.fields.map(f => `<tr>
                <td class="layer-field-name">${f.name}</td>
                <td class="layer-field-val">${f.value}</td>
              </tr>`).join('')}
            </tbody>
          </table>
        </div>`;
      }

      if (!html) {
        html = '<div style="color:var(--text-muted); padding:1rem; text-align:center;">No parsed fields available for this frame.</div>';
      }

      container.innerHTML = html;
    }

    let currentPacketHex = '';
    let currentPacketText = '';
    let currentDecoderMode = 'text';

    function setDecoderMode(mode) {
      currentDecoderMode = mode;
      document.querySelectorAll('#packetModal [id^="btnMode"]').forEach(b => b.classList.remove('btn-primary'));
      const activeBtn = document.getElementById('btnMode' + mode.charAt(0).toUpperCase() + mode.slice(1));
      if (activeBtn) activeBtn.classList.add('btn-primary');

      const tipText = document.getElementById('decoderTipText');
      if (mode === 'text') {
        tipText.innerText = "✨ Decoded Plain Text: Strips non-printable control bytes and presents readable HTTP requests, URLs, queries, and headers right on screen.";
      } else if (mode === 'base64') {
        tipText.innerText = "🔓 Base64 & URL Decoder: Automatically detects Base64 tokens and converts %20, %2F, %3D percent-encoded strings into plain text.";
      } else if (mode === 'json') {
        tipText.innerText = "📦 Formatted JSON: Automatically extracts, formats, and indents JSON objects found in application payloads.";
      } else if (mode === 'hex') {
        tipText.innerText = "💻 Wireshark Hex Dump: Standard 3-column raw binary offset, hex bytes, and ASCII side-by-side view.";
      } else if (mode === 'edit') {
        tipText.innerHTML = "<strong>✏️ Live In-Place Editor:</strong> Edit payload text directly in the box below, then click <strong style='color:#34d399;'>[🚀 Send / Inject Edited Packet]</strong> to transmit it into the live stream.";
      }

      if (selectedPacketIndex >= 0 && displayedPackets[selectedPacketIndex]) {
        renderHexDump(displayedPackets[selectedPacketIndex]);
      }
    }

    function renderHexDump(p) {
      const container = document.getElementById('modalHexDump');
      let hexString = p.raw_hex || '';
      let textString = p.payload_text || '';

      if (!hexString) {
        const sampleText = `${p.summary} Length:${p.raw_length} Time:${p.timestamp_ns}`;
        const bytes = Array.from(new TextEncoder().encode(sampleText));
        hexString = bytes.map(b => b.toString(16).padStart(2, '0').toUpperCase()).join(' ');
        textString = sampleText;
      }

      currentPacketHex = hexString;
      currentPacketText = textString;

      if (currentDecoderMode === 'edit') {
        // Mode 0: Live Interactive In-Place Editor
        container.style.padding = '0.5rem';
        container.innerHTML = `
          <div style="display:flex; flex-direction:column; gap:0.5rem;">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem; background:rgba(255,255,255,0.03); padding:0.5rem 0.75rem; border-radius:6px;">
              <div style="font-size:0.8rem; color:#f1f5f9; font-weight:600;">
                ✏️ Editable Application Payload (${p.layers.join(' ▶ ')})
              </div>
              <div style="display:flex; gap:0.4rem;">
                <button class="btn" style="font-size:0.75rem; padding:0.2rem 0.55rem;" onclick="resetEditPayload()">↺ Revert</button>
                <button class="btn btn-primary" style="font-size:0.75rem; padding:0.25rem 0.75rem; background:linear-gradient(135deg, #10b981 0%, #06b6d4 100%); font-weight:700;" onclick="submitInPlaceEdit()">🚀 Send / Inject Edited Packet</button>
              </div>
            </div>
            <textarea id="inPlacePayloadInput" rows="7" style="width:100%; box-sizing:border-box; background:#000; border:1px solid var(--accent); border-radius:6px; padding:0.75rem; font-family:var(--mono); font-size:0.85rem; color:#38bdf8; outline:none; resize:vertical; min-height:140px;">${escapeHtml(textString || p.summary)}</textarea>
            <div style="display:flex; justify-content:space-between; align-items:center; font-size:0.72rem; color:var(--text-muted);">
              <span>Directly edit any HTTP header, path, query, or text above.</span>
              <button class="btn" style="font-size:0.72rem; padding:0.15rem 0.5rem;" onclick="openCraftModal()">Advanced Crafter (Change IP/Port) ↗</button>
            </div>
          </div>
        `;
        setTimeout(() => {
          const ta = document.getElementById('inPlacePayloadInput');
          if (ta) ta.focus();
        }, 50);
        return;
      }

      if (currentDecoderMode === 'text') {
        // Mode 1: Clean Readable Plain Text (Default)
        let output = `=== 📄 DECODED READABLE APPLICATION STREAM ===\n`;
        output += `Protocol Stack : ${p.layers.join(' ▶ ')}\n`;
        output += `Frame Summary  : ${p.summary}\n`;
        output += `Payload Length : ${p.raw_length} bytes\n\n`;

        const getField = (name) => {
          const f = (p.fields || []).find(f => f.name === name);
          return f ? f.value : '';
        };

        const method = getField('http.method');
        const uri = getField('http.uri') || getField('http.path');
        const host = getField('http.host');
        const ua = getField('http.user_agent');
        const dnsQuery = getField('dns.query_name') || getField('dns.query');
        const tlsSni = getField('tls.sni');

        if (method || uri || host) {
          output += `--- 🌐 Extracted Web Request ---\n`;
          if (method) output += `Method     : ${method}\n`;
          if (uri)    output += `Target URL : ${uri}\n`;
          if (host)   output += `Host       : ${host}\n`;
          if (ua)     output += `User-Agent : ${ua}\n\n`;
        }

        if (dnsQuery) {
          output += `--- 🔎 Extracted DNS Query ---\n`;
          output += `Domain Name : ${dnsQuery}\n\n`;
        }

        if (tlsSni) {
          output += `--- 🔒 Extracted TLS Session ---\n`;
          output += `Server Name (SNI) : ${tlsSni}\n`;
          output += `Security Notice   : Encrypted TLS cryptographic session\n\n`;
        }

        output += `--- 📝 Clean Printable ASCII Stream ---\n`;
        const cleanedText = textString.replace(/\.{3,}/g, ' [..] ').trim();
        output += cleanedText || '(No printable ASCII string found in this binary segment)';
        container.innerText = output;

      } else if (currentDecoderMode === 'base64') {
        // Mode 2: Base64 & URL Auto-Decoder
        let output = `=== 🔓 AUTOMATIC BASE64 & URL DECODER ===\n\n`;
        let foundAny = false;

        const fullContent = textString + ' ' + (p.fields || []).map(f => f.value).join(' ');
        if (fullContent.includes('%')) {
          const urlMatches = fullContent.match(/(https?:\/\/[^\s]+|(?:\/[a-zA-Z0-9_\-\.\?&=%+]+))/g);
          if (urlMatches) {
            urlMatches.slice(0, 5).forEach((u, i) => {
              try {
                const dec = decodeURIComponent(u.replace(/\+/g, ' '));
                if (dec !== u) {
                  foundAny = true;
                  output += `[URL Percent-Decode #${i + 1}]\n  Raw    : ${u}\n  Decoded: ${dec}\n\n`;
                }
              } catch (_) {}
            });
          }
        }

        const b64Regex = /(?:[A-Za-z0-9+/]{4}){2,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?/g;
        const b64Candidates = fullContent.match(b64Regex);
        if (b64Candidates) {
          b64Candidates.slice(0, 5).forEach((b, i) => {
            try {
              const decoded = atob(b);
              if (/^[\x20-\x7E\r\n\t]+$/.test(decoded)) {
                foundAny = true;
                output += `[Base64 Decode #${i + 1}]\n  Encoded: ${b}\n  Decoded: ${decoded}\n\n`;
              }
            } catch (_) {}
          });
        }

        if (!foundAny) {
          output += `No Base64 authorization tokens or URL-encoded (%20) sequences found in this packet.\n\n`;
          output += `Raw Text Preview:\n${textString.replace(/\.{3,}/g, ' ')}\n`;
        }
        container.innerText = output;

      } else if (currentDecoderMode === 'json') {
        // Mode 3: Formatted JSON
        let output = `=== 📦 JSON / API PAYLOAD DECODER ===\n\n`;
        let jsonFound = false;

        const candidates = [textString];
        (p.fields || []).forEach(f => candidates.push(f.value));

        for (const c of candidates) {
          const start = c.indexOf('{');
          const end = c.lastIndexOf('}');
          if (start >= 0 && end > start) {
            const sub = c.slice(start, end + 1);
            try {
              const obj = JSON.parse(sub);
              output += `✅ Found & Formatted JSON Object:\n`;
              output += JSON.stringify(obj, null, 2);
              jsonFound = true;
              break;
            } catch (_) {}
          }
        }

        if (!jsonFound) {
          output += `No JSON structure found in this packet payload.\n`;
          output += `Protocol: ${p.layers.join(' ▶ ')}\n`;
          output += `Summary : ${p.summary}\n\n`;
          output += `Decoded Packet Fields:\n`;
          (p.fields || []).forEach(f => {
            output += `  ${f.name.padEnd(20)} = ${f.value}\n`;
          });
        }
        container.innerText = output;

      } else {
        // Mode 4: Classic Wireshark Hex Dump
        const bytes = hexString.split(/\s+/).filter(Boolean);
        let output = '';

        for (let i = 0; i < bytes.length; i += 16) {
          const offset = i.toString(16).padStart(4, '0').toUpperCase();
          const chunk = bytes.slice(i, i + 16);
          const hexPart1 = chunk.slice(0, 8).join(' ');
          const hexPart2 = chunk.slice(8, 16).join(' ');
          const hexFormatted = (hexPart1 + '  ' + hexPart2).padEnd(49, ' ');

          let asciiPart = '';
          for (let j = 0; j < chunk.length; j++) {
            const charCode = parseInt(chunk[j], 16);
            if (charCode >= 32 && charCode <= 126) {
              asciiPart += String.fromCharCode(charCode);
            } else {
              asciiPart += '.';
            }
          }

          output += `${offset}   ${hexFormatted}   |${asciiPart}|\n`;
        }
        container.innerText = output;
      }
    }

    function copyPacketHex() {
      if (navigator.clipboard) navigator.clipboard.writeText(currentPacketHex);
      alert('Raw Hex stream copied to clipboard!');
    }
    function copyPacketText() {
      if (navigator.clipboard) navigator.clipboard.writeText(currentPacketText);
      alert('Printable ASCII text copied to clipboard!');
    }
    function copyPacketJson() {
      if (selectedPacketIndex >= 0 && displayedPackets[selectedPacketIndex]) {
        if (navigator.clipboard) {
          navigator.clipboard.writeText(JSON.stringify(displayedPackets[selectedPacketIndex], null, 2));
        }
        alert('Decoded Packet JSON copied to clipboard!');
      }
    }

    document.addEventListener('keydown', (e) => {
      if (document.getElementById('packetModal').style.display === 'flex') {
        if (e.key === 'Escape') closePacketModal();
        if (e.key === 'ArrowUp' || e.key === 'ArrowLeft') navigatePacket(-1);
        if (e.key === 'ArrowDown' || e.key === 'ArrowRight') navigatePacket(1);
      }
      if (document.getElementById('craftModal') && document.getElementById('craftModal').style.display === 'flex') {
        if (e.key === 'Escape') closeCraftModal();
      }
    });

    function renderFlows() {
      const filter = document.getElementById('flowFilter').value.toLowerCase();
      const tbody = document.getElementById('flowsTableBody');
      if (!flowsData || flowsData.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; padding: 2rem; color: var(--text-muted);">No active flows recorded.</td></tr>';
        return;
      }

      const filtered = flowsData.filter(f => {
        if (!filter) return true;
        const text = `${f.key.src_ip}:${f.key.src_port} ${f.key.dst_ip}:${f.key.dst_port} ${f.app_proto || ''}`.toLowerCase();
        return text.includes(filter);
      });

      tbody.innerHTML = filtered.map(f => {
        const protoName = f.key.protocol === 6 ? 'TCP' : f.key.protocol === 17 ? 'UDP' : f.key.protocol;
        return `<tr>
          <td>${f.key.src_ip}:${f.key.src_port}</td>
          <td>${f.key.dst_ip}:${f.key.dst_port}</td>
          <td>${protoBadge(protoName)}</td>
          <td>${f.packet_count}</td>
          <td>${formatBytes(f.byte_count)}</td>
          <td>${f.app_proto || 'General'}</td>
          <td>${f.duration_secs ? f.duration_secs.toFixed(1) + 's' : '<1s'}</td>
        </tr>`;
      }).join('');
    }

    function renderAnomalies() {
      const container = document.getElementById('anomaliesContainer');
      if (anomaliesData && anomaliesData.length > 0) {
        document.getElementById('tabAnomalyCount').innerText = anomaliesData.length;
      }
      if (!anomaliesData || anomaliesData.length === 0) {
        container.innerHTML = '<p style="text-align:center; padding: 2rem; color: var(--text-muted);">No security anomalies detected. System running normally.</p>';
        return;
      }

      container.innerHTML = anomaliesData.slice().reverse().map(a => {
        const sevClass = a.severity === 'Critical' ? 'badge-critical' : a.severity === 'Warning' ? 'badge-warning' : 'badge-info';
        const remediation = (a.evidence || []).find(e => e.startsWith('Remediation: '));
        const otherEvidence = (a.evidence || []).filter(e => !e.startsWith('Remediation: '));
        const evidenceTags = otherEvidence.map(e => `<span class="evidence-tag">${escapeHtml(e)}</span>`).join('');
        const remediationHtml = remediation ? `<div class="remediation-tag">🛡️ <strong>Security Remediation:</strong> ${escapeHtml(remediation.replace('Remediation: ', ''))}</div>` : '';
        return `<div class="anomaly-card">
          <div class="anomaly-header">
            <span class="anomaly-title">${escapeHtml(a.category)}: ${escapeHtml(a.description)}</span>
            <span class="badge ${sevClass}">${escapeHtml(a.severity)}</span>
          </div>
          <div style="margin-top:0.4rem;">${evidenceTags}</div>
          ${remediationHtml}
        </div>`;
      }).join('');
    }

    async function fetchData() {
      if (isPaused) return;
      try {
        const [statsRes, pktsRes, flowsRes, anomaliesRes] = await Promise.all([
          fetch('/api/v1/stats').then(r => r.json()).catch(() => null),
          fetch('/api/v1/packets').then(r => r.json()).catch(() => null),
          fetch('/api/v1/flows').then(r => r.json()).catch(() => null),
          fetch('/api/v1/anomalies').then(r => r.json()).catch(() => null)
        ]);

        const now = Date.now();
        const deltaSec = (now - lastTime) / 1000.0;

        if (statsRes) {
          document.getElementById('kpiPackets').innerText = statsRes.packets_captured.toLocaleString();
          document.getElementById('kpiBytes').innerText = formatBytes(statsRes.bytes_captured);
          document.getElementById('kpiFlows').innerText = statsRes.active_flows;
          document.getElementById('kpiAnomalies').innerText = statsRes.anomalies_detected;
          document.getElementById('tabAnomalyCount').innerText = statsRes.anomalies_detected;
          document.getElementById('kpiUptime').innerText = Math.round(statsRes.uptime_secs) + 's';

          if (deltaSec > 0 && lastPackets > 0) {
            const pps = Math.max(0, Math.round((statsRes.packets_captured - lastPackets) / deltaSec));
            const bps = Math.max(0, Math.round((statsRes.bytes_captured - lastBytes) / deltaSec / 1024));
            document.getElementById('kpiPps').innerText = `Rate: ${pps} pps`;
            document.getElementById('kpiBps').innerText = `Throughput: ${bps} KB/s`;
          }

          lastPackets = statsRes.packets_captured;
          lastBytes = statsRes.bytes_captured;
          lastTime = now;
        }

        if (pktsRes) {
          packetsData = pktsRes;
          const modal = document.getElementById('packetModal');
          if (!modal || modal.style.display !== 'flex') {
            try { renderPackets(); } catch(e) { console.error('Packets render error:', e); }
          }
        }

        if (flowsRes) {
          flowsData = flowsRes;
          try { renderFlows(); } catch(e) { console.error('Flows render error:', e); }
        }

        if (anomaliesRes) {
          anomaliesData = anomaliesRes;
          try { renderAnomalies(); } catch(e) { console.error('Anomalies render error:', e); }
        }
      } catch (err) {
        console.error('Fetch error:', err);
      }
    }

    async function cleanDataVolume() {
      if (!confirm('⚠️ Are you sure you want to clean and remove all stored packet capture files (.parquet) from disk?\n\nThis will permanently delete saved packet capture volume from ./deephat/data/ to free up disk space.')) {
        return;
      }
      try {
        const res = await fetch('/api/v1/clean-data', { method: 'POST' });
        const data = await res.json();
        alert(`✅ Stored Data Volume Cleaned!\n\nRemoved: ${data.files_removed} .parquet capture file(s)\nFreed Disk Space: ${formatBytes(data.freed_bytes)}\nLocation: ${data.directory}`);
        fetchData();
      } catch (err) {
        alert('Failed to clean data: ' + err);
      }
    }

    let currentJsonData = '';
    function openGuideModal() {
      document.getElementById('guideModal').style.display = 'flex';
    }
    function closeGuideModal() {
      document.getElementById('guideModal').style.display = 'none';
    }
    function switchGuideTab(tabId, btnId) {
      document.querySelectorAll('.guide-tab-pane').forEach(el => el.style.display = 'none');
      document.querySelectorAll('#guideModal .btn').forEach(b => {
        if (b.id && b.id.startsWith('btnGuideTab')) b.classList.remove('btn-primary');
      });
      document.getElementById(tabId).style.display = 'block';
      if (document.getElementById(btnId)) {
        document.getElementById(btnId).classList.add('btn-primary');
      }
    }
    function copySnippet(elementId) {
      const el = document.getElementById(elementId);
      if (el && navigator.clipboard) {
        navigator.clipboard.writeText(el.innerText);
        alert('Copied to clipboard! Ready to paste into GraphiQL or your tool.');
      }
    }

    function openJsonModal() {
      document.getElementById('jsonModal').style.display = 'flex';
      loadJsonEndpoint('/api/v1/stats', 'btnJsonStats');
    }
    function closeJsonModal() {
      document.getElementById('jsonModal').style.display = 'none';
    }
    async function loadJsonEndpoint(url, btnId) {
      document.querySelectorAll('#jsonModal .btn').forEach(b => {
        if (b.id && b.id.startsWith('btnJson')) b.style.borderColor = 'var(--card-border)';
      });
      if (document.getElementById(btnId)) {
        document.getElementById(btnId).style.borderColor = 'var(--accent)';
      }
      document.getElementById('rawLink').href = url;
      document.getElementById('jsonPre').innerText = 'Loading ' + url + '...';
      try {
        const res = await fetch(url);
        const data = await res.json();
        currentJsonData = JSON.stringify(data, null, 2);
        document.getElementById('jsonPre').innerText = currentJsonData;
      } catch (e) {
        document.getElementById('jsonPre').innerText = 'Error fetching ' + url + ': ' + e;
      }
    }
    function copyJson() {
      if (navigator.clipboard) {
        navigator.clipboard.writeText(currentJsonData);
      }
      alert('API JSON copied to clipboard!');
    }

    function openCraftModal() {
      document.getElementById('craftModal').style.display = 'flex';
    }
    function closeCraftModal() {
      document.getElementById('craftModal').style.display = 'none';
    }

    const craftPresets = {
      'http_get': {
        proto: 'HTTP',
        srcIp: '192.168.1.105',
        srcPort: 54321,
        dstIp: '93.184.216.34',
        dstPort: 80,
        ttl: 64,
        summary: 'HTTP GET /index.html',
        payload: 'GET /index.html HTTP/1.1\nHost: example.com\nUser-Agent: Orcas-Territory-Injector/1.0\nAccept: text/html,application/json\nConnection: keep-alive'
      },
      'http_post': {
        proto: 'HTTP',
        srcIp: '192.168.1.105',
        srcPort: 54322,
        dstIp: '104.21.45.12',
        dstPort: 443,
        ttl: 64,
        summary: 'HTTP POST /api/v1/auth - Injected Credentials',
        payload: 'POST /api/v1/auth HTTP/1.1\nHost: target-api.com\nContent-Type: application/json\nAuthorization: Bearer orcas_secret_token_123\n\n{\n  "user": "admin",\n  "action": "grant_access",\n  "system": "Orcas-Territory"\n}'
      },
      'dns_query': {
        proto: 'DNS',
        srcIp: '192.168.1.105',
        srcPort: 53123,
        dstIp: '8.8.8.8',
        dstPort: 53,
        ttl: 128,
        summary: 'DNS Standard Query A internal.corp.network',
        payload: 'internal.corp.network'
      },
      'tls_client_hello': {
        proto: 'TLS',
        srcIp: '192.168.1.105',
        srcPort: 49152,
        dstIp: '142.250.190.46',
        dstPort: 443,
        ttl: 64,
        summary: 'TLS 1.3 ClientHello (SNI: secure-portal.org)',
        payload: 'TLSv1.3 Handshake ClientHello\nServer Name Indication: secure-portal.org\nCipher Suites: TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256\nSupported Versions: TLS 1.3, TLS 1.2'
      },
      'icmp_ping': {
        proto: 'ICMP',
        srcIp: '192.168.1.105',
        srcPort: 0,
        dstIp: '1.1.1.1',
        dstPort: 0,
        ttl: 255,
        summary: 'ICMP Echo Request (Ping)',
        payload: 'Echo (Ping) Request id=0x42fa seq=1 data=OrcasDiagnosticBeacon'
      }
    };

    function applyCraftPreset(presetKey) {
      const p = craftPresets[presetKey];
      if (!p) return;
      document.getElementById('craftProto').value = p.proto;
      document.getElementById('craftSrcIp').value = p.srcIp;
      document.getElementById('craftSrcPort').value = p.srcPort;
      document.getElementById('craftDstIp').value = p.dstIp;
      document.getElementById('craftDstPort').value = p.dstPort;
      document.getElementById('craftTtl').value = p.ttl;
      document.getElementById('craftSummary').value = p.summary;
      document.getElementById('craftPayload').value = p.payload;
    }

    function escapeHtml(str) {
      return (str || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    }

    function resetEditPayload() {
      if (selectedPacketIndex >= 0 && displayedPackets[selectedPacketIndex]) {
        const p = displayedPackets[selectedPacketIndex];
        const ta = document.getElementById('inPlacePayloadInput');
        if (ta) ta.value = p.payload_text || p.summary;
      }
    }

    async function submitInPlaceEdit() {
      if (selectedPacketIndex < 0 || !displayedPackets[selectedPacketIndex]) return;
      const p = displayedPackets[selectedPacketIndex];
      const ta = document.getElementById('inPlacePayloadInput');
      if (!ta) return;
      const editedPayload = ta.value;

      const getField = (name) => {
        const f = (p.fields || []).find(f => f.name === name);
        return f ? f.value : '';
      };
      const src_ip = getField('ip.src') || getField('ipv6.src') || '192.168.1.105';
      const dst_ip = getField('ip.dst') || getField('ipv6.dst') || '93.184.216.34';
      const src_port = parseInt(getField('tcp.src_port') || getField('udp.src_port') || '54321', 10);
      const dst_port = parseInt(getField('tcp.dst_port') || getField('udp.dst_port') || '80', 10);
      const protocol = p.layers[p.layers.length - 1] || 'TCP';
      const ttl = parseInt(getField('ip.ttl') || '64', 10);

      try {
        const res = await fetch('/api/v1/inject-packet', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            src_ip,
            dst_ip,
            src_port: isNaN(src_port) ? null : src_port,
            dst_port: isNaN(dst_port) ? null : dst_port,
            protocol,
            ttl: isNaN(ttl) ? 64 : ttl,
            summary: `[EDITED] ${p.summary}`,
            payload: editedPayload
          })
        });
        const data = await res.json();
        alert(`🚀 Edited Packet Transmitted & Injected Successfully!\n\nPacket ID: #${data.packet_id}\nProtocol: ${protocol}\nBytes: ${data.injected_bytes}\nStream: ${src_ip}:${src_port || 0} ➔ ${dst_ip}:${dst_port || 0}`);
        closePacketModal();
        fetchData();
      } catch (err) {
        alert('Failed to transmit edited packet: ' + err);
      }
    }

    function editPacketByIndex(idx) {
      inspectPacket(idx);
      setDecoderMode('edit');
    }

    function editCurrentPacket() {
      setDecoderMode('edit');
    }

    async function submitInjectedPacket() {
      const src_ip = document.getElementById('craftSrcIp').value.trim();
      const dst_ip = document.getElementById('craftDstIp').value.trim();
      const src_port = parseInt(document.getElementById('craftSrcPort').value, 10) || null;
      const dst_port = parseInt(document.getElementById('craftDstPort').value, 10) || null;
      const protocol = document.getElementById('craftProto').value;
      const ttl = parseInt(document.getElementById('craftTtl').value, 10) || 64;
      const summary = document.getElementById('craftSummary').value.trim() || `Injected ${protocol} frame`;
      const payload = document.getElementById('craftPayload').value;

      if (!src_ip || !dst_ip) {
        alert('Please provide both Source IP and Destination IP.');
        return;
      }

      try {
        const res = await fetch('/api/v1/inject-packet', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ src_ip, dst_ip, src_port, dst_port, protocol, ttl, summary, payload })
        });
        const data = await res.json();
        closeCraftModal();
        alert(`🚀 Packet Injected Successfully!\n\nID: #${data.packet_id}\nProtocol: ${protocol}\nLength: ${data.injected_bytes} bytes\nStream: ${src_ip}:${src_port || 0} ➔ ${dst_ip}:${dst_port || 0}\n\nThe packet is now live in the stream!`);
        fetchData();
      } catch (err) {
        alert('Failed to inject packet: ' + err);
      }
    }

    setInterval(fetchData, 1000);
    fetchData();
  </script>
</body>
</html>
"#;

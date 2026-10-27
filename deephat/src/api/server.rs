//! Orcas-Territory by Khajumsanjog — REST API & Web Dashboard Server
//!
//! Exposes live capture stats, packet streams, flow records, anomaly alerts,
//! and an embedded browser dashboard via Axum and GraphQL.

use std::sync::Arc;

use axum::{
    extract::State,
    http::StatusCode,
    response::{Html, Json},
    routing::get,
    Router,
};
use serde::Serialize;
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
      <a href="/graphql" target="_blank" class="btn">⚡ GraphQL IDE</a>
      <button class="btn" onclick="openJsonModal()">📊 API JSON</button>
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
        <div class="kpi-sub" id="kpiBps">Throughput: 0 KB/s</div>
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
      <button class="tab-btn active" onclick="switchTab('packetsTab')">📦 Live Packets</button>
      <button class="tab-btn" onclick="switchTab('flowsTab')">🔀 Active Flows</button>
      <button class="tab-btn" onclick="switchTab('anomaliesTab')">🚨 Threat Anomalies (<span id="tabAnomalyCount">0</span>)</button>
    </div>

    <!-- Tab 1: Live Packets -->
    <div id="packetsTab" class="tab-pane active">
      <div class="card">
        <div class="card-header">
          <div class="card-title">📦 Real-Time Packet Stream</div>
          <input type="text" id="packetFilter" class="search-box" placeholder="Filter by IP, Protocol, Port, URL..." oninput="renderPackets()">
        </div>
        <div class="table-container">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>Time</th>
                <th>Source</th>
                <th>Destination</th>
                <th>Protocol</th>
                <th>Length</th>
                <th>Summary & Extracted Metadata</th>
              </tr>
            </thead>
            <tbody id="packetsTableBody">
              <tr><td colspan="7" style="text-align:center; padding: 2rem; color: var(--text-muted);">Waiting for packet stream...</td></tr>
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

    function switchTab(tabId) {
      document.querySelectorAll('.tab-pane').forEach(el => el.classList.remove('active'));
      document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
      document.getElementById(tabId).classList.add('active');
      event.target.classList.add('active');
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
      const p = (proto || 'OTHER').toUpperCase();
      let cls = 'badge-other';
      if (p.includes('TCP')) cls = 'badge-tcp';
      else if (p.includes('UDP')) cls = 'badge-udp';
      else if (p.includes('DNS')) cls = 'badge-dns';
      else if (p.includes('HTTP')) cls = 'badge-http';
      else if (p.includes('TLS')) cls = 'badge-tls';
      else if (p.includes('ICMP')) cls = 'badge-icmp';
      return `<span class="badge ${cls}">${p}</span>`;
    }

    function renderPackets() {
      const filter = document.getElementById('packetFilter').value.toLowerCase();
      const tbody = document.getElementById('packetsTableBody');
      if (!packetsData || packetsData.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; padding: 2rem; color: var(--text-muted);">No packets captured yet.</td></tr>';
        return;
      }

      const filtered = packetsData.filter(p => {
        if (!filter) return true;
        const text = (p.summary + ' ' + p.layers.join(' ') + ' ' + (p.fields || []).map(f => f.value).join(' ')).toLowerCase();
        return text.includes(filter);
      });

      tbody.innerHTML = filtered.slice(-60).reverse().map((p, idx) => {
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

        return `<tr>
          <td style="color: var(--text-muted);">${idx + 1}</td>
          <td>${formatTime(p.timestamp_ns)}</td>
          <td>${srcFormatted}</td>
          <td>${dstFormatted}</td>
          <td>${protoBadge(proto)}</td>
          <td>${p.raw_length} B</td>
          <td style="color: #e2e8f0;">${p.summary}</td>
        </tr>`;
      }).join('');
    }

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
      document.getElementById('tabAnomalyCount').innerText = anomaliesData.length;
      if (!anomaliesData || anomaliesData.length === 0) {
        container.innerHTML = '<p style="text-align:center; padding: 2rem; color: var(--text-muted);">No security anomalies detected. System running normally.</p>';
        return;
      }

      container.innerHTML = anomaliesData.slice().reverse().map(a => {
        const sevClass = a.severity === 'Critical' ? 'badge-critical' : a.severity === 'Warning' ? 'badge-warning' : 'badge-info';
        const evidenceTags = (a.evidence || []).map(e => `<span class="evidence-tag">${e}</span>`).join('');
        return `<div class="anomaly-card">
          <div class="anomaly-header">
            <span class="anomaly-title">${a.category}: ${a.description}</span>
            <span class="badge ${sevClass}">${a.severity}</span>
          </div>
          <div>${evidenceTags}</div>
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
          renderPackets();
        }

        if (flowsRes) {
          flowsData = flowsRes;
          renderFlows();
        }

        if (anomaliesRes) {
          anomaliesData = anomaliesRes;
          renderAnomalies();
        }
      } catch (err) {
        console.error('Fetch error:', err);
      }
    }

    let currentJsonData = '';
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

    setInterval(fetchData, 1000);
    fetchData();
  </script>
</body>
</html>
"#;

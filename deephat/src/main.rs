//! DeepHat — Main entry point
//!
//! Runs the full pipeline: capture → decode → analysis → storage + TUI + API.

use std::sync::Arc;
use std::time::Instant;

use clap::Parser;
use tokio::sync::RwLock;
use tracing::{error, info};

use deephat::analysis::intelligence::IntelligenceEngine;
use deephat::api::server::{self, AppState};
use deephat::capture::engine::CaptureEngine;
use deephat::config::DeepHatConfig;
use deephat::protocol::decoder::ProtocolDecoder;
use deephat::storage::parquet_writer::ParquetStorage;
use deephat::tui::app::{self, TuiState};
use deephat::types::*;

#[derive(Parser)]
#[command(name = "orcas-territory", version, about = "🐋 Orcas-Territory by Khajumsanjog — Next-gen network analyzer")]
struct Cli {
    /// Network interface to capture on (e.g. en0, eth0).
    #[arg(short, long, default_value = "en0")]
    interface: String,

    /// BPF filter expression (e.g. "tcp port 80").
    #[arg(short, long)]
    filter: Option<String>,

    /// Config file path.
    #[arg(short, long)]
    config: Option<String>,

    /// Disable TUI (headless mode).
    #[arg(long)]
    no_tui: bool,

    /// Disable REST/GraphQL API & Web Dashboard.
    #[arg(long)]
    no_api: bool,

    /// API port.
    #[arg(long, default_value = "8080")]
    port: u16,

    /// List available network interfaces and exit.
    #[arg(long)]
    list_interfaces: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "deephat=info".into()),
        )
        .init();

    let cli = Cli::parse();

    // List interfaces and exit
    if cli.list_interfaces {
        match CaptureEngine::list_interfaces() {
            Ok(ifaces) => {
                println!("Available network interfaces:");
                println!("{:<20} {:<40} {}", "Name", "Addresses", "Description");
                println!("{}", "─".repeat(80));
                for iface in ifaces {
                    println!(
                        "{:<20} {:<40} {}",
                        iface.name,
                        iface.addresses.join(", "),
                        iface.description,
                    );
                }
            }
            Err(e) => {
                error!("Failed to list interfaces: {}", e);
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    // Load config
    let mut config = DeepHatConfig::load(cli.config.as_deref());
    config.capture.interface = cli.interface;
    config.capture.bpf_filter = cli.filter;
    config.api.port = cli.port;

    info!("DeepHat v{} starting", env!("CARGO_PKG_VERSION"));
    info!("Capture interface: {}", config.capture.interface);
    if let Some(ref f) = config.capture.bpf_filter {
        info!("BPF filter: {}", f);
    }

    let start_time = Instant::now();

    // ── Initialize components ────────────────────────────────────────────
    let capture_engine = Arc::new(CaptureEngine::new(config.capture.clone()));
    let decoder = Arc::new(ProtocolDecoder::new());
    let mut intelligence = IntelligenceEngine::new(&config.analysis);
    let mut storage = ParquetStorage::new(config.storage.clone());

    // Shared state for TUI and API
    let shared_packets: Arc<RwLock<Vec<DecodedPacket>>> = Arc::new(RwLock::new(Vec::new()));
    let shared_flows: Arc<RwLock<Vec<FlowRecord>>> = Arc::new(RwLock::new(Vec::new()));
    let shared_anomalies: Arc<RwLock<Vec<Anomaly>>> = Arc::new(RwLock::new(Vec::new()));
    let shared_stats: Arc<RwLock<CaptureStats>> = Arc::new(RwLock::new(CaptureStats::default()));

    // ── Start capture ────────────────────────────────────────────────────
    let mut packet_rx = capture_engine.start().await?;

    // ── Start API & Web Dashboard Server ──────────────────────────────────
    if !cli.no_api {
        let api_state = Arc::new(AppState {
            capture_engine: Arc::clone(&capture_engine),
            packets: Arc::clone(&shared_packets),
            flow_records: Arc::clone(&shared_flows),
            anomalies: Arc::clone(&shared_anomalies),
            stats: Arc::clone(&shared_stats),
        });

        let api_config = config.api.clone();
        tokio::spawn(async move {
            if let Err(e) = server::start_server(&api_config, api_state).await {
                error!("API server error: {}", e);
            }
        });
        info!("Web Dashboard running at: http://localhost:{}", config.api.port);
    }

    // ── Processing pipeline (decode → analyze → store) ───────────────────
    let packets_ref = Arc::clone(&shared_packets);
    let flows_ref = Arc::clone(&shared_flows);
    let anomalies_ref = Arc::clone(&shared_anomalies);
    let stats_ref = Arc::clone(&shared_stats);
    let decoder_clone = Arc::clone(&decoder);

    let pipeline_handle = tokio::spawn(async move {
        while let Some(raw_packet) = packet_rx.recv().await {
            // Decode
            let decoded = match decoder_clone.decode(&raw_packet.data, raw_packet.timestamp_ns) {
                Ok(d) => d,
                Err(e) => {
                    error!("Decode error: {}", e);
                    continue;
                }
            };

            // Analyze
            let new_anomalies = intelligence.process(&decoded);

            // Store
            storage.buffer_packet(&decoded);

            // Update shared state
            {
                let mut pkts = packets_ref.write().await;
                pkts.push(decoded);
                // Keep only the last 10,000 packets in memory
                if pkts.len() > 10_000 {
                    let excess = pkts.len() - 10_000;
                    pkts.drain(0..excess);
                }
            }

            if !new_anomalies.is_empty() {
                let mut anomalies = anomalies_ref.write().await;
                anomalies.extend(new_anomalies);
            }

            // Periodically update flows and stats
            {
                let mut flows = flows_ref.write().await;
                *flows = intelligence.active_flows();
            }
            {
                let mut stats = stats_ref.write().await;
                stats.packets_captured += 1;
                stats.bytes_captured += raw_packet.data.len() as u64;
                stats.active_flows = intelligence.flow_count() as u64;
                stats.anomalies_detected = intelligence.anomalies().len() as u64;
                stats.uptime_secs = start_time.elapsed().as_secs_f64();
            }
        }
    });

    // ── Start TUI ────────────────────────────────────────────────────────
    if !cli.no_tui {
        let tui_state = TuiState {
            packets: Arc::clone(&shared_packets),
            flows: Arc::clone(&shared_flows),
            anomalies: Arc::clone(&shared_anomalies),
            stats: Arc::clone(&shared_stats),
        };

        app::run_tui(tui_state).await?;

        // TUI exited — stop capture
        capture_engine.stop();
    } else {
        info!("Running in headless mode. Press Ctrl+C to stop.");
        tokio::signal::ctrl_c().await?;
        capture_engine.stop();
    }

    // Wait for pipeline to drain
    pipeline_handle.abort();

    // Final flush
    info!("DeepHat shutting down");

    Ok(())
}

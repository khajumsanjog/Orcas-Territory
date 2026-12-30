//! DeepHat — API-only binary

use std::sync::Arc;
use std::time::Instant;

use clap::Parser;
use tokio::sync::RwLock;
use tracing::{error, info};

use deephat::analysis::credential_vault::CredentialVault;
use deephat::analysis::intelligence::IntelligenceEngine;
use deephat::api::server::{self, AppState};
use deephat::capture::engine::CaptureEngine;
use deephat::config::DeepHatConfig;
use deephat::protocol::decoder::ProtocolDecoder;
use deephat::storage::parquet_writer::ParquetStorage;
use deephat::types::*;

#[derive(Parser)]
#[command(name = "orcas-api", about = "🐋 Orcas-Territory by Khajumsanjog — Headless REST/GraphQL API & Web Dashboard")]
struct Cli {
    #[arg(short, long, default_value = "en0")]
    interface: String,
    #[arg(short, long)]
    filter: Option<String>,
    #[arg(short, long)]
    config: Option<String>,
    #[arg(long, default_value = "8080")]
    port: u16,
    #[arg(long)]
    save_creds: Option<String>,
    #[arg(long)]
    hashcat_out: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("deephat=info,orcas_territory=info")
        .init();

    let cli = Cli::parse();

    let mut config = DeepHatConfig::load(cli.config.as_deref());
    config.capture.interface = cli.interface;
    config.capture.bpf_filter = cli.filter;
    config.api.port = cli.port;

    let start_time = Instant::now();

    info!("🐋 Orcas-Territory API & Web Dashboard starting on port {}", config.api.port);

    let capture_engine = Arc::new(CaptureEngine::new(config.capture.clone()));
    let decoder = Arc::new(ProtocolDecoder::new());

    let (vault, vault_rx) = CredentialVault::new();

    if let Some(path) = cli.save_creds.clone() {
        let mut rx = vault_rx.resubscribe();
        tokio::spawn(async move {
            while let Ok(c) = rx.recv().await {
                let _ = CredentialVault::append_plain(&path, &c);
            }
        });
    }
    if let Some(path) = cli.hashcat_out.clone() {
        let mut rx = vault_rx.resubscribe();
        tokio::spawn(async move {
            while let Ok(c) = rx.recv().await {
                let _ = CredentialVault::append_hashcat(&path, &c);
            }
        });
    }

    let mut intelligence = IntelligenceEngine::new(&config.analysis, Arc::clone(&vault));
    let mut storage = ParquetStorage::new(config.storage.clone());

    let shared_packets: Arc<RwLock<Vec<DecodedPacket>>> = Arc::new(RwLock::new(Vec::new()));
    let shared_flows: Arc<RwLock<Vec<FlowRecord>>> = Arc::new(RwLock::new(Vec::new()));
    let shared_anomalies: Arc<RwLock<Vec<Anomaly>>> = Arc::new(RwLock::new(Vec::new()));
    let shared_stats: Arc<RwLock<CaptureStats>> = Arc::new(RwLock::new(CaptureStats::default()));

    let mut packet_rx = capture_engine.start().await?;

    let api_state = Arc::new(AppState {
        capture_engine: Arc::clone(&capture_engine),
        packets: Arc::clone(&shared_packets),
        flow_records: Arc::clone(&shared_flows),
        anomalies: Arc::clone(&shared_anomalies),
        stats: Arc::clone(&shared_stats),
        credentials: Arc::clone(&vault),
    });

    let api_config = config.api.clone();
    let api_state_clone = Arc::clone(&api_state);
    tokio::spawn(async move {
        if let Err(e) = server::start_server(&api_config, api_state_clone).await {
            error!("API server error: {}", e);
        }
    });
    println!("🌐 Web Dashboard live at: http://localhost:{}", config.api.port);

    let packets_ref = Arc::clone(&shared_packets);
    let flows_ref = Arc::clone(&shared_flows);
    let anomalies_ref = Arc::clone(&shared_anomalies);
    let stats_ref = Arc::clone(&shared_stats);

    let pipeline = tokio::spawn(async move {
        while let Some(raw) = packet_rx.recv().await {
            if let Ok(decoded) = decoder.decode(&raw.data, raw.timestamp_ns) {
                let new_anomalies = intelligence.process(&decoded);
                storage.buffer_packet(&decoded);

                {
                    let mut pkts = packets_ref.write().await;
                    pkts.push(decoded);
                    if pkts.len() > 5_000 {
                        let excess = pkts.len() - 5_000;
                        pkts.drain(0..excess);
                    }
                }

                if !new_anomalies.is_empty() {
                    let mut a = anomalies_ref.write().await;
                    a.extend(new_anomalies);
                }
                {
                    let mut flows = flows_ref.write().await;
                    *flows = intelligence.active_flows();
                }
                {
                    let mut stats = stats_ref.write().await;
                    stats.packets_captured += 1;
                    stats.bytes_captured += raw.data.len() as u64;
                    stats.active_flows = intelligence.flow_count() as u64;
                    stats.anomalies_detected = intelligence.anomalies().len() as u64;
                    stats.uptime_secs = start_time.elapsed().as_secs_f64();
                }
            }
        }
    });

    info!("Running headless. Press Ctrl+C to stop.");
    tokio::signal::ctrl_c().await?;
    capture_engine.stop();
    pipeline.abort();

    Ok(())
}
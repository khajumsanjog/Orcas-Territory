//! DeepHat — Configuration loading and defaults.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Top-level configuration for the DeepHat application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepHatConfig {
    pub capture: CaptureConfig,
    pub storage: StorageConfig,
    pub api: ApiConfig,
    pub analysis: AnalysisConfig,
}

impl Default for DeepHatConfig {
    fn default() -> Self {
        Self {
            capture: CaptureConfig::default(),
            storage: StorageConfig::default(),
            api: ApiConfig::default(),
            analysis: AnalysisConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureConfig {
    /// Network interface to capture on (e.g. "en0", "eth0").
    pub interface: String,
    /// Optional BPF filter string.
    pub bpf_filter: Option<String>,
    /// Ring buffer capacity in megabytes.
    pub ring_buffer_mb: usize,
    /// Snap length in bytes. 0 means capture entire packet.
    pub snaplen: u32,
    /// Whether to enable promiscuous mode.
    pub promiscuous: bool,
    /// Read timeout in milliseconds.
    pub read_timeout_ms: i32,
    /// Channel buffer size for the async pipeline.
    pub channel_buffer: usize,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            interface: String::from("en0"),
            bpf_filter: None,
            ring_buffer_mb: 256,
            snaplen: 65535,
            promiscuous: true,
            read_timeout_ms: 100,
            channel_buffer: 50_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    /// Directory for parquet files.
    pub data_dir: PathBuf,
    /// Maximum file size in MB before rotation.
    pub max_file_size_mb: usize,
    /// Whether to compress parquet output.
    pub compress: bool,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data"),
            max_file_size_mb: 256,
            compress: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
    /// Host to bind the REST/GraphQL API.
    pub host: String,
    /// Port for the REST/GraphQL API.
    pub port: u16,
    /// Whether to enable CORS.
    pub cors_enabled: bool,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            host: String::from("0.0.0.0"),
            port: 8080,
            cors_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisConfig {
    /// Time window in seconds for flow expiry.
    pub flow_timeout_secs: u64,
    /// Maximum number of active flows to track.
    pub max_flows: usize,
    /// Anomaly detection sensitivity (0.0 – 1.0).
    pub anomaly_sensitivity: f64,
    /// Enable DNS tunneling detection.
    pub detect_dns_tunneling: bool,
    /// Enable data exfiltration detection.
    pub detect_exfiltration: bool,
    /// Enable port scan detection.
    pub detect_port_scan: bool,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            flow_timeout_secs: 300,
            max_flows: 100_000,
            anomaly_sensitivity: 0.7,
            detect_dns_tunneling: true,
            detect_exfiltration: true,
            detect_port_scan: true,
        }
    }
}

impl DeepHatConfig {
    /// Load configuration from a TOML file, falling back to defaults.
    pub fn load(path: Option<&str>) -> Self {
        if let Some(p) = path {
            if let Ok(content) = std::fs::read_to_string(p) {
                if let Ok(config) = toml::from_str(&content) {
                    return config;
                }
            }
        }
        // Try default locations
        let default_paths = vec![
            PathBuf::from("deephat.toml"),
            dirs::config_dir()
                .map(|d| d.join("deephat").join("config.toml"))
                .unwrap_or_default(),
        ];
        for p in default_paths {
            if let Ok(content) = std::fs::read_to_string(&p) {
                if let Ok(config) = toml::from_str(&content) {
                    return config;
                }
            }
        }
        Self::default()
    }
}

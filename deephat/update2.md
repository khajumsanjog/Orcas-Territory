Core Philosophy: "See the Leak Before the Attacker Does"
This engine focuses on:

Secrets Detection: Identifying API keys, tokens, and passwords in transit.
Protocol Security Analysis: Flagging insecure protocols (HTTP vs HTTPS, FTP vs SFTP).
Contextual Correlation: Linking the secret to the specific user, host, and application.
Threat Scoring: Assigning a risk score based on the sensitivity of the data and the destination.
1. The Secrets Sentinel Engine
rust
Download
Copy code
// src/analysis/secrets_sentinel.rs
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::{Mutex, broadcast};

#[derive(Debug, Clone, serde::Serialize)]
pub struct SecurityAlert {
    pub id: u64,
    pub timestamp_ns: u64,
    pub severity: Severity,
    pub alert_type: AlertType,
    pub source_ip: IpAddr,
    pub dest_ip: IpAddr,
    pub url: String,
    pub method: String,
    pub context: String, // e.g., "POST /api/login", "Authorization Header"
    pub secret_preview: String, // Masked preview of the secret
    pub protocol: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub enum AlertType {
    InsecureTransport,       // HTTP instead of HTTPS
    PlaintextCredentials,    // Basic Auth or form data in query string
    ExposedSecret,           // API key or token detected
    SensitiveDataLeak,       // PII or financial data in logs/payload
    ProtocolDowngrade,       // TLS 1.0/1.1 detected
    CacheableSensitiveData,  // Sensitive data with Cache-Control: public
}

pub struct SecretsSentinel {
    alert_tx: broadcast::Sender<SecurityAlert>,
    flow_contexts: Arc<Mutex<HashMap<u64, FlowContext>>>,
    alert_counter: std::sync::atomic::AtomicU64,
}

#[derive(Debug, Clone)]
struct FlowContext {
    host: String,
    path: String,
    method: String,
    is_secure: bool,
}

impl SecretsSentinel {
    pub fn new() -> (Self, broadcast::Receiver<SecurityAlert>) {
        let (tx, rx) = broadcast::channel(1000);
        Self {
            alert_tx: tx,
            flow_contexts: Arc::new(Mutex::new(HashMap::new())),
            alert_counter: std::sync::atomic::AtomicU64::new(0),
        }
        (Self {
            alert_tx: tx,
            flow_contexts: Arc::new(Mutex::new(HashMap::new())),
            alert_counter: std::sync::atomic::AtomicU64::new(0),
        }, rx)
    }

    /// Analyzes a decoded packet for security issues.
    pub async fn analyze(&self, packet: &DecodedPacket) -> Vec<SecurityAlert> {
        let mut alerts = Vec::new();
        let is_secure = packet.is_tls();
        let protocol = if is_secure { "https" } else { "http" };
        let host = packet.http_host().unwrap_or_default();
        let path = packet.http_path().unwrap_or_default();
        let method = packet.http_method().unwrap_or("GET").to_string();
        let url = format!("{}://{}{}", protocol, host, path);

        // 1. Insecure Transport Check
        if !is_secure && (method == "POST" || method == "PUT" || packet.get_header("Authorization").is_some()) {
            alerts.push(self.create_alert(
                packet,
                Severity::High,
                AlertType::InsecureTransport,
                "Sensitive data transmitted over unencrypted channel",
                format!("{} {} over HTTP", method, url),
                "Encrypt traffic using TLS 1.3. Avoid transmitting secrets over plaintext.",
            ));
        }

        // 2. Authorization Header Analysis
        if let Some(auth) = packet.get_header("Authorization") {
            if auth.starts_with("Basic ") {
                let (user, pass) = Self::parse_basic_auth(&auth);
                // Mask the password in the preview
                let preview = format!("Basic {}:{}...", user, Self::mask_secret(&pass, 4));
                
                alerts.push(self.create_alert(
                    packet,
                    if is_secure { Severity::Medium } else { Severity::Critical },
                    AlertType::PlaintextCredentials,
                    "Basic Auth detected; consider using Bearer tokens or OAuth",
                    format!("Authorization: {}", preview),
                    if is_secure {
                        "Basic Auth is acceptable over HTTPS but Bearer tokens are preferred for stateless APIs."
                    } else {
                        "Critical: Basic Auth over HTTP exposes credentials in plaintext."
                    },
                ));
            } else if auth.starts_with("Bearer ") {
                let token = auth.trim_start_matches("Bearer ");
                if Self::is_jwt(token) {
                    let claims = Self::decode_jwt_claims(token);
                    if let Some(exp) = claims.get("exp") {
                        // Check if token is about to expire
                        if exp.as_u64().map(|e| e < std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 300).unwrap_or(false) {
                            alerts.push(self.create_alert(
                                packet,
                                Severity::Low,
                                AlertType::ExposedSecret,
                                "JWT token expiring soon",
                                format!("Bearer JWT exp: {}", exp.as_u64().unwrap()),
                                "Ensure token refresh mechanism is in place.",
                            ));
                        }
                    }
                }
            }
        }

        // 3. Query Parameter Secrets
        if let Some(query) = packet.http_query() {
            for pair in query.split('&') {
                let mut kv = pair.splitn(2, '=');
                let key = kv.next().unwrap_or("").to_lowercase();
                let value = kv.next().unwrap_or("");
                
                if Self::is_sensitive_key(&key) {
                    let preview = Self::mask_secret(value, 6);
                    alerts.push(self.create_alert(
                        packet,
                        Severity::High,
                        AlertType::PlaintextCredentials,
                        "Sensitive parameter in URL",
                        format!("{}={}", key, preview),
                        "Move sensitive parameters from URL to request body. URLs are logged in proxies, browser history, and server logs.",
                    ));
                }
            }
        }

        // 4. Request Body Analysis
        if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
            if let Some(body) = packet.http_body() {
                let content_type = packet.get_header("Content-Type").unwrap_or_default();
                
                if content_type.contains("application/json") {
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(body) {
                        self.analyze_json_secrets(&json, packet, &mut alerts);
                    }
                } else if content_type.contains("application/x-www-form-urlencoded") {
                    self.analyze_form_secrets(body, packet, &mut alerts);
                }
            }
        }

        // 5. Response Header Analysis (Cacheability)
        if packet.is_response() {
            if let Some(cache_control) = packet.get_header("Cache-Control") {
                if cache_control.contains("public") && (path.contains("api") || path.contains("user")) {
                    alerts.push(self.create_alert(
                        packet,
                        Severity::Medium,
                        AlertType::CacheableSensitiveData,
                        "Sensitive API response cached publicly",
                        format!("Cache-Control: {}", cache_control),
                        "Use 'private' or 'no-store' for responses containing user-specific data.",
                    ));
                }
            }
        }

        alerts
    }

    fn analyze_json_secrets(&self, json: &serde_json::Value, packet: &DecodedPacket, alerts: &mut Vec<SecurityAlert>) {
        let obj = match json.as_object() {
            Some(o) => o,
            None => return,
        };

        for (k, v) in obj {
            let key = k.to_lowercase();
            let val = v.as_str().unwrap_or("");
            
            if Self::is_sensitive_key(&key) {
                let preview = Self::mask_secret(val, 8);
                let severity = if key.contains("password") || key.contains("secret") {
                    Severity::Critical
                } else {
                    Severity::High
                };
                
                alerts.push(self.create_alert(
                    packet,
                    severity,
                    AlertType::ExposedSecret,
                    format!("Sensitive field '{}' in JSON payload", k),
                    format!("{}.{}: {}", packet.http_path().unwrap_or("/"), k, preview),
                    "Ensure sensitive fields are not logged. Use field-level encryption for highly sensitive data.",
                ));
            }
        }
    }

    fn analyze_form_secrets(&self, body: &str, packet: &DecodedPacket, alerts: &mut Vec<SecurityAlert>) {
        for pair in body.split('&') {
            let mut kv = pair.splitn(2, '=');
            let key = kv.next().unwrap_or("").to_lowercase();
            let value = kv.next().unwrap_or("");
            
            if Self::is_sensitive_key(&key) {
                let preview = Self::mask_secret(value, 8);
                alerts.push(self.create_alert(
                    packet,
                    Severity::High,
                    AlertType::PlaintextCredentials,
                    format!("Sensitive form field '{}' detected", key),
                    format!("{}: {}", key, preview),
                    "Avoid transmitting secrets in form fields over unencrypted channels.",
                ));
            }
        }
    }

    fn is_sensitive_key(key: &str) -> bool {
        const SENSITIVE_KEYS: &[&str] = &[
            "password", "passwd", "pwd", "secret", "token", "api_key", "apikey", 
            "access_token", "refresh_token", "private_key", "auth", "credential",
            "ssn", "social_security", "credit_card", "cc_number", "cvv",
            "user_id", "username", "login", "email", "phone",
        ];
        SENSITIVE_KEYS.iter().any(|k| key.contains(k))
    }

    fn is_jwt(token: &str) -> bool {
        token.split('.').count() == 3 && token.chars().filter(|c| *c == '.').count() == 2
    }

    fn decode_jwt_claims(token: &str) -> Option<serde_json::Value> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return None;
        }
        // Base64url decode the payload
        let payload = base64_decode_url(parts[1]);
        serde_json::from_str(&payload).ok()
    }

    fn parse_basic_auth(auth_header: &str) -> (String, String) {
        if auth_header.starts_with("Basic ") {
            let b64 = auth_header.trim_start_matches("Basic ");
            if let Ok(decoded) = base64_decode(b64) {
                if let Some(pos) = decoded.find(':') {
                    return (decoded[..pos].to_string(), decoded[pos + 1..].to_string());
                }
            }
        }
        (String::new(), String::new())
    }

    fn mask_secret(secret: &str, visible_chars: usize) -> String {
        if secret.len() <= visible_chars {
            return "*".repeat(secret.len());
        }
        format!("{}{}", &secret[..visible_chars], "*".repeat(secret.len() - visible_chars))
    }

    fn create_alert(
        &self,
        packet: &DecodedPacket,
        severity: Severity,
        alert_type: AlertType,
        description: &str,
        context: String,
        recommendation: &str,
    ) -> SecurityAlert {
        let id = self.alert_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        
        SecurityAlert {
            id,
            timestamp_ns: packet.timestamp_ns,
            severity,
            alert_type,
            source_ip: packet.source_ip().clone(),
            dest_ip: packet.dest_ip().clone(),
            url: packet.http_url().unwrap_or_default(),
            method: packet.http_method().unwrap_or("UNKNOWN").to_string(),
            context,
            secret_preview: description.to_string(), // Simplified: use description as preview
            protocol: if packet.is_tls() { "https".to_string() } else { "http".to_string() },
            recommendation: recommendation.to_string(),
        }
    }
}

// Helper functions for Base64
fn base64_decode(input: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(input).unwrap_or_default().into_string().unwrap_or_default()
}

fn base64_decode_url(input: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE.decode(input).unwrap_or_default().into_string().unwrap_or_default()
}
2. The Alert Dashboard (TUI)
This TUI displays real-time security alerts in a terminal, allowing you to monitor your network's security posture.

rust
Download
Copy code
// src/ui/alert_dashboard.rs
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{enable_raw_mode, disable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap},
};
use std::io;
use tokio::select;

pub struct AlertDashboard {
    alerts: Vec<SecurityAlert>,
    table_state: TableState,
}

impl AlertDashboard {
    pub fn new() -> Self {
        Self {
            alerts: Vec::new(),
            table_state: TableState::default(),
        }
    }

    pub async fn run(mut self, mut rx: broadcast::Receiver<SecurityAlert>) -> io::Result<()> {
        enable_raw_mode()?;
        let mut terminal = ratatui::Terminal::new(ratatui::backend::CrosstermBackend::new(io::stdout()))?;
        terminal
            .enter_alternate_screen()?;

        loop {
            terminal.draw(|f| self.ui(f))?;

            select! {
                _ = event::read() => {
                    // Handle keyboard input
                    let event = event::poll(std::time::Duration::from_millis(100))?;
                    if event {
                        match event::read()? {
                            Event::Key(key) if key.kind == KeyEventKind::Press => {
                                match key.code {
                                    KeyCode::Char('q') | KeyCode::Esc => break,
                                    KeyCode::Up => {
                                        let i = self.table_state.selected().unwrap_or(0);
                                        if i > 0 {
                                            self.table_state.select(Some(i - 1));
                                        }
                                    }
                                    KeyCode::Down => {
                                        let i = self.table_state.selected().unwrap_or(0);
                                        if i < self.alerts.len().saturating_sub(1) {
                                            self
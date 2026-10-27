//! Orcas-Territory — Secrets Sentinel Engine
//!
//! Core Philosophy: "See the Leak Before the Attacker Does"
//!
//! A defensive data loss prevention (DLP) and protocol security auditing engine:
//! - Secrets Detection: Identifying API keys, tokens, and credentials in transit.
//! - Protocol Security Analysis: Flagging insecure transport (HTTP instead of HTTPS).
//! - Contextual Correlation: Linking exposed parameters to hosts, endpoints, and flows.
//! - Threat Scoring & Remediation: Assigning risk scores with actionable security advice.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex};

use crate::types::{Anomaly, DecodedPacket, Severity as AppSeverity};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SecurityAlert {
    pub id: u64,
    pub timestamp_ns: u64,
    pub severity: SentinelSeverity,
    pub alert_type: AlertType,
    pub source_ip: IpAddr,
    pub dest_ip: IpAddr,
    pub url: String,
    pub method: String,
    pub context: String,
    pub secret_preview: String, // Masked preview of the secret
    pub protocol: String,
    pub recommendation: String,
}

impl SecurityAlert {
    /// Convert SecurityAlert into standard Orcas-Territory Anomaly for unified alerting
    pub fn to_anomaly(&self) -> Anomaly {
        let app_sev = match self.severity {
            SentinelSeverity::Low => AppSeverity::Info,
            SentinelSeverity::Medium => AppSeverity::Warning,
            SentinelSeverity::High | SentinelSeverity::Critical => AppSeverity::Critical,
        };

        Anomaly {
            id: uuid::Uuid::new_v4(),
            timestamp: chrono::Utc::now(),
            severity: app_sev,
            category: format!("Data Leak Sentinel: {:?}", self.alert_type),
            description: format!("{}: {}", self.context, self.secret_preview),
            flow_key: None,
            evidence: vec![
                format!("URL: {}", self.url),
                format!("Method: {}", self.method),
                format!("Endpoints: {} -> {}", self.source_ip, self.dest_ip),
                format!("Protocol: {}", self.protocol),
                format!("Remediation: {}", self.recommendation),
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SentinelSeverity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AlertType {
    InsecureTransport,       // HTTP instead of HTTPS
    PlaintextCredentials,    // Basic Auth or form data in query string
    ExposedSecret,           // API key or token detected
    SensitiveDataLeak,       // PII or sensitive keys in payload
    ProtocolDowngrade,       // TLS 1.0/1.1 detected
    CacheableSensitiveData,  // Sensitive data with Cache-Control: public
}

pub struct SecretsSentinel {
    alert_tx: broadcast::Sender<SecurityAlert>,
    _flow_contexts: Arc<Mutex<HashMap<u64, FlowContext>>>,
    alert_counter: std::sync::atomic::AtomicU64,
}

#[derive(Debug, Clone)]
struct FlowContext {
    _host: String,
    _path: String,
    _method: String,
    _is_secure: bool,
}

impl SecretsSentinel {
    pub fn new() -> (Self, broadcast::Receiver<SecurityAlert>) {
        let (tx, rx) = broadcast::channel(1000);
        let sentinel = Self {
            alert_tx: tx,
            _flow_contexts: Arc::new(Mutex::new(HashMap::new())),
            alert_counter: std::sync::atomic::AtomicU64::new(1),
        };
        (sentinel, rx)
    }

    /// Analyzes a decoded packet for security vulnerabilities and data leaks.
    pub fn analyze(&self, packet: &DecodedPacket) -> Vec<SecurityAlert> {
        let mut alerts = Vec::new();
        let is_secure = packet.is_tls();
        let protocol = if is_secure { "https" } else { "http" };
        let host = packet.http_host().unwrap_or("localhost");
        let path = packet.http_path().unwrap_or("/");
        let method = packet.http_method().unwrap_or("GET").to_string();
        let url = format!("{}://{}{}", protocol, host, path);

        // 1. Insecure Transport Check (HTTP instead of HTTPS for mutations or auth)
        if !is_secure && (method == "POST" || method == "PUT" || packet.get_header("Authorization").is_some()) {
            alerts.push(self.create_alert(
                packet,
                SentinelSeverity::High,
                AlertType::InsecureTransport,
                "Sensitive data transmitted over unencrypted channel",
                format!("{} {} over HTTP", method, url),
                "Encrypt traffic using TLS 1.3. Avoid transmitting credentials or data modifications in cleartext.",
            ));
        }

        // 2. Authorization Header Analysis
        if let Some(auth) = packet.get_header("Authorization") {
            if auth.starts_with("Basic ") {
                let (user, pass) = Self::parse_basic_auth(&auth);
                let preview = format!("Basic {}:{}...", user, Self::mask_secret(&pass, 2));

                alerts.push(self.create_alert(
                    packet,
                    if is_secure { SentinelSeverity::Medium } else { SentinelSeverity::Critical },
                    AlertType::PlaintextCredentials,
                    "Basic Auth detected; consider migrating to modern token-based auth",
                    format!("Authorization: {}", preview),
                    if is_secure {
                        "Basic Auth is acceptable over HTTPS, but Bearer tokens or OAuth 2.0 / OIDC are strongly recommended for stateless APIs."
                    } else {
                        "Critical: Basic Auth over HTTP exposes user passwords in plaintext across the wire."
                    },
                ));
            } else if auth.starts_with("Bearer ") {
                let token = auth.trim_start_matches("Bearer ");
                if Self::is_jwt(token) {
                    if let Some(claims) = Self::decode_jwt_claims(token) {
                        if let Some(exp) = claims.get("exp").and_then(|e| e.as_u64()) {
                            let now_secs = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            if exp < now_secs + 300 {
                                alerts.push(self.create_alert(
                                    packet,
                                    SentinelSeverity::Low,
                                    AlertType::ExposedSecret,
                                    "JWT token expiring soon",
                                    format!("Bearer JWT exp: {}", exp),
                                    "Ensure proper automated token refresh mechanisms are in place.",
                                ));
                            }
                        }
                    }
                }
            }
        }

        // 3. Query Parameter Secrets Check (Tokens or passwords in URL)
        if let Some(query) = packet.http_query() {
            for pair in query.split('&') {
                let mut kv = pair.splitn(2, '=');
                let key = kv.next().unwrap_or("").to_lowercase();
                let value = kv.next().unwrap_or("");

                if Self::is_sensitive_key(&key) && !value.is_empty() {
                    let preview = Self::mask_secret(value, 4);
                    alerts.push(self.create_alert(
                        packet,
                        SentinelSeverity::High,
                        AlertType::PlaintextCredentials,
                        "Sensitive parameter exposed in URL query string",
                        format!("{}={}", key, preview),
                        "Move sensitive parameters from URLs to the request body. URLs are logged in web proxies, browser histories, and server logs.",
                    ));
                }
            }
        }

        // 4. Request Body Analysis (Form Data or JSON)
        if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
            if let Some(body) = packet.http_body() {
                let content_type = packet.get_header("Content-Type").unwrap_or_default();

                if content_type.contains("application/json") || body.trim_start().starts_with('{') {
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(body) {
                        self.analyze_json_secrets(&json, packet, &mut alerts);
                    }
                } else if content_type.contains("application/x-www-form-urlencoded") || body.contains('=') {
                    self.analyze_form_secrets(body, packet, &mut alerts);
                }
            }
        }

        // 5. Response Header Analysis (Cacheability of sensitive data)
        if packet.is_response() {
            if let Some(cache_control) = packet.get_header("Cache-Control") {
                if cache_control.contains("public") && (path.contains("api") || path.contains("user") || path.contains("account")) {
                    alerts.push(self.create_alert(
                        packet,
                        SentinelSeverity::Medium,
                        AlertType::CacheableSensitiveData,
                        "Sensitive API response marked as publicly cacheable",
                        format!("Cache-Control: {}", cache_control),
                        "Use 'Cache-Control: no-store, private' for API responses carrying sensitive user data.",
                    ));
                }
            }
        }

        // Dispatch alerts across broadcast channel
        for a in &alerts {
            let _ = self.alert_tx.send(a.clone());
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
            let val = match v {
                serde_json::Value::String(s) => s.as_str(),
                serde_json::Value::Number(n) => &n.to_string(),
                _ => "",
            };

            if Self::is_sensitive_key(&key) && !val.is_empty() {
                let preview = Self::mask_secret(val, 4);
                let severity = if key.contains("password") || key.contains("secret") || key.contains("private_key") {
                    SentinelSeverity::Critical
                } else {
                    SentinelSeverity::High
                };

                alerts.push(self.create_alert(
                    packet,
                    severity,
                    AlertType::ExposedSecret,
                    &format!("Sensitive field '{}' detected in JSON payload", k),
                    format!("{}.{}: {}", packet.http_path().unwrap_or("/"), k, preview),
                    "Ensure sensitive fields are masked before logging, and use field-level encryption for high-value secrets.",
                ));
            }
        }
    }

    fn analyze_form_secrets(&self, body: &str, packet: &DecodedPacket, alerts: &mut Vec<SecurityAlert>) {
        for pair in body.split('&') {
            let mut kv = pair.splitn(2, '=');
            let key = kv.next().unwrap_or("").to_lowercase();
            let value = kv.next().unwrap_or("");

            if Self::is_sensitive_key(&key) && !value.is_empty() {
                let preview = Self::mask_secret(value, 4);
                alerts.push(self.create_alert(
                    packet,
                    SentinelSeverity::High,
                    AlertType::PlaintextCredentials,
                    &format!("Sensitive form field '{}' detected in payload", key),
                    format!("{}: {}", key, preview),
                    "Enforce TLS encryption and avoid transmitting credentials or sensitive keys over unencrypted channels.",
                ));
            }
        }
    }

    fn is_sensitive_key(key: &str) -> bool {
        const SENSITIVE_KEYS: &[&str] = &[
            "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
            "access_token", "refresh_token", "private_key", "auth", "credential",
            "ssn", "social_security", "credit_card", "cc_number", "cvv",
            "user_id", "login", "pin",
        ];
        SENSITIVE_KEYS.iter().any(|k| key.contains(k))
    }

    fn is_jwt(token: &str) -> bool {
        token.split('.').count() == 3
    }

    fn decode_jwt_claims(token: &str) -> Option<serde_json::Value> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return None;
        }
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

    /// Masks secrets to safely display only a non-sensitive prefix
    pub fn mask_secret(secret: &str, visible_chars: usize) -> String {
        if secret.len() <= visible_chars {
            return "*".repeat(secret.len());
        }
        format!("{}{}", &secret[..visible_chars], "*".repeat(secret.len() - visible_chars))
    }

    fn create_alert(
        &self,
        packet: &DecodedPacket,
        severity: SentinelSeverity,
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
            source_ip: packet.source_ip(),
            dest_ip: packet.dest_ip(),
            url: packet.http_url().unwrap_or_default(),
            method: packet.http_method().unwrap_or("UNKNOWN").to_string(),
            context,
            secret_preview: description.to_string(),
            protocol: if packet.is_tls() { "https".to_string() } else { "http".to_string() },
            recommendation: recommendation.to_string(),
        }
    }
}

// ─── Base64 Decoders ─────────────────────────────────────────────────────────

fn base64_decode(input: &str) -> Result<String, ()> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(input.trim())
        .map_err(|_| ())?;
    String::from_utf8(bytes).map_err(|_| ())
}

fn base64_decode_url(input: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input.trim())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(input.trim()))
        .unwrap_or_default()
        .into_iter()
        .map(|b| b as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DecodedPacket, ParsedField, ProtocolLayer};

    fn make_test_packet(fields: Vec<(&str, &str)>, payload: Option<&str>) -> DecodedPacket {
        let parsed_fields = fields
            .into_iter()
            .map(|(k, v)| ParsedField {
                name: k.to_string(),
                value: v.to_string(),
                offset: 0,
                length: v.len(),
                layer: ProtocolLayer::Application,
            })
            .collect();

        DecodedPacket {
            timestamp_ns: 1_700_000_000_000_000_000,
            fields: parsed_fields,
            flow_key: None,
            summary: "HTTP Test Packet".into(),
            layers: vec!["ethernet".into(), "ip".into(), "tcp".into(), "http".into()],
            raw_length: 512,
            raw_hex: None,
            payload_text: payload.map(|s| s.to_string()),
        }
    }

    #[test]
    fn test_secret_masking() {
        assert_eq!(SecretsSentinel::mask_secret("password123", 4), "pass*******");
        assert_eq!(SecretsSentinel::mask_secret("abc", 4), "***");
    }

    #[test]
    fn test_plaintext_basic_auth_detection() {
        let (sentinel, _rx) = SecretsSentinel::new();
        // admin:secret -> YWRtaW46c2VjcmV0
        let packet = make_test_packet(
            vec![
                ("http.method", "POST"),
                ("http.url", "/api/login"),
                ("http.authorization", "Basic YWRtaW46c2VjcmV0"),
            ],
            None,
        );

        let alerts = sentinel.analyze(&packet);
        assert!(!alerts.is_empty());
        let basic_auth_alert = alerts.iter().find(|a| a.alert_type == AlertType::PlaintextCredentials);
        assert!(basic_auth_alert.is_some());
        let alert = basic_auth_alert.unwrap();
        assert_eq!(alert.severity, SentinelSeverity::Critical);
        assert!(alert.context.contains("Basic admin:se****"));
    }

    #[test]
    fn test_query_parameter_secret_detection() {
        let (sentinel, _rx) = SecretsSentinel::new();
        let packet = make_test_packet(
            vec![
                ("http.method", "GET"),
                ("http.url", "/search?q=test&api_key=sk-998877665544"),
            ],
            None,
        );

        let alerts = sentinel.analyze(&packet);
        let param_alert = alerts.iter().find(|a| a.alert_type == AlertType::PlaintextCredentials);
        assert!(param_alert.is_some());
        let alert = param_alert.unwrap();
        assert_eq!(alert.severity, SentinelSeverity::High);
        assert!(alert.recommendation.contains("Move sensitive parameters from URLs"));
    }

    #[test]
    fn test_json_payload_secret_detection() {
        let (sentinel, _rx) = SecretsSentinel::new();
        let json_body = r#"{"username": "admin", "password": "supersecretpassword123"}"#;
        let packet = make_test_packet(
            vec![
                ("http.method", "POST"),
                ("http.url", "/auth"),
                ("http.content_type", "application/json"),
                ("http.body", json_body),
            ],
            Some(json_body),
        );

        let alerts = sentinel.analyze(&packet);
        let secret_alert = alerts.iter().find(|a| a.alert_type == AlertType::ExposedSecret);
        assert!(secret_alert.is_some());
        let alert = secret_alert.unwrap();
        assert_eq!(alert.severity, SentinelSeverity::Critical);
    }
}


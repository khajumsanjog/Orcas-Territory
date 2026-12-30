//! DeepHat — Credential Vault
//!
//! Pulls usernames, passwords, tokens and hashes out of decoded packets and
//! keeps them in memory, de-duplicated, ready for export.
//!
//! Nothing here touches the disk unless you ask it to.

use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;

use crate::types::{DecodedPacket, FlowKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecretKind {
    Password,
    Hash,
    ApiKey,
    Jwt,
    SessionCookie,
    Community,
}

impl SecretKind {
    pub fn label(&self) -> &'static str {
        match self {
            SecretKind::Password => "PASSWORD",
            SecretKind::Hash => "HASH",
            SecretKind::ApiKey => "APIKEY",
            SecretKind::Jwt => "JWT",
            SecretKind::SessionCookie => "COOKIE",
            SecretKind::Community => "COMMUNITY",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    pub id: u64,
    pub ts: DateTime<Utc>,
    pub proto: String,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub port: u16,
    pub host: Option<String>,
    pub username: Option<String>,
    pub secret: String,
    pub kind: SecretKind,
    pub over_tls: bool,
    /// Pre-rendered hashcat line, when the secret is a crackable hash.
    pub hashcat: Option<String>,
}

impl Credential {
    fn fingerprint(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.proto.as_bytes());
        h.update(self.host.as_deref().unwrap_or("").as_bytes());
        h.update(self.port.to_be_bytes());
        h.update(self.username.as_deref().unwrap_or("").as_bytes());
        h.update(self.secret.as_bytes());
        h.finalize().into()
    }

    /// One line, human readable. Used for `--save-creds`.
    pub fn line(&self) -> String {
        format!(
            "{} {}://{}:{} {} user={} secret={}",
            self.ts.format("%Y-%m-%d %H:%M:%S"),
            if self.over_tls { "https" } else { "http" },
            self.host.clone().unwrap_or_else(|| self.dst.to_string()),
            self.port,
            self.proto,
            self.username.clone().unwrap_or_else(|| "-".into()),
            self.secret
        )
    }

    pub fn masked_secret(&self) -> String {
        let chars: Vec<char> = self.secret.chars().collect();
        if chars.len() <= 4 {
            return "*".repeat(chars.len().max(1));
        }
        let head: String = chars[..3].iter().collect();
        format!("{}{}", head, "*".repeat(chars.len() - 3))
    }
}

pub struct CredentialVault {
    creds: DashMap<[u8; 32], Credential>,
    /// Username seen, password still to come — keyed per flow.
    pending_user: DashMap<FlowKey, String>,
    /// SMTP AUTH LOGIN step: 1 = waiting for user, 2 = waiting for password.
    smtp_step: DashMap<FlowKey, u8>,
    tx: broadcast::Sender<Credential>,
    next_id: AtomicU64,
}

impl CredentialVault {
    pub fn new() -> (Arc<Self>, broadcast::Receiver<Credential>) {
        let (tx, rx) = broadcast::channel(4096);
        (
            Arc::new(Self {
                creds: DashMap::new(),
                pending_user: DashMap::new(),
                smtp_step: DashMap::new(),
                tx,
                next_id: AtomicU64::new(1),
            }),
            rx,
        )
    }

    fn ingest(&self, mut c: Credential) -> bool {
        let fp = c.fingerprint();
        if self.creds.contains_key(&fp) {
            return false;
        }
        c.id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let _ = self.tx.send(c.clone());
        self.creds.insert(fp, c);
        true
    }

    /// Inspect one decoded packet. Cheap when nothing matches.
    pub fn observe(&self, p: &DecodedPacket) {
        let flow = match p.flow_key.clone() {
            Some(f) => f,
            None => return,
        };

        let host = p.http_host().map(|h| h.to_string());
        let port = flow.dst_port;
        let over_tls = p.is_tls();

        let make = |proto: &str, user: Option<String>, secret: String, kind: SecretKind| Credential {
            id: 0,
            ts: Utc::now(),
            proto: proto.to_string(),
            src: flow.src_ip,
            dst: flow.dst_ip,
            port,
            host: host.clone(),
            username: user,
            secret,
            kind,
            over_tls,
            hashcat: None,
        };

        // ── HTTP Authorization ────────────────────────────────────────────
        if let Some(auth) = p.get_header("Authorization") {
            if let Some(b64) = auth.strip_prefix("Basic ") {
                if let Some(raw) = b64_decode(b64.trim()) {
                    if let Some((u, pw)) = raw.split_once(':') {
                        self.ingest(make("http-basic", Some(u.to_string()), pw.to_string(), SecretKind::Password));
                    }
                }
            }
            if let Some(ntlm) = auth.strip_prefix("NTLM ") {
                let mut c = make("http-ntlm", None, ntlm.to_string(), SecretKind::Hash);
                c.hashcat = Some(ntlm.to_string());
                self.ingest(c);
            }
            if let Some(bearer) = auth.strip_prefix("Bearer ") {
                self.ingest(make("http-bearer", None, bearer.to_string(), SecretKind::Jwt));
            }
        }

        // ── user:pass@host inside a URL ───────────────────────────────────
        if let Some(url) = p.http_url() {
            if let Some(rest) = url.split("://").nth(1) {
                if let Some((ui, _)) = rest.split_once('@') {
                    if let Some((u, pw)) = ui.split_once(':') {
                        self.ingest(make("http-urluserinfo", Some(u.to_string()), pw.to_string(), SecretKind::Password));
                    }
                }
            }
        }

        // ── Request body: form-encoded or JSON ────────────────────────────
        if let Some(body) = p.http_body() {
            let pairs = extract_pairs(body);
            let user = pairs
                .iter()
                .find(|(k, _)| ["username", "user", "login", "email", "uname", "account"].iter().any(|n| k == n))
                .map(|(_, v)| v.clone());
            let pass = pairs
                .iter()
                .find(|(k, _)| ["password", "passwd", "pwd", "pass", "secret"].iter().any(|n| k == n))
                .map(|(_, v)| v.clone());

            if let Some(pw) = pass {
                self.ingest(make("http-form", user, pw, SecretKind::Password));
            }
            for (k, v) in &pairs {
                if k.contains("api_key") || k.contains("apikey") || k.contains("access_token") {
                    self.ingest(make("http-apikey", Some(k.clone()), v.clone(), SecretKind::ApiKey));
                }
            }
        }

        // ── Session cookies ───────────────────────────────────────────────
        if let Some(cookie) = p.get_header("Cookie") {
            for part in cookie.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    let lk = k.to_lowercase();
                    if ["session", "sess", "auth", "sid", "token", "jwt"].iter().any(|n| lk.contains(n)) {
                        self.ingest(make("http-cookie", Some(k.to_string()), v.to_string(), SecretKind::SessionCookie));
                    }
                }
            }
        }

        // ── Cleartext protocols ───────────────────────────────────────────
        for f in &p.fields {
            match f.name.as_str() {
                // Simple two-step protocols: stash the user, pair on the password.
                "ftp.username" | "pop3.username" | "imap.username"
                | "redis.username" | "mqtt.username" => {
                    self.pending_user.insert(flow.clone(), f.value.clone());
                }
                "ftp.password" | "pop3.password" | "imap.password"
                | "redis.password" | "mqtt.password" => {
                    let user = self.pending_user.remove(&flow).map(|(_, v)| v);
                    let proto = f.name.split('.').next().unwrap_or("tcp");
                    self.ingest(make(proto, user, f.value.clone(), SecretKind::Password));
                }
                "ftp.account" => {
                    self.ingest(make("ftp", None, f.value.clone(), SecretKind::Password));
                }
                "snmp.community" => {
                    self.ingest(make("snmp", None, f.value.clone(), SecretKind::Community));
                }
                // SMTP AUTH LOGIN is a challenge/response dance.
                "smtp.login_start" | "imap.login_start" => {
                    self.smtp_step.insert(flow.clone(), 1);
                }
                "smtp.auth_b64" => {
                    let step = self.smtp_step.get(&flow).map(|s| *s).unwrap_or(0);
                    if step == 1 {
                        self.pending_user.insert(flow.clone(), f.value.clone());
                        self.smtp_step.insert(flow.clone(), 2);
                    } else if step == 2 {
                        let user = self.pending_user.remove(&flow).map(|(_, v)| v);
                        self.ingest(make("smtp", user, f.value.clone(), SecretKind::Password));
                        self.smtp_step.remove(&flow);
                    }
                }
                "smtp.username" => {
                    self.pending_user.insert(flow.clone(), f.value.clone());
                }
                "smtp.password" => {
                    let user = self.pending_user.remove(&flow).map(|(_, v)| v);
                    self.ingest(make("smtp", user, f.value.clone(), SecretKind::Password));
                }
                _ => {}
            }
        }
    }

    // ── Access / export ──────────────────────────────────────────────────

    pub fn len(&self) -> usize {
        self.creds.len()
    }

    pub fn is_empty(&self) -> bool {
        self.creds.is_empty()
    }

    pub fn all(&self) -> Vec<Credential> {
        let mut v: Vec<Credential> = self.creds.iter().map(|c| c.value().clone()).collect();
        v.sort_by_key(|c| c.id);
        v
    }

    pub fn append_plain(path: &str, c: &Credential) -> std::io::Result<()> {
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        writeln!(f, "{}", c.line())
    }

    pub fn append_hashcat(path: &str, c: &Credential) -> std::io::Result<()> {
        if let Some(line) = &c.hashcat {
            let mut f = OpenOptions::new().create(true).append(true).open(path)?;
            writeln!(f, "{}", line)?;
        }
        Ok(())
    }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn b64_decode(s: &str) -> Option<String> {
    use base64::Engine;
    let padded = match s.len() % 4 {
        2 => format!("{}==", s),
        3 => format!("{}=", s),
        _ => s.to_string(),
    };
    let bytes = base64::engine::general_purpose::STANDARD.decode(padded).ok()?;
    String::from_utf8(bytes).ok()
}

/// Pull `key=value` pairs out of a form body or a flat JSON object.
fn extract_pairs(body: &str) -> Vec<(String, String)> {
    let trimmed = body.trim_start();

    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(obj) = v.as_object() {
                return obj
                    .iter()
                    .filter_map(|(k, val)| val.as_str().map(|s| (k.to_lowercase(), s.to_string())))
                    .collect();
            }
        }
        return Vec::new();
    }

    body.split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (url_decode(k).to_lowercase(), url_decode(v)))
        .collect()
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ParsedField, ProtocolLayer};

    fn pkt(fields: Vec<(&str, &str)>, flow: Option<FlowKey>) -> DecodedPacket {
        DecodedPacket {
            timestamp_ns: 0,
            fields: fields
                .into_iter()
                .map(|(k, v)| ParsedField {
                    name: k.into(),
                    value: v.into(),
                    offset: 0,
                    length: 0,
                    layer: ProtocolLayer::Application,
                })
                .collect(),
            flow_key: flow,
            summary: String::new(),
            layers: vec!["tcp".into()],
            raw_length: 0,
            raw_hex: None,
            payload_text: None,
        }
    }

    fn flow() -> FlowKey {
        FlowKey {
            src_ip: "10.0.0.2".parse().unwrap(),
            dst_ip: "10.0.0.1".parse().unwrap(),
            src_port: 40000,
            dst_port: 21,
            protocol: 6,
        }
    }

    #[test]
    fn captures_ftp_pair() {
        let (v, _rx) = CredentialVault::new();
        v.observe(&pkt(vec![("ftp.username", "bob")], Some(flow())));
        v.observe(&pkt(vec![("ftp.password", "hunter2")], Some(flow())));
        let all = v.all();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].username.as_deref(), Some("bob"));
        assert_eq!(all[0].secret, "hunter2");
    }

    #[test]
    fn decodes_basic_auth() {
        let (v, _rx) = CredentialVault::new();
        // admin:secret
        v.observe(&pkt(
            vec![("http.authorization", "Basic YWRtaW46c2VjcmV0")],
            Some(flow()),
        ));
        assert_eq!(v.all()[0].secret, "secret");
    }

    #[test]
    fn deduplicates_repeats() {
        let (v, _rx) = CredentialVault::new();
        for _ in 0..5 {
            v.observe(&pkt(vec![("ftp.password", "hunter2")], Some(flow())));
        }
        assert_eq!(v.len(), 1);
    }
}
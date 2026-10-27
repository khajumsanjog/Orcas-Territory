//! Orcas-Territory by Khajumsanjog — TLS Interception & Certificate Management
//!
//! Provides configuration and structures for TLS termination, dynamic certificate
//! generation, and MITM proxying.

use anyhow::Result;

#[derive(Debug, Clone)]
pub struct TlsInterceptorConfig {
    pub ca_cert_path: String,
    pub ca_key_path: String,
    pub enabled: bool,
    pub intercept_domains: Vec<String>,
}

impl Default for TlsInterceptorConfig {
    fn default() -> Self {
        Self {
            ca_cert_path: "orcas_ca.crt".into(),
            ca_key_path: "orcas_ca.key".into(),
            enabled: false,
            intercept_domains: vec!["*".into()],
        }
    }
}

pub struct TlsInterceptor {
    pub config: TlsInterceptorConfig,
}

impl TlsInterceptor {
    pub fn new(config: TlsInterceptorConfig) -> Result<Self> {
        Ok(Self { config })
    }

    /// Determines whether traffic with the given SNI should be intercepted.
    pub fn should_intercept(&self, sni: &str) -> bool {
        if !self.config.enabled {
            return false;
        }
        self.config.intercept_domains.iter().any(|pattern| {
            if pattern == "*" {
                true
            } else if pattern.starts_with("*.") {
                let suffix = &pattern[2..];
                sni.ends_with(suffix)
            } else {
                sni == pattern
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tls_interception_criteria() {
        let config = TlsInterceptorConfig {
            enabled: true,
            intercept_domains: vec!["*.corp.internal".into(), "api.bank.com".into()],
            ..Default::default()
        };
        let interceptor = TlsInterceptor::new(config).unwrap();

        assert!(interceptor.should_intercept("auth.corp.internal"));
        assert!(interceptor.should_intercept("api.bank.com"));
        assert!(!interceptor.should_intercept("google.com"));
    }
}

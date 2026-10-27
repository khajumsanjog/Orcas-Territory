//! Orcas-Territory by Khajumsanjog — DNS Interception & Redirection Engine
//!
//! Provides local DNS hijacking, blocklisting (sinkholing), and custom zone spoofing.

use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct DnsInterceptor {
    custom_zones: HashMap<String, Vec<IpAddr>>,
    blocklist: Vec<String>,
}

impl Default for DnsInterceptor {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsInterceptor {
    pub fn new() -> Self {
        let mut custom_zones = HashMap::new();
        // Default local loopback redirect for testing
        custom_zones.insert("target.local".into(), vec!["127.0.0.1".parse().unwrap()]);

        Self {
            custom_zones,
            blocklist: vec![
                "ads.example.com".to_string(),
                "telemetry.tracker.com".to_string(),
            ],
        }
    }

    /// Add a spoofed DNS zone mapping a domain to one or more IP addresses.
    pub fn add_zone(&mut self, domain: impl Into<String>, ips: Vec<IpAddr>) {
        self.custom_zones.insert(domain.into().to_lowercase(), ips);
    }

    /// Add a domain to the blocklist (NXDOMAIN sinkhole).
    pub fn block_domain(&mut self, domain: impl Into<String>) {
        self.blocklist.push(domain.into().to_lowercase());
    }

    /// Intercepts a DNS query and returns:
    /// - Some(vec![]) for blocked/sinkholed domains (NXDOMAIN)
    /// - Some(ips) for spoofed custom zones
    /// - None for passthrough to upstream resolver
    pub fn intercept_query(&self, query_domain: &str) -> Option<Vec<IpAddr>> {
        let q = query_domain.to_lowercase();

        // 1. Check blocklist
        if self.blocklist.iter().any(|b| q.contains(b.as_str())) {
            return Some(vec![]);
        }

        // 2. Check custom zones
        for (domain, ips) in &self.custom_zones {
            if q == *domain || q.ends_with(&format!(".{}", domain)) {
                return Some(ips.clone());
            }
        }

        None
    }

    pub fn custom_zones(&self) -> &HashMap<String, Vec<IpAddr>> {
        &self.custom_zones
    }

    pub fn blocklist(&self) -> &[String] {
        &self.blocklist
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_interception_and_blocking() {
        let mut interceptor = DnsInterceptor::new();
        interceptor.add_zone("api.company.com", vec!["192.168.1.100".parse().unwrap()]);
        interceptor.block_domain("adserver.evil.net");

        // Custom zone
        let res = interceptor.intercept_query("api.company.com");
        assert_eq!(res, Some(vec!["192.168.1.100".parse().unwrap()]));

        // Subdomain of custom zone
        let sub = interceptor.intercept_query("auth.api.company.com");
        assert_eq!(sub, Some(vec!["192.168.1.100".parse().unwrap()]));

        // Blocklist (sinkhole)
        let blocked = interceptor.intercept_query("adserver.evil.net");
        assert_eq!(blocked, Some(vec![]));

        // Normal passthrough
        let passthrough = interceptor.intercept_query("google.com");
        assert_eq!(passthrough, None);
    }
}

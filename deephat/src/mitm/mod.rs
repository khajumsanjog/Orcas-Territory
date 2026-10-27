//! Orcas-Territory by Khajumsanjog — Man-in-the-Middle (MITM) & Active Manipulation Module
//!
//! Exposes traffic manipulation rules, DNS interception, and TLS bumping configuration.

pub mod manipulator;
pub mod dns_interceptor;
pub mod tls_interceptor;

pub use manipulator::{Action, ManipulationRule, MatchCriteria, TrafficManipulator};
pub use dns_interceptor::DnsInterceptor;
pub use tls_interceptor::{TlsInterceptor, TlsInterceptorConfig};

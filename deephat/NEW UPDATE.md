# 🐋 Orcas-Territory by Khajumsanjog
## Advanced Architecture & Active MITM / Traffic Manipulation Specification

> **Super-Fast, Zero-Copy Network Analysis, Behavioral Profiling & Active Traffic Manipulation Engine in Rust**

---

### 1. Architectural Overview: The Active Pipeline

```
┌───────────────────────────────────────────────────────────────────────────────┐
│              🐋 Orcas-Territory Active Orchestrator                           │
├───────────────────────────────────────────────────────────────────────────────┤
│                                                                               │
│  1. INGESTION LAYER (Multi-Backend)       2. DECODER & INSPECTION ENGINE      │
│  ┌─────────────────────────────────┐      ┌─────────────────────────────┐     │
│  │ • eBPF / AF_XDP Zero-Copy       │      │ • Modular Layer 2-7 Pipeline│     │
│  │ • libpcap Native Packet Capture │─────▶│ • TLS SNI & JA3 Extractor   │     │
│  │ • Lock-Free Ring Buffer         │      │ • DNS Query & Answer Parser │     │
│  │ • Synthetic Traffic Fallback    │      │ • HTTP 1.1 / 2 Dissectors   │     │
│  └─────────────────────────────────┘      └─────────────────────────────┘     │
│                  │                                       │                    │
│                  ▼                                       ▼                    │
│  3. ACTIVE MITM & MANIPULATION ENGINE     4. INTELLIGENCE & EXPORT ENGINE     │
│  ┌─────────────────────────────────┐      ┌─────────────────────────────┐     │
│  │ • Rule-Based Traffic Mutator    │      │ • 5-Tuple Real-Time Tracker │     │
│  │ • DNS Interception & Sinkholing │      │ • Statistical Anomaly Engine│     │
│  │ • Header / Payload Injection    │      │ • Columnar Parquet Storage  │     │
│  │ • Source Spoofing & TTL Rewriter│      │ • REST & GraphiQL Explorer  │     │
│  └─────────────────────────────────┘      └─────────────────────────────┘     │
│                                                                               │
└───────────────────────────────────────────────────────────────────────────────┘
```

---

### 2. Implemented Modules

The active traffic manipulation architecture is implemented in the [`src/mitm/`](file:///Users/shikhartech/Downloads/khajumsanjogProject/Orcas-Territory/deephat/src/mitm) module:

| Module | File | Purpose |
| :--- | :--- | :--- |
| **`TrafficManipulator`** | [`src/mitm/manipulator.rs`](file:///Users/shikhartech/Downloads/khajumsanjogProject/Orcas-Territory/deephat/src/mitm/manipulator.rs) | Rule-based packet transformation, drop filters, payload injection, and IP header spoofing. |
| **`DnsInterceptor`** | [`src/mitm/dns_interceptor.rs`](file:///Users/shikhartech/Downloads/khajumsanjogProject/Orcas-Territory/deephat/src/mitm/dns_interceptor.rs) | Local DNS zone redirection, domain hijacking, and ad/telemetry sinkholing. |
| **`TlsInterceptor`** | [`src/mitm/tls_interceptor.rs`](file:///Users/shikhartech/Downloads/khajumsanjogProject/Orcas-Territory/deephat/src/mitm/tls_interceptor.rs) | Certificate authority configuration, dynamic hostname filtering, and TLS bumping management. |

---

### 3. Active Traffic Manipulation Engine

#### Data Model (`src/mitm/manipulator.rs`)
```rust
use crate::types::DecodedPacket;

#[derive(Debug, Clone)]
pub enum Action {
    Inject(Vec<u8>),               // Append raw bytes to payload
    ReplaceHeader(String, String), // Replace HTTP header or field value
    Drop,                          // Silently drop the packet
    ModifyTtl(u8),                 // Change IP TTL
    SpoofSource(String),           // Change source IP
}

#[derive(Debug, Clone)]
pub struct ManipulationRule {
    pub name: String,
    pub match_criteria: MatchCriteria,
    pub action: Action,
    pub priority: i32,
}

#[derive(Debug, Clone, Default)]
pub struct MatchCriteria {
    pub url_contains: Option<String>,
    pub user_agent: Option<String>,
    pub tls_sni: Option<String>,
    pub dns_query: Option<String>,
    pub src_ip: Option<String>,
    pub dst_port: Option<u16>,
}
```

#### Example: Adding Manipulation Rules
```rust
use deephat::mitm::{Action, ManipulationRule, MatchCriteria, TrafficManipulator};

let mut manipulator = TrafficManipulator::new();

// Rule 1: Drop traffic destined to malicious domains
manipulator.add_rule(ManipulationRule {
    name: "Drop Malicious Host".into(),
    match_criteria: MatchCriteria {
        tls_sni: Some("c2-beacon.evil.net".into()),
        ..Default::default()
    },
    action: Action::Drop,
    priority: 100,
});

// Rule 2: Rewrite source IP on specific administration routes
manipulator.add_rule(ManipulationRule {
    name: "Admin Masking".into(),
    match_criteria: MatchCriteria {
        url_contains: Some("/internal/admin".into()),
        ..Default::default()
    },
    action: Action::SpoofSource("10.0.0.1".into()),
    priority: 50,
});
```

---

### 4. Local DNS Interception & Sinkholing

The [`DnsInterceptor`](file:///Users/shikhartech/Downloads/khajumsanjogProject/Orcas-Territory/deephat/src/mitm/dns_interceptor.rs) allows mapping any domain to custom IPs or blocking unwanted trackers:

```rust
use deephat::mitm::DnsInterceptor;

let mut dns = DnsInterceptor::new();

// Map an internal corporate domain to local development proxy
dns.add_zone("api.company.internal", vec!["127.0.0.1".parse().unwrap()]);

// Block trackers / ad servers (NXDOMAIN response)
dns.block_domain("analytics.tracking.com");

// Intercept queries
if let Some(resolved_ips) = dns.intercept_query("api.company.internal") {
    println!("Redirecting to: {:?}", resolved_ips);
}
```

---

### 5. Running the Tests

To verify that all 13 test suites (Capture, Ring Buffer, Protocol Decoders, Intelligence, Entropy, DNS Tunneling, and MITM Manipulation) are working:

```bash
cargo test -p deephat
```

Result:
```text
running 13 tests
test capture::ring_buffer::tests::test_empty_read ... ok
test capture::ring_buffer::tests::test_packet_count ... ok
test capture::ring_buffer::tests::test_write_read_roundtrip ... ok
test analysis::intelligence::tests::test_entropy_calculation ... ok
test mitm::dns_interceptor::tests::test_dns_interception_and_blocking ... ok
test mitm::manipulator::tests::test_traffic_manipulator_drop_and_spoof ... ok
test mitm::tls_interceptor::tests::test_tls_interception_criteria ... ok
test protocol::decoder::tests::test_decode_short_packet ... ok
test analysis::intelligence::tests::test_dns_tunneling_detection ... ok
test analysis::intelligence::tests::test_flow_tracking_lifecycle ... ok
test protocol::decoder::tests::test_decoder_creation ... ok
test protocol::decoder::tests::test_decode_synthetic_ipv4_udp_packet ... ok
test analysis::intelligence::tests::test_port_scan_detection ... ok

test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```
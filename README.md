# 🐋 Orcas-Territory by Khajumsanjog — Next-Generation Network Analyzer

> A high-performance, Rust-based network analyzer that surpasses Wireshark in
> visibility, performance, and intelligence, featuring an interactive Terminal UI
> and a real-time Browser Web Dashboard.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│              Orcas-Territory by Khajumsanjog                    │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐   │
│  │  Capture     │  │  Protocol    │  │  Analysis &          │   │
│  │  Engine      │  │  Decoder     │  │  Intelligence        │   │
│  │              │  │  Engine      │  │  Layer               │   │
│  │ • Live pcap  │  │              │  │                      │   │
│  │ • BPF filter │  │ • Ethernet   │  │ • Flow correlation   │   │
│  │ • Multi-NIC  │  │ • IPv4/IPv6  │  │ • Behavior profiling │   │
│  │ • Ring buf   │  │ • TCP/UDP    │  │ • Anomaly detection  │   │
│  │              │  │ • DNS/HTTP   │  │ • TLS fingerprinting │   │
│  │              │  │ • TLS/ICMP   │  │ • Session correlation│   │
│  └──────┬───────┘  └──────┬───────┘  └──────────┬───────────┘   │
│         │                 │                      │               │
│         ▼                 ▼                      ▼               │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │            Unified Async Pipeline (Tokio)                 │   │
│  │  Capture → Decode → Analyze → Store + Visualize           │   │
│  └──────────────────────────────────────────────────────────┘   │
│         │                                                        │
│         ▼                                                        │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐   │
│  │ Visualization│  │  Storage     │  │  API & Export        │   │
│  │ Layer        │  │  Layer       │  │  Layer               │   │
│  │              │  │              │  │                      │   │
│  │ • TUI (rata- │  │ • Parquet    │  │ • REST API           │   │
│  │   tui)       │  │   columnar   │  │ • GraphQL            │   │
│  │ • 4 tabs     │  │ • Snappy     │  │ • JSON export        │   │
│  │ • Live stats │  │   compress   │  │ • Webhook alerts     │   │
│  └──────────────┘  └──────────────┘  └──────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

## Features

### Capture Engine (`capture/engine.rs`)
- **libpcap-based capture** with promiscuous mode
- **BPF filter support** for targeted capture
- **Lock-free ring buffer** for zero-copy back-pressure handling
- **Multi-interface** support with async pipeline

### Protocol Decoder (`protocol/decoder.rs`)
- **Modular dissector architecture** with trait-based plugin system
- **Built-in dissectors**: Ethernet, IPv4, IPv6, TCP, UDP, ICMP, ARP, DNS, HTTP, TLS
- **Deep inspection**: HTTP headers (Host, User-Agent, Content-Type), DNS query names
- **TLS SNI extraction** and **JA3-like fingerprinting**
- **Custom dissector plugin API** via the `Dissector` trait

### Intelligence Layer (`analysis/intelligence.rs`)
- **Flow correlation**: Real-time 5-tuple flow tracking with DashMap
- **Behavioral profiling**: Correlates IP, MAC, TLS fingerprints, and user agents
- **Anomaly detection**:
  - **DNS tunneling**: Shannon entropy analysis + label length heuristics
  - **Data exfiltration**: Statistical baseline deviation (3σ threshold)
  - **Port scanning**: Unique destination port counting per source

### Storage (`storage/parquet_writer.rs`)
- **Parquet columnar format** for fast analytical queries
- **Snappy compression** for storage efficiency
- **Automatic file rotation** at configurable thresholds

### TUI (`tui/app.rs`)
- **4 interactive tabs**: Packets, Flows, Anomalies, Stats
- **Color-coded protocols** (TCP=green, UDP=blue, DNS=magenta, etc.)
- **Keyboard navigation**: Tab switching, scrolling, pause/resume
- **Live statistics dashboard** with capture rate calculations

### REST/GraphQL API (`api/server.rs`)
- **REST endpoints**: `/health`, `/api/v1/stats`, `/api/v1/flows`, `/api/v1/anomalies`, `/api/v1/interfaces`
- **GraphQL endpoint**: `/graphql` with full schema for stats, flows, and anomalies
- **CORS support** for web dashboard integration

## Getting Started

### Prerequisites
- Rust 1.70+ (install via [rustup](https://rustup.rs))
- `libpcap` development headers:
  ```bash
  # macOS (pre-installed)
  # Ubuntu/Debian
  sudo apt install libpcap-dev
  # Fedora
  sudo dnf install libpcap-devel
  ```

### Build
```bash
cd deephat
cargo build --release
```

### Run

**Full mode (TUI + capture):**
```bash
# Requires root/sudo for promiscuous mode
sudo ./target/release/deephat --interface en0

# With BPF filter
sudo ./target/release/deephat -i en0 -f "tcp port 80 or tcp port 443"
```

**List interfaces:**
```bash
./target/release/deephat --list-interfaces
```

**API server mode (headless):**
```bash
sudo ./target/release/deephat -i en0 --api --no-tui --port 8080
```

**TUI-only:**
```bash
sudo ./target/release/deephat-tui -i en0
```

**API-only:**
```bash
sudo ./target/release/deephat-api -i en0 --port 8080
```

### Configuration

Copy `deephat.toml` to `~/.config/deephat/config.toml` or keep it in the working directory.

## Key Algorithms

### TLS Fingerprinting (JA3-like)
The TLS dissector extracts the Client Hello message and computes a fingerprint from:
1. TLS version
2. Cipher suites (excluding GREASE values)
3. MD5 hash of the concatenated values

This identifies unique client implementations regardless of IP address.

### DNS Tunneling Detection
Uses three heuristics:
1. **Label length**: Normal DNS labels < 20 chars; tunneling often uses > 30
2. **Subdomain depth**: > 5 labels is suspicious
3. **Shannon entropy**: High entropy (> 3.5 bits/char) indicates encoded data

### Data Exfiltration Detection
Maintains per-source rolling byte-rate baselines and flags flows exceeding 3 standard deviations from the mean, with a minimum threshold of 1 MB/s to avoid false positives.

## Performance Considerations

| Technique | Purpose |
|-----------|---------|
| Lock-free ring buffer | Prevents capture backpressure |
| `DashMap` for flows | Concurrent flow tracking without global locks |
| Zero-copy packet passing | Minimizes allocation overhead |
| Async Tokio pipeline | Efficient I/O multiplexing |
| Snappy-compressed Parquet | Fast write + compact storage |
| Bounded channel (50K) | Backpressure management |

## Project Structure

```
deephat/
├── Cargo.toml
├── deephat.toml              # Default config
├── src/
│   ├── lib.rs                # Library root
│   ├── main.rs               # Full binary (TUI + API + capture)
│   ├── bin/
│   │   ├── tui.rs            # TUI-only binary
│   │   └── api.rs            # API-only binary
│   ├── capture/
│   │   ├── mod.rs
│   │   ├── engine.rs         # libpcap capture engine
│   │   └── ring_buffer.rs    # Lock-free ring buffer
│   ├── protocol/
│   │   ├── mod.rs
│   │   ├── decoder.rs        # Protocol decoder orchestrator
│   │   └── dissectors.rs     # Built-in protocol dissectors
│   ├── analysis/
│   │   ├── mod.rs
│   │   └── intelligence.rs   # Flow tracking + anomaly detection
│   ├── storage/
│   │   ├── mod.rs
│   │   └── parquet_writer.rs # Parquet storage writer
│   ├── api/
│   │   ├── mod.rs
│   │   ├── server.rs         # REST API (Axum)
│   │   └── graphql.rs        # GraphQL schema
│   ├── tui/
│   │   ├── mod.rs
│   │   └── app.rs            # Terminal UI (ratatui)
│   ├── config.rs             # Configuration
│   ├── error.rs              # Error types
│   └── types.rs              # Shared types
```

## License

MIT

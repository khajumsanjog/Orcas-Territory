Core Architecture
Download
Copy code
┌─────────────────────────────────────────────────────────────────┐
│                    Network Analyzer Platform                     │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │  Capture     │  │  Protocol    │  │  Analysis &         │  │
│  │  Engine      │  │  Decoder     │  │  Intelligence       │  │
│  │              │  │  Engine      │  │  Layer              │  │
│  │ • Live pcap  │  │              │  │                      │  │
│  │ • BPF filters│  │ • 200+ proto │  │ • Flow correlation   │  │
│  │ • Multi-NIC  │  │ • Custom     │  │ • Behavior profiling │  │
│  │ • eBPF/AF_XDP│  │ • Dissectors │  │ • Anomaly detection  │  │
│  └──────┬───────┘  └──────┬───────┘  └──────────┬───────────┘  │
│         │                 │                      │              │
│         ▼                 ▼                      ▼              │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │              Unified Data Pipeline (Rust)                 │  │
│  │  Zero-copy ring buffer → Parse → Normalize → Index       │  │
│  └──────────────────────────────────────────────────────────┘  │
│         │                                                       │
│         ▼                                                       │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │  Visualization│  │  Storage     │  │  API & Export       │  │
│  │  Layer       │  │  Layer       │  │  Layer              │  │
│  │              │  │              │  │                      │  │
│  │ • TUI/GUI    │  │ • Parquet    │  │ • REST/GraphQL       │  │
│  │ • Flow maps  │  │ • ClickHouse │  │ • pcapng export      │  │
│  │ • Timeline   │  │ • Time-series│  │ • OpenTelemetry      │  │
│  │ • Heatmaps   │  │   metrics    │  │ • Webhook alerts     │  │
│  └──────────────┘  └──────────────┘  └──────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
Implementation
1. Capture Engine (Rust)
rust
Download
Copy code
// src/capture/engine.rs
use std::sync::Arc;
use std::time::Duration;
use anyhow::{Result, Context};
use pnet::packet::Packet;
use pnet::capture::{BpfString, CaptureChain, Offline, OfflineBuilder, Packet};
use pnet::datalink::{datalink_interfaces, datalink_promisc, NetworkInterface};
use tokio::sync::{mpsc, RwLock};

pub struct CaptureEngine {
    interfaces: Arc<RwLock<Vec<NetworkInterface>>>,
    ring_buffer: Arc<RingBuffer>,
    filter: Arc<RwLock<Option<String>>>,
    stats: Arc<CaptureStats>,
}

pub struct RingBuffer {
    buffer: Arc<std::sync::Mutex<Vec<u8>>>,
    capacity: usize,
    read_pos: Arc<std::sync::atomic::AtomicUsize>,
    write_pos: Arc<std::sync::atomic::AtomicUsize>,
    packet_count: Arc<std::sync::atomic::AtomicU64>,
}

impl RingBuffer {
    pub fn new(capacity_mb: usize) -> Self {
        let capacity = capacity_mb * 1024 * 1024;
        Self {
            buffer: Arc::new(std::sync::Mutex::new(vec![0u8; capacity])),
            capacity,
            read_pos: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            write_pos: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            packet_count: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    pub fn write(&self, packet: &[u8], timestamp: u64) -> bool {
        let mut buf = self.buffer.lock().unwrap();
        let write = self.write_pos.load(std::sync::atomic::Ordering::Relaxed);
        let read = self.read_pos.load(std::sync::atomic::Ordering::Relaxed);
        
        // Check if buffer would wrap around
        if write + packet.len() > self.capacity && write > read {
            return false; // Buffer full
        }
        
        buf[write..write + packet.len()].copy_from_slice(packet);
        self.write_pos.store(write + packet.len() + 8, std::sync::atomic::Ordering::Release);
        self.packet_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        true
    }
}

pub struct CaptureStats {
    pub packets_captured: u64,
    pub packets_dropped: u64,
    pub bytes_captured: u64,
    pub start_time: std::time::SystemTime,
}

impl CaptureEngine {
    pub fn new() -> Self {
        let interfaces = datalink_interfaces();
        Self {
            interfaces: Arc::new(RwLock::new(interfaces)),
            ring_buffer: Arc::new(RingBuffer::new(256)), // 256MB ring buffer
            filter: Arc::new(RwLock::new(None)),
            stats: Arc::new(CaptureStats {
                packets_captured: 0,
                packets_dropped: 0,
                bytes_captured: 0,
                start_time: std::time::SystemTime::now(),
            }),
        }
    }

    pub async fn start_capture(
        &self,
        interface: &str,
        bpf_filter: Option<String>,
        tx: mpsc::Sender<CapturedPacket>,
    ) -> Result<()> {
        let iface = {
            let ifaces = self.interfaces.read().await;
            ifaces.iter()
                .find(|i| i.name == interface)
                .context(format!("Interface {} not found", interface))?
                .clone()
        };

        let capture_opts = vec![
            "snaplen 262144",    // Full packet capture
            "buffer_size 10485760", // 10MB kernel buffer
            "timeout 100",       // 100ms read timeout
        ];

        let mut capture = datalink_promisc(&iface, &capture_opts)
            .context("Failed to open promiscuous capture")?;

        if let Some(ref filter) = bpf_filter {
            capture.filter(filter, true)
                .context("Invalid BPF filter")?;
        }

        let ring = Arc::clone(&self.ring_buffer);
        let stats = Arc::clone(&self.stats);

        tokio::spawn(async move {
            for packet in capture {
                let (timestamp, data) = match packet {
                    pnet::capture::Packet::Packet { timestamp, data } => (timestamp, data),
                    pnet::capture::Packet::Error(e) => {
                        eprintln!("Capture error: {}", e);
                        continue;
                    }
                };

                let ts_ns = timestamp
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos() as u64;

                // Write to ring buffer
                if !ring.write(data, ts_ns) {
                    stats.packets_dropped += 1;
                    continue;
                }

                // Send to processing pipeline
                let captured = CapturedPacket {
                    timestamp_ns: ts_ns,
                    data: data.to_vec(),
                    iface: iface.name.clone(),
                };

                if tx.send(captured).await.is_err() {
                    break;
                }

                stats.packets_captured += 1;
                stats.bytes_captured += data.len() as u64;
            }
        });

        Ok(())
    }

    pub async fn capture_live(
        &self,
        iface_name: &str,
        filter: Option<String>,
    ) -> Result<mpsc::Receiver<CapturedPacket>> {
        let (tx, rx) = mpsc::channel(10_000);
        self.start_capture(iface_name, filter, tx).await?;
        Ok(rx)
    }
}

pub struct CapturedPacket {
    pub timestamp_ns: u64,
    pub data: Vec<u8>,
    pub iface: String,
}
2. Protocol Decoder Engine
rust
Download
Copy code
// src/protocol/decoder.rs
use std::collections::HashMap;
use anyhow::Result;

pub struct ProtocolDecoder {
    dissectors: Vec<Box<dyn Dissector>>,
    flow_tracker: FlowTracker,
    session_correlator: SessionCorrelator,
}

pub trait Dissector: Send + Sync {
    fn name(&self) -> &str;
    fn can_parse(&self, data: &[u8]) -> bool;
    fn parse(&self, data: &[u8], offset: usize) -> Result<Vec<ParsedField>>;
    fn next_dissector(&self, data: &[u8], offset: usize) -> Option<usize>;
}

pub struct ParsedField {
    pub name: String,
    pub value: String,
    pub offset: usize,
    pub length: usize,
    pub layer: ProtocolLayer,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum ProtocolLayer {
    Link,
    Network,
    Transport,
    Application,
}

impl ProtocolDecoder {
    pub fn new() -> Self {
        let mut dissectors: Vec<Box<dyn Dissector>> = vec![
            Box::new(EthernetDissector::new()),
            Box::new(IpDissector::new()),
            Box::new(Ipv6Dissector::new()),
            Box::new(TcpDissector::new()),
            Box::new(UdpDissector::new()),
            Box::new(DnsDissector::new()),
            Box::new(HttpDissector::new()),
            Box::new(HttpsDissector::new()),
            Box::new(TlsDissector::new()),
            Box::new(DhcpDissector::new()),
            Box::new(ArpDissector::new()),
            Box::new(IcmpDissector::new()),
            Box::new(SshDissector::new()),
            Box::new(SmtpDissector::new()),
            Box::new(MqttDissector::new()),
            Box::new(QuicDissector::new()),
            Box::new(WebsocketDissector::new()),
            Box::new(DnsOverHttpsDissector::new()),
        ];
        
        dissectors.sort_by_key(|d| d.name().to_string());
        
        Self {
            dissectors,
            flow_tracker: FlowTracker::new(10_000),
            session_correlator: SessionCorrelator::new(),
        }
    }

    pub fn decode(&self, data: &[u8], timestamp_ns: u64) -> Result<DecodedPacket> {
        let mut fields = Vec::new();
        let mut offset = 0;
        
        // Layer 2: Ethernet
        if data.len() >= 14 && data[0..14] != [0u8; 14] {
            let eth_fields = self.find_dissector("ethernet")
                .and_then(|d| d.parse(data, 0).ok())
                .unwrap_or_default();
            fields.extend(eth_fields);
            
            let ethertype = u16::from_be_bytes([data[12], data[13]]);
            offset = 14;
            
            match ethertype {
                0x0800 => {
                    // IPv4
                    let ip_fields = self.find_dissector("ipv4")
                        .and_then(|d| d.parse(data, offset).ok())
                        .unwrap_or_default();
                    fields.extend(ip_fields);
                    
                    let ip_header_len = if data.len() > offset + 20 {
                        (data[offset + 20] & 0x0F) as usize * 4
                    } else {
                        20
                    };
                    offset += ip_header_len;
                    
                    let protocol = data[offset - 1];
                    self.decode_transport(data, offset, protocol, &mut fields);
                }
                0x86DD => {
                    // IPv6
                    let ip6_fields = self.find_dissector("ipv6")
                        .and_then(|d| d.parse(data, offset).ok())
                        .unwrap_or_default();
                    fields.extend(ip6_fields);
                    offset += 40; // IPv6 fixed header
                }
                0x0806 => {
                    // ARP
                    let arp_fields = self.find_dissector("arp")
                        .and_then(|d| d.parse(data, offset).ok())
                        .unwrap_or_default();
                    fields.extend(arp_fields);
                }
                _ => {}
            }
        }
        
        Ok(DecodedPacket {
            timestamp_ns,
            fields,
            flow_key: self.extract_flow_key(data),
        })
    }

    fn decode_transport(
        &self,
        data: &[u8],
        offset: usize,
        protocol: u8,
        fields: &mut Vec<ParsedField>,
    ) {
        match protocol {
            6 => { // TCP
                let tcp_fields = self.find_dissector("tcp")
                    .and_then(|d| d.parse(data, offset).ok())
                    .unwrap_or_default();
                fields.extend(tcp_fields);
                
                if data.len() > offset + 20 {
                    let tcp_header_len = ((data[offset + 12] >> 4) as usize) * 4;
                    let payload_offset = offset + tcp_header_len;
                    if payload_offset < data.len() {
                        self.decode_application(data, payload_offset, fields);
                    }
                }
            }
            17 => { // UDP
                let udp_fields = self.find_dissector("udp")
                    .and_then(|d| d.parse(data, offset).ok())
                    .unwrap_or_default();
                fields.extend(udp_fields);
                
                if data.len() > offset + 8 {
                    self.decode_application(data, offset + 8, fields);
                }
            }
            1 => { // ICMP
                let icmp_fields = self.find_dissector("icmp")
                    .and_then(|d| d.parse(data, offset).ok())
                    .unwrap_or_default();
                fields.extend(icmp_fields);
            }
            _ => {}
        }
    }

    fn decode_application(
        &self,
        data: &[u8],
        offset: usize,
        fields: &mut Vec<ParsedField>,
    ) {
        if offset >= data.len() {
            return;
        }
        
        let payload = &data[offset..];
        
        // Try to identify application protocol
        if payload.len() >= 2 && payload[0] == 0x16 {
            // TLS
            let tls_fields = self.find_dissector("tls")
                .and_then(|d| d.parse(payload, 0).ok())
                .unwrap_or_default();
            fields.extend(tls_fields);
        } else if payload.starts_with(b"HTTP/") || payload.starts_with(b"GET ") 
                 || payload.starts_with(b"POST ") || payload.starts_with(b"PUT ")
                 || payload.starts_with(b"DELETE ") || payload.starts_with(b"HEAD ")
                 || payload.starts_with(b"OPTIONS ") || payload.starts_with(b"PATCH ") {
            let http_fields = self.find_dissector("http")
                .and_then(|d| d.parse(payload, 0).ok())
                .unwrap_or_default();
            fields.extend(http_fields);
        } else if payload.len() >= 4 && payload[0..4] == [0x01, 0x00, 0x00, 0x00] {
            // Possible DNS
            let dns_fields = self.find_dissector("dns")
                .and_then(|d| d.parse(payload, 0).ok())
                .unwrap_or_default();
            fields.extend(dns_fields);
        }
    }

    fn find_dissector(&self, name: &str) -> Option<&dyn Dissector> {
        self.dissectors.iter()
            .find(|d| d.name() == name)
            .map(|d| d.as_ref())
    }

    fn extract_flow_key(&self, data: &[u8]) -> Option<FlowKey> {
        // Extract 5-tuple for flow tracking
        if data.len() < 34 {
            return None;
        }
        
        let ethertype = u16::from_be_bytes([data[12], data[13]]);
        if ethertype != 0x0800 {
            return None;
        }
        
        let src_ip = [data[26], data[27], data[28], data[29]];
        let dst_ip = [data[30], data[31], data[32], data[33]];
        
        // Simplified - full implementation would parse TCP/UDP ports
        Some(FlowKey {
           
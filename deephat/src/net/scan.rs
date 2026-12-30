//! Active discovery and port scanning.

use std::net::Ipv4Addr;
use std::time::Duration;

use crate::net::raw::{local_mac, Injector};

/// SSDP + mDNS sweep. Broadcast only, nothing to break.
pub fn discover(iface: &str, seconds: u64) -> anyhow::Result<Vec<String>> {
    let our_mac = local_mac(iface)?;
    let injector = Injector::open(iface)?;
    let mut found = Vec::new();

    let ssdp = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";
    let _ = injector.send_udp(
        crate::net::raw::BROADCAST_MAC,
        local_ip(iface).unwrap_or(Ipv4Addr::UNSPECIFIED),
        Ipv4Addr::new(239, 255, 255, 250),
        40000,
        1900,
        ssdp,
    );

    let mut cap = pcap::Capture::from_device(iface)?
        .promisc(true)
        .immediate_mode(true)
        .snaplen(2048)
        .timeout(200)
        .open()?;
    let _ = cap.filter("udp and (port 1900 or port 5353)", true);

    let deadline = std::time::Instant::now() + Duration::from_secs(seconds);
    while std::time::Instant::now() < deadline {
        match cap.next_packet() {
            Ok(pkt) => {
                let text = String::from_utf8_lossy(pkt.data);
                for line in text.lines() {
                    let l = line.trim();
                    if l.to_uppercase().starts_with("SERVER:")
                        || l.to_uppercase().starts_with("LOCATION:")
                        || l.to_uppercase().starts_with("NT:")
                        || l.to_uppercase().starts_with("USN:")
                    {
                        found.push(format!("{}  {}", ip_of(pkt.data).unwrap_or_default(), l));
                    }
                }
            }
            Err(_) => continue,
        }
    }

    let _ = our_mac;
    found.sort();
    found.dedup();
    Ok(found)
}

pub fn local_ip(iface: &str) -> Option<Ipv4Addr> {
    let out = std::process::Command::new("ifconfig").arg(iface).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("inet ") {
            if let Ok(ip) = rest.split_whitespace().next().unwrap_or("").parse::<Ipv4Addr>() {
                return Some(ip);
            }
        }
    }
    None
}

fn ip_of(frame: &[u8]) -> Option<String> {
    if frame.len() < 30 {
        return None;
    }
    Some(format!("{}.{}.{}.{}", frame[26], frame[27], frame[28], frame[29]))
}

/// SYN scan a port range. Half-open, nothing is completed.
pub fn syn_scan(
    iface: &str,
    target: Ipv4Addr,
    ports: &[u16],
    wait: Duration,
) -> anyhow::Result<Vec<u16>> {
    let injector = Injector::open(iface)?;
    let src_ip = local_ip(iface).ok_or_else(|| anyhow::anyhow!("no IPv4 on {}", iface))?;
    let dst_mac = crate::net::raw::resolve_mac(target)
        .ok_or_else(|| anyhow::anyhow!("cannot resolve {}", target))?;

    let mut cap = pcap::Capture::from_device(iface)?
        .promisc(true)
        .immediate_mode(true)
        .snaplen(128)
        .timeout(100)
        .open()?;
    let _ = cap.filter(&format!("tcp and src host {}", target), true);

    for (i, port) in ports.iter().enumerate() {
        let _ = injector.send_tcp(
            dst_mac, src_ip, target, 40000 + i as u16, *port, 1000 + i as u32, 0, 0x02, &[],
        );
        std::thread::sleep(Duration::from_millis(3));
    }

    let deadline = std::time::Instant::now() + wait;
    let mut open = Vec::new();
    while std::time::Instant::now() < deadline {
        if let Ok(pkt) = cap.next_packet() {
            let d = pkt.data;
            if d.len() >= 54 {
                let ihl = (d[14] & 0x0F) as usize * 4;
                let tcp = 14 + ihl;
                if d.len() > tcp + 13 {
                    let flags = d[tcp + 13];
                    let sport = u16::from_be_bytes([d[tcp + 2], d[tcp + 3]]);
                    if flags & 0x12 == 0x12 {
                        open.push(sport);
                    }
                }
            }
        }
    }

    open.sort();
    open.dedup();
    Ok(open)
}

/// Read whatever a service announces when connected to.
pub fn banner(target: Ipv4Addr, port: u16) -> Option<String> {
    use std::io::Read;
    let addr = format!("{}:{}", target, port);
    let mut stream = std::net::TcpStream::connect_timeout(
        &addr.parse().ok()?,
        Duration::from_secs(3),
    )
    .ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;

    // Nudge a few protocols that stay quiet until spoken to.
    let _ = std::io::Write::write_all(&mut stream, b"\r\n");
    if port == 554 {
        let _ = std::io::Write::write_all(
            &mut stream,
            b"OPTIONS rtsp://localhost/ RTSP/1.0\r\nCSeq: 1\r\n\r\n",
        );
    }

    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[..n]).to_string())
}
//! DeepHat — Terminal User Interface (ratatui)
//!
//! A real-time packet monitoring TUI with multiple panels:
//!   • Packet list with protocol highlights
//!   • Flow table
//!   • Anomaly alerts
//!   • Live statistics dashboard

use std::io;
use std::sync::Arc;
use std::time::Duration;

use crossterm::{
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Table, Tabs},
    Frame, Terminal,
};
use tokio::sync::RwLock;

use crate::types::*;

// ─── Tab Enum ────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Packets,
    Flows,
    Anomalies,
    Stats,
}

impl Tab {
    fn titles() -> Vec<&'static str> {
        vec!["📦 Packets", "🔀 Flows", "🚨 Anomalies", "📊 Stats"]
    }

    fn index(&self) -> usize {
        match self {
            Tab::Packets => 0,
            Tab::Flows => 1,
            Tab::Anomalies => 2,
            Tab::Stats => 3,
        }
    }

    fn from_index(i: usize) -> Self {
        match i {
            0 => Tab::Packets,
            1 => Tab::Flows,
            2 => Tab::Anomalies,
            3 => Tab::Stats,
            _ => Tab::Packets,
        }
    }
}

// ─── TUI State ───────────────────────────────────────────────────────────────

/// Shared state between the async pipeline and the TUI renderer.
pub struct TuiState {
    pub packets: Arc<RwLock<Vec<DecodedPacket>>>,
    pub flows: Arc<RwLock<Vec<FlowRecord>>>,
    pub anomalies: Arc<RwLock<Vec<Anomaly>>>,
    pub stats: Arc<RwLock<CaptureStats>>,
}

/// Internal app state for the TUI.
struct App {
    active_tab: Tab,
    scroll_offset: usize,
    should_quit: bool,
    paused: bool,
}

impl App {
    fn new() -> Self {
        Self {
            active_tab: Tab::Packets,
            scroll_offset: 0,
            should_quit: false,
            paused: false,
        }
    }

    fn next_tab(&mut self) {
        let idx = (self.active_tab.index() + 1) % 4;
        self.active_tab = Tab::from_index(idx);
        self.scroll_offset = 0;
    }

    fn prev_tab(&mut self) {
        let idx = if self.active_tab.index() == 0 {
            3
        } else {
            self.active_tab.index() - 1
        };
        self.active_tab = Tab::from_index(idx);
        self.scroll_offset = 0;
    }
}

// ─── Run TUI ─────────────────────────────────────────────────────────────────

/// Run the TUI event loop.
pub async fn run_tui(state: TuiState) -> anyhow::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new();

    loop {
        // Draw
        let packets = state.packets.read().await;
        let flows = state.flows.read().await;
        let anomalies = state.anomalies.read().await;
        let stats = state.stats.read().await;

        terminal.draw(|f| {
            draw_ui(f, &app, &packets, &flows, &anomalies, &stats);
        })?;

        drop(packets);
        drop(flows);
        drop(anomalies);
        drop(stats);

        // Handle input (non-blocking with 100ms timeout)
        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => {
                        app.should_quit = true;
                    }
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        app.should_quit = true;
                    }
                    KeyCode::Tab | KeyCode::Right => app.next_tab(),
                    KeyCode::BackTab | KeyCode::Left => app.prev_tab(),
                    KeyCode::Down | KeyCode::Char('j') => {
                        app.scroll_offset = app.scroll_offset.saturating_add(1);
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        app.scroll_offset = app.scroll_offset.saturating_sub(1);
                    }
                    KeyCode::Char(' ') => app.paused = !app.paused,
                    KeyCode::Home => app.scroll_offset = 0,
                    _ => {}
                }
            }
        }

        if app.should_quit {
            break;
        }
    }

    // Restore terminal
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;

    Ok(())
}

// ─── Drawing ─────────────────────────────────────────────────────────────────

fn draw_ui(
    f: &mut Frame,
    app: &App,
    packets: &[DecodedPacket],
    flows: &[FlowRecord],
    anomalies: &[Anomaly],
    stats: &CaptureStats,
) {
    let size = f.area();

    // Main layout: header + content + footer
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // tabs
            Constraint::Min(0),   // content
            Constraint::Length(3), // footer
        ])
        .split(size);

    // ── Tab bar ──────────────────────────────────────────────────────────
    let titles: Vec<Line> = Tab::titles()
        .iter()
        .map(|t| Line::from(Span::styled(*t, Style::default().fg(Color::White))))
        .collect();

    let tabs = Tabs::new(titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" 🐋 Orcas-Territory by Khajumsanjog — Network Analyzer "),
        )
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
        .select(app.active_tab.index());
    f.render_widget(tabs, chunks[0]);

    // ── Content ──────────────────────────────────────────────────────────
    match app.active_tab {
        Tab::Packets => draw_packets(f, chunks[1], packets, app.scroll_offset),
        Tab::Flows => draw_flows(f, chunks[1], flows, app.scroll_offset),
        Tab::Anomalies => draw_anomalies(f, chunks[1], anomalies, app.scroll_offset),
        Tab::Stats => draw_stats(f, chunks[1], stats),
    }

    // ── Footer ───────────────────────────────────────────────────────────
    let pause_str = if app.paused { " [PAUSED]" } else { "" };
    let footer = Paragraph::new(Line::from(vec![
        Span::styled(" Tab", Style::default().fg(Color::Cyan)),
        Span::raw(": switch  "),
        Span::styled("↑↓", Style::default().fg(Color::Cyan)),
        Span::raw(": scroll  "),
        Span::styled("Space", Style::default().fg(Color::Cyan)),
        Span::raw(": pause  "),
        Span::styled("q", Style::default().fg(Color::Red)),
        Span::raw(": quit"),
        Span::styled(pause_str, Style::default().fg(Color::Yellow)),
    ]))
    .block(Block::default().borders(Borders::ALL));
    f.render_widget(footer, chunks[2]);
}

fn draw_packets(f: &mut Frame, area: Rect, packets: &[DecodedPacket], offset: usize) {
    let header = Row::new(vec!["#", "Time", "Source", "Destination", "Protocol", "Length", "Summary"])
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .bottom_margin(1);

    let visible_count = area.height.saturating_sub(4) as usize;
    let start = if packets.len() > visible_count + offset {
        packets.len() - visible_count - offset
    } else {
        0
    };

    let rows: Vec<Row> = packets[start..]
        .iter()
        .enumerate()
        .take(visible_count)
        .map(|(i, p)| {
            let get = |name: &str| -> Option<String> {
                p.fields
                    .iter()
                    .find(|f| f.name == name)
                    .map(|f| f.value.clone())
            };

            let proto = p.layers.last().cloned().unwrap_or_else(|| "?".into());
            let color = protocol_color(&proto);

            Row::new(vec![
                Cell::from(format!("{}", start + i + 1)),
                Cell::from(format_timestamp(p.timestamp_ns)),
                Cell::from(get("ip.src").or_else(|| get("ipv6.src")).unwrap_or_default()),
                Cell::from(get("ip.dst").or_else(|| get("ipv6.dst")).unwrap_or_default()),
                Cell::from(proto).style(Style::default().fg(color)),
                Cell::from(format!("{}", p.raw_length)),
                Cell::from(p.summary.clone()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(6),
            Constraint::Length(12),
            Constraint::Length(18),
            Constraint::Length(18),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Min(20),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Packets ({}) ", packets.len())),
    );

    f.render_widget(table, area);
}

fn draw_flows(f: &mut Frame, area: Rect, flows: &[FlowRecord], offset: usize) {
    let header = Row::new(vec![
        "Source", "Destination", "Proto", "Pkts", "Bytes", "App", "Info",
    ])
    .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
    .bottom_margin(1);

    let visible_count = area.height.saturating_sub(4) as usize;
    let start = offset.min(flows.len().saturating_sub(visible_count));

    let rows: Vec<Row> = flows[start..]
        .iter()
        .take(visible_count)
        .map(|f| {
            let info = f
                .metadata
                .tls_sni
                .clone()
                .or_else(|| f.metadata.http_hosts.first().cloned())
                .or_else(|| f.metadata.dns_queries.first().cloned())
                .unwrap_or_default();

            Row::new(vec![
                Cell::from(format!("{}:{}", f.key.src_ip, f.key.src_port)),
                Cell::from(format!("{}:{}", f.key.dst_ip, f.key.dst_port)),
                Cell::from(protocol_name(f.key.protocol)),
                Cell::from(format!("{}", f.packet_count)),
                Cell::from(format_bytes(f.byte_count)),
                Cell::from(f.application_protocol.clone().unwrap_or_default()),
                Cell::from(info),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(22),
            Constraint::Length(22),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Min(20),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Active Flows ({}) ", flows.len())),
    );

    f.render_widget(table, area);
}

fn draw_anomalies(f: &mut Frame, area: Rect, anomalies: &[Anomaly], offset: usize) {
    let header = Row::new(vec!["Time", "Severity", "Category", "Description"])
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .bottom_margin(1);

    let visible_count = area.height.saturating_sub(4) as usize;
    let start = offset.min(anomalies.len().saturating_sub(visible_count));

    let rows: Vec<Row> = anomalies[start..]
        .iter()
        .take(visible_count)
        .map(|a| {
            let (severity_str, color) = match a.severity {
                Severity::Critical => ("CRITICAL", Color::Red),
                Severity::Warning => ("WARNING", Color::Yellow),
                Severity::Info => ("INFO", Color::Blue),
            };

            Row::new(vec![
                Cell::from(a.timestamp.format("%H:%M:%S").to_string()),
                Cell::from(severity_str).style(Style::default().fg(color).add_modifier(Modifier::BOLD)),
                Cell::from(a.category.clone()),
                Cell::from(a.description.clone()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(20),
            Constraint::Min(30),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Anomalies ({}) ", anomalies.len())),
    );

    f.render_widget(table, area);
}

fn draw_stats(f: &mut Frame, area: Rect, stats: &CaptureStats) {
    let content = vec![
        Line::from(vec![
            Span::styled("  Packets Captured: ", Style::default().fg(Color::Cyan)),
            Span::raw(format!("{}", stats.packets_captured)),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("  Packets Dropped:  ", Style::default().fg(Color::Red)),
            Span::raw(format!("{}", stats.packets_dropped)),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("  Bytes Captured:   ", Style::default().fg(Color::Green)),
            Span::raw(format_bytes(stats.bytes_captured)),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("  Active Flows:     ", Style::default().fg(Color::Yellow)),
            Span::raw(format!("{}", stats.active_flows)),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("  Anomalies:        ", Style::default().fg(Color::Red)),
            Span::raw(format!("{}", stats.anomalies_detected)),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("  Uptime:           ", Style::default().fg(Color::Magenta)),
            Span::raw(format!("{:.1}s", stats.uptime_secs)),
        ]),
        Line::from(""),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "  Capture Rate:     ",
                Style::default().fg(Color::Cyan),
            ),
            Span::raw(if stats.uptime_secs > 0.0 {
                format!(
                    "{} pkt/s | {}/s",
                    (stats.packets_captured as f64 / stats.uptime_secs) as u64,
                    format_bytes((stats.bytes_captured as f64 / stats.uptime_secs) as u64)
                )
            } else {
                "—".into()
            }),
        ]),
    ];

    let paragraph = Paragraph::new(content).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" 📊 Capture Statistics "),
    );
    f.render_widget(paragraph, area);
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn format_timestamp(ns: u64) -> String {
    let secs = ns / 1_000_000_000;
    let sub = (ns % 1_000_000_000) / 1_000_000;
    let dt = chrono::DateTime::from_timestamp(secs as i64, (ns % 1_000_000_000) as u32);
    match dt {
        Some(t) => t.format("%H:%M:%S").to_string() + &format!(".{:03}", sub),
        None => format!("{}.{:03}", secs, sub),
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1_073_741_824 {
        format!("{:.1} GB", bytes as f64 / 1_073_741_824.0)
    } else if bytes >= 1_048_576 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}

fn protocol_color(proto: &str) -> Color {
    match proto {
        "TCP" => Color::Green,
        "UDP" => Color::Blue,
        "DNS" => Color::Magenta,
        "HTTP" => Color::Cyan,
        "TLS" => Color::Yellow,
        "ICMP" => Color::Red,
        "ARP" => Color::Gray,
        _ => Color::White,
    }
}

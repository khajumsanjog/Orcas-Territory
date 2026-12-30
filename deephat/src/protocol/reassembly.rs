//! DeepHat — TCP stream reassembly.
//!
//! A single HTTP request with a login form is usually spread over several
//! packets. Dissectors that only ever see one packet cannot read it, so this
//! module stitches a TCP stream back together in sequence order and hands the
//! caller the contiguous prefix it has so far.
//!
//! Each direction of a conversation is its own 5-tuple, so keying on `FlowKey`
//! is automatically directional — no extra direction flag needed.

use std::time::{Duration, Instant};

use dashmap::DashMap;

use crate::types::FlowKey;

/// How long a silent stream is kept before it is thrown away.
const STREAM_TTL: Duration = Duration::from_secs(120);

struct StreamBuf {
    /// Initial sequence number of this direction.
    isn: u32,
    /// Length of the contiguous prefix we actually have, from `isn`.
    contiguous: usize,
    /// Raw bytes, indexed relative to `isn`.
    buf: Vec<u8>,
    last_seen: Instant,
}

pub struct Reassembler {
    streams: DashMap<FlowKey, StreamBuf>,
    /// Hard cap on retained bytes per direction, so one big transfer can't eat RAM.
    max_stream_bytes: usize,
}

impl Reassembler {
    pub fn new(max_stream_bytes: usize) -> Self {
        Self {
            streams: DashMap::new(),
            max_stream_bytes,
        }
    }

    /// Add a TCP segment. Returns the full contiguous prefix of the stream
    /// (from the start of the connection) once new in-order bytes arrive.
    ///
    /// Returns `None` for empty payloads, out-of-order segments, and segments
    /// that land too far ahead of what we already have.
    pub fn feed(
        &self,
        flow: &FlowKey,
        seq: u32,
        tcp_flags: &str,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        if payload.is_empty() {
            return None;
        }

        let is_syn = tcp_flags.contains("SYN") && !tcp_flags.contains("ACK");

        // A SYN (re)starts the stream: the data begins at seq + 1.
        if is_syn {
            self.streams.insert(
                flow.clone(),
                StreamBuf {
                    isn: seq.wrapping_add(1),
                    contiguous: 0,
                    buf: Vec::new(),
                    last_seen: Instant::now(),
                },
            );
            return None;
        }

        let mut entry = self.streams.entry(flow.clone()).or_insert_with(|| StreamBuf {
            isn: seq,
            contiguous: 0,
            buf: Vec::new(),
            last_seen: Instant::now(),
        });

        entry.last_seen = Instant::now();

        // Position of this segment inside the stream, wrapping-safe.
        let rel = seq.wrapping_sub(entry.isn) as usize;
        if rel > self.max_stream_bytes {
            return None;
        }

        if rel + payload.len() > entry.buf.len() {
            entry.buf.resize(rel + payload.len(), 0);
        }
        entry.buf[rel..rel + payload.len()].copy_from_slice(payload);

        // Only extend the contiguous prefix if this segment actually touched it.
        if rel <= entry.contiguous {
            entry.contiguous = entry.contiguous.max(rel + payload.len());

            // Slide the window forward so long streams stay bounded.
            if entry.contiguous > self.max_stream_bytes / 2 {
                let drop = entry.contiguous;
                entry.buf.drain(..drop);
                entry.isn = entry.isn.wrapping_add(drop as u32);
                entry.contiguous = 0;
            }

            return Some(entry.buf[..entry.contiguous].to_vec());
        }

        None
    }

    /// Drop streams that have gone quiet.
    pub fn expire(&self) {
        let now = Instant::now();
        self.streams
            .retain(|_, s| now.duration_since(s.last_seen) < STREAM_TTL);
    }

    pub fn active_streams(&self) -> usize {
        self.streams.len()
    }
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new(256 * 1024)
    }
}
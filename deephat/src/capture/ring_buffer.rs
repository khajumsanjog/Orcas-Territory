//! DeepHat — Lock-free ring buffer for zero-copy packet queueing.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

/// A lock-free-ish ring buffer for buffering captured packet data.
///
/// Uses atomic read/write positions and a single mutex on the underlying
/// allocation to prevent data races while keeping the hot path (position
/// updates) lock-free.
pub struct RingBuffer {
    buffer: Mutex<Vec<u8>>,
    capacity: usize,
    read_pos: AtomicUsize,
    write_pos: AtomicUsize,
    packet_count: AtomicU64,
    bytes_written: AtomicU64,
}

/// Header prepended to every packet in the ring buffer.
#[repr(C, packed)]
struct PacketHeader {
    timestamp_ns: u64,
    length: u32,
}

const HEADER_SIZE: usize = std::mem::size_of::<PacketHeader>();

impl RingBuffer {
    /// Create a new ring buffer with the given capacity in megabytes.
    pub fn new(capacity_mb: usize) -> Self {
        let capacity = capacity_mb * 1024 * 1024;
        Self {
            buffer: Mutex::new(vec![0u8; capacity]),
            capacity,
            read_pos: AtomicUsize::new(0),
            write_pos: AtomicUsize::new(0),
            packet_count: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
        }
    }

    /// Write a packet (with timestamp) into the ring buffer.
    ///
    /// Returns `true` on success, `false` if the buffer is full.
    pub fn write(&self, packet: &[u8], timestamp_ns: u64) -> bool {
        let total_len = HEADER_SIZE + packet.len();
        let mut buf = match self.buffer.lock() {
            Ok(b) => b,
            Err(_) => return false,
        };

        let write = self.write_pos.load(Ordering::Acquire);
        let read = self.read_pos.load(Ordering::Acquire);

        // Calculate available space (handles wrap-around)
        let available = if write >= read {
            self.capacity - write + read
        } else {
            read - write
        };

        if total_len + 1 > available {
            return false; // buffer full
        }

        // Write header
        let ts_bytes = timestamp_ns.to_le_bytes();
        let len_bytes = (packet.len() as u32).to_le_bytes();
        for (i, &b) in ts_bytes.iter().chain(len_bytes.iter()).enumerate() {
            buf[(write + i) % self.capacity] = b;
        }

        // Write payload
        let payload_start = write + HEADER_SIZE;
        for (i, &b) in packet.iter().enumerate() {
            buf[(payload_start + i) % self.capacity] = b;
        }

        self.write_pos
            .store((write + total_len) % self.capacity, Ordering::Release);
        self.packet_count.fetch_add(1, Ordering::Relaxed);
        self.bytes_written
            .fetch_add(total_len as u64, Ordering::Relaxed);
        true
    }

    /// Read the next packet from the ring buffer.
    ///
    /// Returns `(timestamp_ns, data)` or `None` if empty.
    pub fn read(&self) -> Option<(u64, Vec<u8>)> {
        let buf = match self.buffer.lock() {
            Ok(b) => b,
            Err(_) => return None,
        };

        let read = self.read_pos.load(Ordering::Acquire);
        let write = self.write_pos.load(Ordering::Acquire);

        if read == write {
            return None; // empty
        }

        // Read header
        let mut ts_bytes = [0u8; 8];
        let mut len_bytes = [0u8; 4];
        for i in 0..8 {
            ts_bytes[i] = buf[(read + i) % self.capacity];
        }
        for i in 0..4 {
            len_bytes[i] = buf[(read + 8 + i) % self.capacity];
        }

        let timestamp_ns = u64::from_le_bytes(ts_bytes);
        let length = u32::from_le_bytes(len_bytes) as usize;

        // Read payload
        let payload_start = read + HEADER_SIZE;
        let mut data = vec![0u8; length];
        for i in 0..length {
            data[i] = buf[(payload_start + i) % self.capacity];
        }

        self.read_pos
            .store((read + HEADER_SIZE + length) % self.capacity, Ordering::Release);
        Some((timestamp_ns, data))
    }

    /// Number of packets written so far.
    pub fn packet_count(&self) -> u64 {
        self.packet_count.load(Ordering::Relaxed)
    }

    /// Total bytes written so far.
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written.load(Ordering::Relaxed)
    }

    /// Returns `true` when the buffer has no unread data.
    pub fn is_empty(&self) -> bool {
        self.read_pos.load(Ordering::Acquire) == self.write_pos.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_write_read_roundtrip() {
        let rb = RingBuffer::new(1); // 1 MB
        let data = b"Hello, DeepHat!";
        let ts = 1234567890u64;

        assert!(rb.write(data, ts));
        let (read_ts, read_data) = rb.read().expect("should read back");
        assert_eq!(read_ts, ts);
        assert_eq!(read_data, data);
    }

    #[test]
    fn test_empty_read() {
        let rb = RingBuffer::new(1);
        assert!(rb.read().is_none());
        assert!(rb.is_empty());
    }

    #[test]
    fn test_packet_count() {
        let rb = RingBuffer::new(1);
        rb.write(b"pkt1", 1);
        rb.write(b"pkt2", 2);
        assert_eq!(rb.packet_count(), 2);
    }
}

//! DeepHat — Parquet storage writer
//!
//! Writes decoded packets and flow records to compressed Parquet files
//! for efficient columnar querying.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use arrow::array::{
    ArrayRef, StringBuilder, UInt16Builder, UInt64Builder,
};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use parquet::arrow::ArrowWriter;
use parquet::basic::Compression;
use parquet::file::properties::WriterProperties;
use tracing::{error, info};

use crate::config::StorageConfig;
use crate::types::DecodedPacket;

/// Writes decoded packets into Parquet files.
pub struct ParquetStorage {
    config: StorageConfig,
    packet_buffer: Vec<PacketRow>,
    file_counter: u64,
}

/// Flattened row representation for Parquet.
struct PacketRow {
    timestamp_ns: u64,
    src_ip: String,
    dst_ip: String,
    src_port: u16,
    dst_port: u16,
    protocol: String,
    summary: String,
    layers: String,
    raw_length: u64,
}

impl ParquetStorage {
    pub fn new(config: StorageConfig) -> Self {
        // Ensure the data directory exists.
        if let Err(e) = fs::create_dir_all(&config.data_dir) {
            error!("Failed to create data directory: {}", e);
        }

        Self {
            config,
            packet_buffer: Vec::new(),
            file_counter: 0,
        }
    }

    /// Buffer a decoded packet for writing.
    pub fn buffer_packet(&mut self, packet: &DecodedPacket) {
        let (src_ip, dst_ip, src_port, dst_port, protocol) =
            if let Some(ref fk) = packet.flow_key {
                (
                    fk.src_ip.to_string(),
                    fk.dst_ip.to_string(),
                    fk.src_port,
                    fk.dst_port,
                    crate::types::protocol_name(fk.protocol).to_string(),
                )
            } else {
                (String::new(), String::new(), 0, 0, String::new())
            };

        self.packet_buffer.push(PacketRow {
            timestamp_ns: packet.timestamp_ns,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            summary: packet.summary.clone(),
            layers: packet.layers.join(" → "),
            raw_length: packet.raw_length as u64,
        });

        // Flush when the buffer reaches a threshold.
        if self.packet_buffer.len() >= 10_000 {
            if let Err(e) = self.flush() {
                error!("Failed to flush Parquet buffer: {}", e);
            }
        }
    }

    /// Flush the buffered packets to a Parquet file.
    pub fn flush(&mut self) -> anyhow::Result<()> {
        if self.packet_buffer.is_empty() {
            return Ok(());
        }

        let schema = Arc::new(Schema::new(vec![
            Field::new("timestamp_ns", DataType::UInt64, false),
            Field::new("src_ip", DataType::Utf8, true),
            Field::new("dst_ip", DataType::Utf8, true),
            Field::new("src_port", DataType::UInt16, true),
            Field::new("dst_port", DataType::UInt16, true),
            Field::new("protocol", DataType::Utf8, true),
            Field::new("summary", DataType::Utf8, true),
            Field::new("layers", DataType::Utf8, true),
            Field::new("raw_length", DataType::UInt64, false),
        ]));

        let mut ts_builder = UInt64Builder::new();
        let mut src_ip_builder = StringBuilder::new();
        let mut dst_ip_builder = StringBuilder::new();
        let mut src_port_builder = UInt16Builder::new();
        let mut dst_port_builder = UInt16Builder::new();
        let mut proto_builder = StringBuilder::new();
        let mut summary_builder = StringBuilder::new();
        let mut layers_builder = StringBuilder::new();
        let mut len_builder = UInt64Builder::new();

        for row in &self.packet_buffer {
            ts_builder.append_value(row.timestamp_ns);
            src_ip_builder.append_value(&row.src_ip);
            dst_ip_builder.append_value(&row.dst_ip);
            src_port_builder.append_value(row.src_port);
            dst_port_builder.append_value(row.dst_port);
            proto_builder.append_value(&row.protocol);
            summary_builder.append_value(&row.summary);
            layers_builder.append_value(&row.layers);
            len_builder.append_value(row.raw_length);
        }

        let columns: Vec<ArrayRef> = vec![
            Arc::new(ts_builder.finish()),
            Arc::new(src_ip_builder.finish()),
            Arc::new(dst_ip_builder.finish()),
            Arc::new(src_port_builder.finish()),
            Arc::new(dst_port_builder.finish()),
            Arc::new(proto_builder.finish()),
            Arc::new(summary_builder.finish()),
            Arc::new(layers_builder.finish()),
            Arc::new(len_builder.finish()),
        ];

        let batch = RecordBatch::try_new(schema.clone(), columns)?;

        let filename = format!(
            "deephat_capture_{:06}.parquet",
            self.file_counter
        );
        let path: PathBuf = self.config.data_dir.join(filename);

        let file = fs::File::create(&path)?;

        let compression = if self.config.compress {
            Compression::SNAPPY
        } else {
            Compression::UNCOMPRESSED
        };

        let props = WriterProperties::builder()
            .set_compression(compression)
            .build();

        let mut writer = ArrowWriter::try_new(file, schema, Some(props))?;
        writer.write(&batch)?;
        writer.close()?;

        info!(
            "Wrote {} packets to {}",
            self.packet_buffer.len(),
            path.display()
        );

        self.packet_buffer.clear();
        self.file_counter += 1;

        Ok(())
    }
}

impl Drop for ParquetStorage {
    fn drop(&mut self) {
        if let Err(e) = self.flush() {
            error!("Failed to flush on drop: {}", e);
        }
    }
}

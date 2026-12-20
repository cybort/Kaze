//! Reliability Stratification: Independent Datagram & Reliable Stream Bearers (Constraint 1).

use crate::config::ReorderConfig;
use crate::metrics::DiagnosticsRegistry;
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
struct ReorderEntry {
    seq: u32,
    payload: Vec<u8>,
    arrived_at: f64,
}

/// Unreliable-by-design datagram channel with short bounded reorder window (ZERO ARQ retransmits).
#[derive(Debug, Clone)]
pub struct DatagramBearer {
    pub cfg: ReorderConfig,
    next_tx_seq: u32,
    next_rx_seq: u32,
    rx_started: bool,
    reorder_buf: BTreeMap<u32, ReorderEntry>,
    pub retransmits_performed: u64,
}

impl DatagramBearer {
    pub fn new(cfg: ReorderConfig) -> Self {
        Self {
            cfg,
            next_tx_seq: 0,
            next_rx_seq: 0,
            rx_started: false,
            reorder_buf: BTreeMap::new(),
            retransmits_performed: 0,
        }
    }

    pub fn next_seq(&mut self) -> u32 {
        let s = self.next_tx_seq;
        self.next_tx_seq = self.next_tx_seq.wrapping_add(1);
        s
    }

    pub fn on_receive(
        &mut self,
        seq: u32,
        payload: Vec<u8>,
        now: f64,
        metrics: &mut DiagnosticsRegistry,
    ) -> Vec<(u32, Vec<u8>)> {
        if !self.cfg.enabled {
            metrics.datagrams_delivered += 1;
            metrics.payload_bytes_delivered += payload.len() as u64;
            return vec![(seq, payload)];
        }
        if !self.rx_started {
            self.rx_started = true;
            self.next_rx_seq = 0;
        }
        if seq < self.next_rx_seq {
            metrics.datagrams_dropped_expired += 1;
            return Vec::new();
        }
        self.reorder_buf.entry(seq).or_insert(ReorderEntry {
            seq,
            payload,
            arrived_at: now,
        });
        self.flush(now, metrics)
    }

    pub fn flush(&mut self, now: f64, metrics: &mut DiagnosticsRegistry) -> Vec<(u32, Vec<u8>)> {
        let mut delivered = Vec::new();
        let max_wait_s = self.cfg.max_window_ms / 1000.0;
        loop {
            if let Some(entry) = self.reorder_buf.remove(&self.next_rx_seq) {
                metrics.datagrams_delivered += 1;
                metrics.payload_bytes_delivered += entry.payload.len() as u64;
                delivered.push((entry.seq, entry.payload));
                self.next_rx_seq += 1;
                continue;
            }
            let Some((&oldest_seq, oldest_entry)) = self.reorder_buf.iter().next() else {
                break;
            };
            let gap = oldest_seq.saturating_sub(self.next_rx_seq);
            let waited = now - oldest_entry.arrived_at;
            if gap >= self.cfg.max_gap || waited >= max_wait_s {
                metrics.datagrams_dropped_expired += gap as u64;
                metrics.record_loop_trigger("reorder", "window_skip");
                self.next_rx_seq = oldest_seq;
                continue;
            }
            break;
        }
        delivered
    }
}

#[derive(Debug, Clone)]
pub struct StreamInFlight {
    pub seq: u32,
    pub payload: Vec<u8>,
    pub sent_at: f64,
    pub last_tx_at: f64,
    pub path_id: String,
    pub retries: u32,
    pub moved: bool,
}

/// Reliable ordered stream channel using Selective-ACK ARQ + stall-triggered cross-path re-injection.
#[derive(Debug, Clone)]
pub struct StreamBearer {
    pub stream_id: u32,
    pub pinned_path_id: Option<String>,
    pub next_tx_seq: u32,
    pub in_flight: BTreeMap<u32, StreamInFlight>,
    pub next_rx_seq: u32,
    pub rx_ooo: BTreeMap<u32, Vec<u8>>,
    pub failed: bool,
    pub window: u32,
    pub send_base: u32,
    pub acked: u64,
}

impl StreamBearer {
    pub fn new(stream_id: u32, window: u32) -> Self {
        Self {
            stream_id,
            pinned_path_id: None,
            next_tx_seq: 0,
            in_flight: BTreeMap::new(),
            next_rx_seq: 0,
            rx_ooo: BTreeMap::new(),
            failed: false,
            window,
            send_base: 0,
            acked: 0,
        }
    }

    pub fn queue_send(&mut self, payload: Vec<u8>, path_id: String, now: f64) -> u32 {
        let seq = self.next_tx_seq;
        self.next_tx_seq += 1;
        self.in_flight.insert(
            seq,
            StreamInFlight {
                seq,
                payload,
                sent_at: now,
                last_tx_at: now,
                path_id,
                retries: 0,
                moved: false,
            },
        );
        seq
    }

    pub fn on_ack(&mut self, cum_ack: u32, sack_seqs: &[u32]) -> Vec<(String, f64)> {
        self.send_base = self.send_base.max(cum_ack);
        let mut to_remove: Vec<u32> = self
            .in_flight
            .keys()
            .copied()
            .filter(|&s| s < cum_ack)
            .collect();
        for &s in sack_seqs {
            if self.in_flight.contains_key(&s) && !to_remove.contains(&s) {
                to_remove.push(s);
            }
        }
        let mut samples = Vec::new();
        for s in to_remove {
            if let Some(item) = self.in_flight.remove(&s) {
                self.acked += 1;
                if item.retries == 0 {
                    samples.push((item.path_id, item.sent_at));
                }
            }
        }
        samples
    }

    pub fn on_receive(
        &mut self,
        seq: u32,
        payload: Vec<u8>,
        metrics: &mut DiagnosticsRegistry,
    ) -> (Vec<Vec<u8>>, u32, Vec<u32>) {
        if seq >= self.next_rx_seq && seq < self.next_rx_seq.saturating_add(self.window) {
            self.rx_ooo.entry(seq).or_insert(payload);
        }
        let mut delivered = Vec::new();
        while let Some(chunk) = self.rx_ooo.remove(&self.next_rx_seq) {
            metrics.payload_bytes_delivered += chunk.len() as u64;
            delivered.push(chunk);
            self.next_rx_seq += 1;
        }
        let sacks: Vec<u32> = self.rx_ooo.keys().copied().take(16).collect();
        (delivered, self.next_rx_seq, sacks)
    }
}

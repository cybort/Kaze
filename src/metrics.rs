//! Fine-grained observability, JSON snapshots, and Prometheus exposition (Constraint 7).

use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
pub struct PathDiagnostic {
    pub carrier: String,
    pub srtt_ms: f64,
    pub min_rtt_ms: f64,
    pub loss_rate: f64,
    pub avg_burst_len: f64,
    pub max_burst_len: u64,
    pub sent: u64,
    pub acked: u64,
    pub lost: u64,
}

#[derive(Debug, Clone, Default)]
pub struct DiagnosticsRegistry {
    pub peer_delivered: u64,
    pub datagram_efficiency: f64,
    pub payload_bytes_sent: u64,
    pub payload_bytes_delivered: u64,
    pub wire_bytes_sent: u64,
    pub fec_bytes_sent: u64,
    pub harq_bytes_sent: u64,
    pub probe_bytes_sent: u64,
    pub keepalive_bytes_sent: u64,

    pub fec_groups_total: u64,
    pub fec_groups_recovered: u64,
    pub fec_groups_failed: u64,
    pub fec_shortfall_hist: BTreeMap<usize, u64>,

    pub harq_requests_sent: u64,
    pub harq_repairs_sent: u64,
    pub harq_recoveries: u64,

    pub datagrams_delivered: u64,
    pub datagrams_dropped_expired: u64,
    pub stream_retransmits: u64,
    pub stream_stall_reinjects: u64,

    pub paths: BTreeMap<String, PathDiagnostic>,
    pub loop_triggers: BTreeMap<String, u64>,
}

impl DiagnosticsRegistry {
    pub fn record_loop_trigger(&mut self, loop_name: &str, action: &str) {
        let key = format!("{loop_name}:{action}");
        *self.loop_triggers.entry(key).or_insert(0) += 1;
    }

    pub fn record_fec_shortfall(&mut self, shortfall: usize) {
        self.fec_groups_failed += 1;
        *self.fec_shortfall_hist.entry(shortfall).or_insert(0) += 1;
    }

    pub fn wire_amplification_ratio(&self) -> f64 {
        if self.payload_bytes_sent == 0 {
            1.0
        } else {
            self.wire_bytes_sent as f64 / self.payload_bytes_sent as f64
        }
    }

    pub fn effective_delivery_efficiency(&self) -> f64 {
        if self.wire_bytes_sent == 0 {
            0.0
        } else {
            self.peer_delivered as f64 / self.wire_bytes_sent as f64
        }
    }

    pub fn snapshot_json(&self) -> serde_json::Value {
        serde_json::json!({
            "datagram_efficiency": self.datagram_efficiency,
            "payload_bytes_sent": self.payload_bytes_sent,
            "payload_bytes_delivered": self.payload_bytes_delivered,
            "wire_bytes_sent": self.wire_bytes_sent,
            "fec_bytes_sent": self.fec_bytes_sent,
            "harq_bytes_sent": self.harq_bytes_sent,
            "probe_bytes_sent": self.probe_bytes_sent,
            "wire_amplification_ratio": (self.wire_amplification_ratio() * 1000.0).round() / 1000.0,
            "effective_delivery_efficiency": (self.effective_delivery_efficiency() * 1000.0).round() / 1000.0,
            "fec": {
                "groups_total": self.fec_groups_total,
                "groups_recovered": self.fec_groups_recovered,
                "groups_failed": self.fec_groups_failed,
                "shortfall_histogram": self.fec_shortfall_hist,
            },
            "harq": {
                "requests_sent": self.harq_requests_sent,
                "repairs_sent": self.harq_repairs_sent,
                "recoveries": self.harq_recoveries,
            },
            "bearers": {
                "datagrams_delivered": self.datagrams_delivered,
                "datagrams_dropped_expired": self.datagrams_dropped_expired,
                "stream_retransmits": self.stream_retransmits,
                "stream_stall_reinjects": self.stream_stall_reinjects,
            },
            "paths": self.paths,
            "loop_triggers": self.loop_triggers,
        })
    }

    pub fn prometheus_text(&self) -> String {
        let mut lines = Vec::new();
        for (pid, p) in &self.paths {
            let lbl = format!("path=\"{}\",carrier=\"{}\"", pid, p.carrier);
            lines.push(format!("kaze_path_srtt_ms{{{lbl}}} {:.2}", p.srtt_ms));
            lines.push(format!("kaze_path_min_rtt_ms{{{lbl}}} {:.2}", p.min_rtt_ms));
            lines.push(format!("kaze_path_loss_rate{{{lbl}}} {:.4}", p.loss_rate));
            lines.push(format!(
                "kaze_path_avg_burst_len{{{lbl}}} {:.2}",
                p.avg_burst_len
            ));
            lines.push(format!(
                "kaze_path_max_burst_len{{{lbl}}} {}",
                p.max_burst_len
            ));
            lines.push(format!("kaze_path_sent{{{lbl}}} {}", p.sent));
            lines.push(format!("kaze_path_acked{{{lbl}}} {}", p.acked));
            lines.push(format!("kaze_path_lost{{{lbl}}} {}", p.lost));
        }
        for (ev, cnt) in &self.loop_triggers {
            lines.push(format!("kaze_events_total{{event=\"{ev}\"}} {cnt}"));
        }
        for (missing, cnt) in &self.fec_shortfall_hist {
            lines.push(format!(
                "kaze_fec_shortfall_total{{missing=\"{missing}\"}} {cnt}"
            ));
        }
        lines.push(format!(
            "kaze_datagram_efficiency {:.4}",
            self.datagram_efficiency
        ));
        lines.push(format!(
            "kaze_payload_bytes_sent {}",
            self.payload_bytes_sent
        ));
        lines.push(format!(
            "kaze_payload_bytes_delivered {}",
            self.payload_bytes_delivered
        ));
        lines.push(format!("kaze_wire_bytes_sent {}", self.wire_bytes_sent));
        lines.push(format!("kaze_fec_bytes_sent {}", self.fec_bytes_sent));
        lines.push(format!("kaze_harq_bytes_sent {}", self.harq_bytes_sent));
        lines.push(format!("kaze_probe_bytes_sent {}", self.probe_bytes_sent));
        lines.push(format!(
            "kaze_wire_amplification_ratio {:.3}",
            self.wire_amplification_ratio()
        ));
        lines.push(format!(
            "kaze_effective_delivery_efficiency {:.3}",
            self.effective_delivery_efficiency()
        ));
        lines.push(format!("kaze_fec_groups_total {}", self.fec_groups_total));
        lines.push(format!(
            "kaze_fec_groups_recovered {}",
            self.fec_groups_recovered
        ));
        lines.push(format!("kaze_fec_groups_failed {}", self.fec_groups_failed));
        lines.push(format!(
            "kaze_harq_requests_sent {}",
            self.harq_requests_sent
        ));
        lines.push(format!("kaze_harq_repairs_sent {}", self.harq_repairs_sent));
        lines.push(format!("kaze_harq_recoveries {}", self.harq_recoveries));
        lines.push(format!(
            "kaze_bearers_datagrams_delivered {}",
            self.datagrams_delivered
        ));
        lines.push(format!(
            "kaze_bearers_datagrams_dropped_expired {}",
            self.datagrams_dropped_expired
        ));
        lines.push(format!(
            "kaze_bearers_stream_retransmits {}",
            self.stream_retransmits
        ));
        lines.push(format!(
            "kaze_bearers_stream_stall_reinjects {}",
            self.stream_stall_reinjects
        ));
        lines.join("\n") + "\n"
    }
}

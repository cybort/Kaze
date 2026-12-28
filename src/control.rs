//! Control Plane Loops (Constraints 2, 3, 5, 6, 7).

use crate::config::{CarefulResumeConfig, CarrierSwitchConfig, PathConfig, RateControlConfig};
use crate::metrics::{DiagnosticsRegistry, PathDiagnostic};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// Constraint 2: Unified Physical Wire-Rate Budget
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct WireBudget {
    pub max_wire_bw_bps: u64,
    pub floor: u64,
    rate_bps: u64,
    pub burst_bytes: usize,
    tokens_bytes: f64,
    last_refill_t: Option<f64>,
}

impl WireBudget {
    pub fn new(
        rate_bps: u64,
        max_wire_bw_bps: u64,
        burst_bytes: usize,
        min_wire_bw_bps: u64,
    ) -> Self {
        let floor = min_wire_bw_bps.min(max_wire_bw_bps);
        let clamped = rate_bps.clamp(floor, max_wire_bw_bps);
        Self {
            max_wire_bw_bps,
            floor,
            rate_bps: clamped,
            burst_bytes,
            tokens_bytes: burst_bytes as f64,
            last_refill_t: None,
        }
    }

    pub fn rate_bps(&self) -> u64 {
        self.rate_bps
    }

    pub fn set_rate_bps(&mut self, rate_bps: u64) {
        self.rate_bps = rate_bps.clamp(self.floor, self.max_wire_bw_bps);
    }

    fn refill(&mut self, now: f64) {
        let Some(prev) = self.last_refill_t else {
            self.last_refill_t = Some(now);
            return;
        };
        let dt = (now - prev).max(0.0);
        self.last_refill_t = Some(now);
        let refill_bps = self.rate_bps.min(self.max_wire_bw_bps);
        self.tokens_bytes =
            (self.tokens_bytes + (refill_bps as f64 / 8.0) * dt).min(self.burst_bytes as f64);
    }

    pub fn try_consume(&mut self, nbytes: usize, now: f64) -> bool {
        self.refill(now);
        if self.tokens_bytes >= nbytes as f64 {
            self.tokens_bytes -= nbytes as f64;
            true
        } else {
            false
        }
    }

    /// Charge bytes after a packet has already been admitted (e.g. obfuscation expansion).
    /// Tokens may go negative so prepaid reliable frames are never dropped at flush time.
    pub fn consume_or_debt(&mut self, nbytes: usize, now: f64) {
        self.refill(now);
        self.tokens_bytes -= nbytes as f64;
    }

    pub fn tokens_bytes(&self) -> f64 {
        self.tokens_bytes
    }
}

// ---------------------------------------------------------------------------
// Constraint 2: Single Master Rate Controller
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct RateController {
    pub cfg: RateControlConfig,
    pub current_target_bps: u64,
    last_eval_t: f64,
    pub policer_detected: bool,
}

impl RateController {
    pub fn new(cfg: RateControlConfig) -> Self {
        let current = cfg.target_bw_bps.min(cfg.max_wire_bw_bps);
        Self {
            cfg,
            current_target_bps: current,
            last_eval_t: 0.0,
            policer_detected: false,
        }
    }

    pub fn on_policer_signal(
        &mut self,
        budget: &mut WireBudget,
        metrics: &mut DiagnosticsRegistry,
    ) {
        self.policer_detected = true;
        let new_rate = ((self.current_target_bps as f64 * self.cfg.policer_backoff_factor) as u64)
            .max(self.cfg.min_wire_bw_bps);
        self.current_target_bps = new_rate;
        let next = new_rate.min(budget.rate_bps());
        budget.set_rate_bps(next);
        metrics.record_loop_trigger("rate", "policer_backoff");
    }

    pub fn evaluate(
        &mut self,
        now: f64,
        best_path_loss: f64,
        fec_overhead_ratio: f64,
        careful_resume_cap_bps: Option<u64>,
        budget: &mut WireBudget,
        metrics: &mut DiagnosticsRegistry,
    ) -> u64 {
        if !self.cfg.enabled || now - self.last_eval_t < self.cfg.eval_interval_s {
            return budget.rate_bps();
        }
        self.last_eval_t = now;

        let mut desired_wire = if self.policer_detected {
            if best_path_loss < 0.03 {
                self.current_target_bps =
                    ((self.current_target_bps as f64 * 1.10) as u64).min(self.cfg.target_bw_bps);
                self.policer_detected = false;
                metrics.record_loop_trigger("rate", "policer_recovery_probe");
            }
            self.current_target_bps
        } else {
            let eff_loss = best_path_loss.min(self.cfg.max_loss_compensation);
            let brutal_mult = 1.0 / (1.0 - eff_loss).max(0.1);
            let fec_mult = 1.0 + fec_overhead_ratio.max(0.0);
            let combined_mult = brutal_mult
                .max(fec_mult)
                .min(1.0 / (1.0 - self.cfg.max_loss_compensation));
            (self.current_target_bps as f64 * combined_mult) as u64
        };

        if let Some(cap) = careful_resume_cap_bps {
            desired_wire = desired_wire.min(cap);
        }
        desired_wire = desired_wire.clamp(self.cfg.min_wire_bw_bps, self.cfg.max_wire_bw_bps);
        if desired_wire != budget.rate_bps() {
            budget.set_rate_bps(desired_wire);
            metrics.record_loop_trigger("rate", "adjust_pacing");
        }
        desired_wire
    }
}

// ---------------------------------------------------------------------------
// Constraint 3: Per-Path Telemetry & Path Pinning
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct PathState {
    pub probe_loss: f64,
    recent_bytes: [usize; 2],
    period: u64,
    pub trial: crate::trial::Trial,
    pub path_id: String,
    pub carrier_type: String,
    pub srtt_ms: f64,
    pub min_rtt_ms: f64,
    pub rtt_initialized: bool,
    pub loss_rate: f64,
    pub cur_burst: u64,
    pub burst_count: u64,
    pub burst_sum: u64,
    pub max_burst_len: u64,
    pub packets_sent: u64,
    pub packets_acked: u64,
    pub packets_lost: u64,
    pub bytes_sent: u64,
    pub active: bool,
}

impl PathState {
    pub fn new(path_id: String, carrier_type: String) -> Self {
        Self {
            path_id,
            carrier_type,
            probe_loss: 0.0,
            recent_bytes: [0; 2],
            period: 0,
            trial: Default::default(),
            srtt_ms: 50.0,
            min_rtt_ms: 50.0,
            rtt_initialized: false,
            loss_rate: 0.0,
            cur_burst: 0,
            burst_count: 0,
            burst_sum: 0,
            max_burst_len: 0,
            packets_sent: 0,
            packets_acked: 0,
            packets_lost: 0,
            bytes_sent: 0,
            active: true,
        }
    }

    pub fn avg_burst_len(&self) -> f64 {
        if self.burst_count == 0 {
            0.0
        } else {
            self.burst_sum as f64 / self.burst_count as f64
        }
    }

    pub fn record_rtt(&mut self, rtt_ms: f64, alpha: f64) {
        if !self.rtt_initialized {
            self.srtt_ms = rtt_ms;
            self.min_rtt_ms = rtt_ms;
            self.rtt_initialized = true;
        } else {
            self.srtt_ms = (1.0 - alpha) * self.srtt_ms + alpha * rtt_ms;
            self.min_rtt_ms = self.min_rtt_ms.min(rtt_ms);
        }
    }

    pub fn record_outcome(&mut self, delivered: bool, loss_alpha: f64) {
        let sample = if delivered {
            self.packets_acked += 1;
            if self.cur_burst > 0 {
                self.burst_count += 1;
                self.burst_sum += self.cur_burst;
                self.max_burst_len = self.max_burst_len.max(self.cur_burst);
                self.cur_burst = 0;
            }
            0.0
        } else {
            self.packets_lost += 1;
            self.cur_burst += 1;
            self.max_burst_len = self.max_burst_len.max(self.cur_burst);
            1.0
        };
        self.loss_rate = (1.0 - loss_alpha) * self.loss_rate + loss_alpha * sample;
    }

    // Two 100 ms buckets, counted in both directions. Consult only on
    // initial assignment so a long transfer cannot chase its own traffic.
    pub(crate) fn note_stream(&mut self, bytes: usize, now: f64) {
        let t = (now * 10.) as u64;
        if t > self.period {
            self.recent_bytes[1] = if t - self.period == 1 {
                self.recent_bytes[0]
            } else {
                0
            };
            self.recent_bytes[0] = 0;
            self.period = t;
        }
        self.recent_bytes[0] = self.recent_bytes[0].saturating_add(bytes);
    }
    fn load(&self, now: f64) -> usize {
        match ((now * 10.) as u64).saturating_sub(self.period) {
            0 => self.recent_bytes[0].saturating_add(self.recent_bytes[1]),
            1 => self.recent_bytes[0],
            _ => 0,
        }
    }
    pub fn score(&self) -> f64 {
        if self.trial.stale {
            return 1e12;
        }
        self.loss_rate.max(self.probe_loss) * 1e6 + self.srtt_ms + 0.3 * self.avg_burst_len()
    }
}

#[derive(Debug, Clone)]
pub struct PathManager {
    pub cfg: PathConfig,
    pub paths: BTreeMap<String, PathState>,
}

impl PathManager {
    pub fn new(cfg: PathConfig) -> Self {
        Self {
            cfg,
            paths: BTreeMap::new(),
        }
    }

    pub fn register_path(
        &mut self,
        path_id: String,
        carrier_type: String,
        metrics: &mut DiagnosticsRegistry,
    ) {
        let p = PathState::new(path_id.clone(), carrier_type);
        Self::sync_diag(&p, metrics);
        self.paths.insert(path_id, p);
    }

    pub fn sync_diag(p: &PathState, metrics: &mut DiagnosticsRegistry) {
        metrics.paths.insert(
            p.path_id.clone(),
            PathDiagnostic {
                carrier: p.carrier_type.clone(),
                srtt_ms: (p.srtt_ms * 100.0).round() / 100.0,
                min_rtt_ms: (p.min_rtt_ms * 100.0).round() / 100.0,
                loss_rate: (p.loss_rate * 10000.0).round() / 10000.0,
                avg_burst_len: (p.avg_burst_len() * 100.0).round() / 100.0,
                max_burst_len: p.max_burst_len,
                sent: p.packets_sent,
                acked: p.packets_acked,
                lost: p.packets_lost,
            },
        );
    }

    pub fn record_send(&mut self, path_id: &str, nbytes: usize, metrics: &mut DiagnosticsRegistry) {
        if let Some(p) = self.paths.get_mut(path_id) {
            p.packets_sent += 1;
            p.bytes_sent += nbytes as u64;
            Self::sync_diag(p, metrics);
        }
    }

    pub fn record_rtt(&mut self, path_id: &str, rtt_ms: f64, metrics: &mut DiagnosticsRegistry) {
        if let Some(p) = self.paths.get_mut(path_id) {
            p.record_rtt(rtt_ms, self.cfg.srtt_alpha);
            Self::sync_diag(p, metrics);
        }
    }

    pub fn record_outcome(
        &mut self,
        path_id: &str,
        delivered: bool,
        metrics: &mut DiagnosticsRegistry,
    ) {
        if let Some(p) = self.paths.get_mut(path_id) {
            p.record_outcome(delivered, self.cfg.loss_alpha);
            Self::sync_diag(p, metrics);
        }
    }

    pub fn best_path(&self) -> Option<&PathState> {
        self.paths
            .values()
            .filter(|p| p.active)
            .min_by(|a, b| a.score().total_cmp(&b.score()))
    }

    pub(crate) fn new_stream_path(&self, now: f64) -> Option<String> {
        let best = self.best_path()?;
        let busy = best.load(now);
        if busy >= 64 * 1024 {
            if let Some(p) = self
                .paths
                .values()
                .filter(|p| {
                    p.active
                        && !p.trial.stale
                        && p.load(now) < busy / 2
                        && p.loss_rate.max(p.probe_loss)
                            <= best.loss_rate.max(best.probe_loss) + 0.005
                        && p.srtt_ms <= best.srtt_ms + 10.
                })
                .min_by_key(|p| p.load(now))
            {
                return Some(p.path_id.clone());
            }
        }
        Some(best.path_id.clone())
    }
    pub fn select_pinned_path(
        &self,
        current_pinned: Option<&str>,
        metrics: &mut DiagnosticsRegistry,
    ) -> Option<String> {
        let best = self.best_path()?;
        if let Some(cur_id) = current_pinned {
            if let Some(cur) = self.paths.get(cur_id) {
                if cur.active {
                    if best.path_id != cur.path_id
                        && best.score() < cur.score() * (1.0 - self.cfg.pin_switch_margin)
                    {
                        metrics.record_loop_trigger(
                            "path",
                            &format!("pin_switch:{}->{}", cur.path_id, best.path_id),
                        );
                        return Some(best.path_id.clone());
                    }
                    return Some(cur.path_id.clone());
                }
            }
        }
        Some(best.path_id.clone())
    }

    pub fn alternate_path_for_stall(
        &self,
        stalled_path_id: &str,
        metrics: &mut DiagnosticsRegistry,
    ) -> String {
        let alt = self
            .paths
            .values()
            .filter(|p| p.active && p.path_id != stalled_path_id)
            .min_by(|a, b| a.score().total_cmp(&b.score()));
        match alt {
            Some(best_alt) => {
                metrics.record_loop_trigger(
                    "path",
                    &format!("stall_reinject:{}->{}", stalled_path_id, best_alt.path_id),
                );
                best_alt.path_id.clone()
            }
            None => stalled_path_id.to_string(),
        }
    }

    pub fn stall_timeout_s(&self, path_id: &str) -> f64 {
        let Some(p) = self.paths.get(path_id) else {
            return self.cfg.initial_rto_ms / 1000.0;
        };
        if !p.rtt_initialized {
            return self.cfg.initial_rto_ms / 1000.0;
        }
        (p.srtt_ms * self.cfg.stream_stall_rtt_mult).max(self.cfg.stream_stall_min_ms) / 1000.0
    }
}

// ---------------------------------------------------------------------------
// Constraint 6: Careful Resume & Network-Fingerprint Path Memory
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathMemoryEntry {
    pub network_fingerprint: String,
    pub bw_bps: u64,
    pub min_rtt_ms: f64,
    pub fec_tier: usize,
    pub blackhole_ranges: Vec<(usize, usize)>,
    pub preferred_carrier: String,
    pub updated_at: f64,
}

#[derive(Debug, Clone)]
pub struct PathMemoryStore {
    pub ttl_s: f64,
    entries: BTreeMap<String, PathMemoryEntry>,
    filename: Option<PathBuf>,
}

impl PathMemoryStore {
    pub fn new(ttl_s: f64, filename: Option<PathBuf>) -> Self {
        let mut entries = BTreeMap::new();
        if let Some(ref path) = filename {
            if let Ok(text) = std::fs::read_to_string(path) {
                if let Ok(parsed) = serde_json::from_str::<BTreeMap<String, PathMemoryEntry>>(&text)
                {
                    entries = parsed;
                }
            }
        }
        Self {
            ttl_s,
            entries,
            filename,
        }
    }

    pub fn compute_fingerprint(iface: &str, local_ip: &str, gw: &str, nat_ip: &str) -> String {
        let raw = format!("{iface}|{local_ip}|{gw}|{nat_ip}");
        let digest = Sha256::digest(raw.as_bytes());
        hex::encode(digest)[..16].to_string()
    }

    fn persist(&self) {
        if let Some(ref path) = self.filename {
            if let Ok(json) = serde_json::to_string_pretty(&self.entries) {
                let tmp = path.with_extension("tmp");
                if std::fs::write(&tmp, json).is_ok() {
                    let _ = std::fs::rename(&tmp, path);
                }
            }
        }
    }

    pub fn save(&mut self, endpoint: String, entry: PathMemoryEntry) {
        self.entries.insert(endpoint, entry);
        self.persist();
    }

    pub fn load_valid(
        &mut self,
        endpoint: &str,
        current_fingerprint: &str,
        now: f64,
    ) -> Option<PathMemoryEntry> {
        let entry = self.entries.get(endpoint)?;
        if entry.network_fingerprint != current_fingerprint
            || !(0.0..=self.ttl_s).contains(&(now - entry.updated_at))
        {
            self.entries.remove(endpoint);
            self.persist();
            return None;
        }
        Some(entry.clone())
    }
}

#[derive(Debug, Clone)]
pub struct CarefulResumeController {
    pub cfg: CarefulResumeConfig,
    pub state: &'static str,
    remembered_min_rtt_ms: f64,
    cap_bps: Option<u64>,
    rtts_passed: u32,
}

impl CarefulResumeController {
    pub fn new(cfg: CarefulResumeConfig) -> Self {
        Self {
            cfg,
            state: "COLD",
            remembered_min_rtt_ms: 50.0,
            cap_bps: None,
            rtts_passed: 0,
        }
    }

    pub fn start_from_memory(
        &mut self,
        entry: Option<&PathMemoryEntry>,
        metrics: &mut DiagnosticsRegistry,
    ) -> Option<u64> {
        if !self.cfg.enabled || entry.is_none() {
            self.state = "COLD";
            self.cap_bps = None;
            metrics.record_loop_trigger("resume", "cold_or_dirty_cache_probe");
            return None;
        }
        let e = entry.unwrap();
        self.state = "UNVALIDATED";
        self.remembered_min_rtt_ms = e.min_rtt_ms.max(1.0);
        let cap = ((e.bw_bps as f64 * self.cfg.initial_rate_fraction) as u64)
            .min(self.cfg.safe_initial_cap_bps);
        self.cap_bps = Some(cap);
        self.rtts_passed = 0;
        metrics.record_loop_trigger("resume", "unvalidated_start");
        self.cap_bps
    }

    pub fn on_network_changed(&mut self, metrics: &mut DiagnosticsRegistry) -> u64 {
        self.state = "PROBING";
        let cap = self.cfg.safe_initial_cap_bps / 2;
        self.cap_bps = Some(cap);
        self.rtts_passed = 0;
        metrics.record_loop_trigger("resume", "net_change_invalidate");
        cap
    }

    pub fn on_rtt_round(
        &mut self,
        observed_loss: f64,
        observed_rtt_ms: f64,
        metrics: &mut DiagnosticsRegistry,
    ) -> Option<u64> {
        if !self.cfg.enabled {
            return None;
        }
        if self.state != "UNVALIDATED"
            && observed_loss <= self.cfg.abort_loss_threshold
            && self.state != "PROBING"
        {
            return self.cap_bps;
        }
        if observed_loss > self.cfg.abort_loss_threshold
            || (self.state == "UNVALIDATED"
                && observed_rtt_ms > self.remembered_min_rtt_ms * self.cfg.abort_rtt_mult)
        {
            self.state = "PROBING";
            self.rtts_passed = 0;
            self.cap_bps = Some(
                self.cap_bps
                    .unwrap_or(self.cfg.safe_initial_cap_bps)
                    .min(2_000_000),
            );
            metrics.record_loop_trigger("resume", "abort_to_probing");
            return self.cap_bps;
        }
        self.rtts_passed += 1;
        if self.rtts_passed >= self.cfg.validation_rtts {
            self.state = "VALIDATED";
            self.cap_bps = None;
            metrics.record_loop_trigger("resume", "validated_complete");
        }
        self.cap_bps
    }

    pub fn rate_cap_bps(&self) -> Option<u64> {
        self.cap_bps
    }
}

// ---------------------------------------------------------------------------
// Constraint 5: Carrier Switching with Hysteresis & Cooldown
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct CarrierManager {
    pub cfg: CarrierSwitchConfig,
    pub available_carriers: Vec<String>,
    pub active_carrier: String,
    degraded_since: Option<f64>,
    pub last_switch_t: f64,
}

impl CarrierManager {
    pub fn new(cfg: CarrierSwitchConfig, has_raw_privilege: bool) -> Self {
        let mut available = vec!["udp".to_string()];
        if cfg.allow_faketcp && has_raw_privilege {
            available.push("faketcp".to_string());
        }
        available.push("tcp_tls".to_string());
        Self {
            cfg,
            active_carrier: available[0].clone(),
            available_carriers: available,
            degraded_since: None,
            last_switch_t: -1e9,
        }
    }

    pub fn evaluate(
        &mut self,
        now: f64,
        active_loss: f64,
        carrier_blocked: bool,
        metrics: &mut DiagnosticsRegistry,
    ) -> Option<String> {
        if !self.cfg.enabled || self.available_carriers.len() <= 1 {
            return None;
        }
        if now - self.last_switch_t < self.cfg.cooldown_s {
            return None;
        }
        let degraded = carrier_blocked || active_loss >= self.cfg.loss_trigger_threshold;
        if !degraded {
            self.degraded_since = None;
            return None;
        }
        let since = *self.degraded_since.get_or_insert(now);
        if now - since < self.cfg.degrade_hold_s {
            return None;
        }
        let idx = self
            .available_carriers
            .iter()
            .position(|c| c == &self.active_carrier)
            .unwrap_or(0);
        let next = self.available_carriers[(idx + 1) % self.available_carriers.len()].clone();
        self.last_switch_t = now;
        self.degraded_since = None;
        metrics.record_loop_trigger(
            "carrier",
            &format!("switch:{}->{}", self.active_carrier, next),
        );
        Some(next)
    }

    pub fn confirm_switch(&mut self, new_carrier: &str) {
        self.active_carrier = new_carrier.to_string();
    }
}

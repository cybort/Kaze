//! Bottom-up unified MTU budget & coarse-scan/binary-search packet-size blackhole prober (Constraint 4).

use crate::crypto::AEAD_TAG_SIZE;
use crate::wire::{BEARER_HEADER_SIZE, FEC_HEADER_SIZE, SESSION_HEADER_SIZE};
use rand::{rngs::StdRng, Rng, SeedableRng};

/// Safe fallback outer PMTU when consecutive MTU blackholes are detected.
pub const BLACKHOLE_CLAMP_PMTU: usize = 1200;

pub fn carrier_overhead_bytes(carrier_type: &str) -> Result<usize, String> {
    match carrier_type {
        "udp" => Ok(8),
        "quic" => Ok(56),
        "faketcp" => Ok(20),
        "tcp_tls" => Ok(49),
        other => Err(format!("unknown carrier_type: {other}")),
    }
}

#[derive(Debug, Clone)]
pub struct MtuBudget {
    pub carrier_type: String,
    pub outer_pmtu: usize,
    pub ip_header: usize,
    pub carrier_header: usize,
    pub session_header: usize,
    pub aead_tag: usize,
    pub pad_reserve: usize,
    pub fec_header: usize,
    pub bearer_header: usize,
    pub obfs_reserve: usize,
    /// TLS 1.3 record + length-prefix overhead inside a fake-TCP payload.
    pub tls_reserve: usize,
}

impl MtuBudget {
    pub fn compute(
        carrier_type: &str,
        outer_pmtu: usize,
        ip_header: usize,
        pad_reserve: usize,
    ) -> Result<Self, String> {
        let carrier_header = carrier_overhead_bytes(carrier_type)?;
        let budget = Self {
            carrier_type: carrier_type.to_string(),
            outer_pmtu,
            ip_header,
            carrier_header,
            session_header: SESSION_HEADER_SIZE,
            aead_tag: AEAD_TAG_SIZE,
            pad_reserve,
            // +4B datagram tx_seq + 2B length prefix (exact match with Kaze v2)
            fec_header: FEC_HEADER_SIZE + 6,
            bearer_header: BEARER_HEADER_SIZE,
            obfs_reserve: 0,
            tls_reserve: 0,
        };
        budget.finish(outer_pmtu)
    }

    pub fn compute_with_obfs(
        carrier_type: &str,
        outer_pmtu: usize,
        ip_header: usize,
        pad_reserve: usize,
        obfs_reserve: usize,
    ) -> Result<Self, String> {
        let carrier_header = carrier_overhead_bytes(carrier_type)?;
        let budget = Self {
            carrier_type: carrier_type.to_string(),
            outer_pmtu,
            ip_header,
            carrier_header,
            session_header: SESSION_HEADER_SIZE,
            aead_tag: AEAD_TAG_SIZE,
            pad_reserve,
            fec_header: FEC_HEADER_SIZE + 6,
            bearer_header: BEARER_HEADER_SIZE,
            obfs_reserve,
            tls_reserve: 0,
        };
        budget.finish(outer_pmtu)
    }

    pub fn with_tls_reserve(mut self, tls_reserve: usize) -> Result<Self, String> {
        self.tls_reserve = tls_reserve;
        let outer = self.outer_pmtu;
        self.finish(outer)
    }

    fn finish(self, outer_pmtu: usize) -> Result<Self, String> {
        let min_inner = if self.obfs_reserve > 0 { 64 } else { 256 };
        if self.max_inner_payload_bytes() < min_inner {
            return Err(format!(
                "outer_pmtu={outer_pmtu} leaves insufficient inner payload ({}B)",
                self.max_inner_payload_bytes()
            ));
        }
        Ok(self)
    }

    pub fn max_outer_datagram(&self) -> usize {
        self.outer_pmtu
            .saturating_sub(self.ip_header + self.carrier_header)
            .saturating_sub(self.obfs_reserve)
            .saturating_sub(self.tls_reserve)
    }

    pub fn max_fec_symbol_bytes(&self) -> usize {
        self.max_outer_datagram().saturating_sub(
            self.session_header + self.aead_tag + self.pad_reserve + self.fec_header,
        )
    }

    pub fn max_inner_payload_bytes(&self) -> usize {
        self.max_fec_symbol_bytes()
            .saturating_sub(self.bearer_header)
    }

    pub fn wire_size_for_inner(&self, inner_len: usize, pad_len: usize) -> usize {
        self.ip_header
            + self.carrier_header
            + self.session_header
            + self.aead_tag
            + self.fec_header
            + self.bearer_header
            + inner_len
            + pad_len
            + self.tls_reserve
    }

    fn min_inner_payload_bytes(&self) -> usize {
        if self.obfs_reserve > 0 {
            64
        } else {
            256
        }
    }

    fn can_fit_pmtu(&self, candidate_pmtu: usize) -> bool {
        let mut probe = self.clone();
        probe.outer_pmtu = candidate_pmtu;
        probe.max_inner_payload_bytes() >= self.min_inner_payload_bytes()
    }

    /// Outer IP packet size implied by a passively learned peer TCP MSS.
    pub fn pmtu_for_peer_mss(&self, peer_mss: u16) -> usize {
        (peer_mss as usize)
            .saturating_add(self.ip_header)
            .saturating_add(self.carrier_header)
    }

    /// Tighten `outer_pmtu` using a passively learned peer TCP MSS.
    pub fn apply_peer_mss(&mut self, peer_mss: u16) -> bool {
        let candidate = self.pmtu_for_peer_mss(peer_mss);
        if candidate < self.outer_pmtu && self.can_fit_pmtu(candidate) {
            self.outer_pmtu = candidate;
            true
        } else {
            false
        }
    }

    /// Clamp `outer_pmtu` after repeated MTU blackholes, down to 1200B or a smaller peer MSS.
    pub fn clamp_for_blackhole(&mut self, peer_mss: Option<u16>) -> bool {
        let target = match peer_mss {
            Some(mss) => BLACKHOLE_CLAMP_PMTU.min(self.pmtu_for_peer_mss(mss)),
            None => BLACKHOLE_CLAMP_PMTU,
        };
        if target < self.outer_pmtu && self.can_fit_pmtu(target) {
            self.outer_pmtu = target;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PadOrSplit {
    Pass,
    Pad(usize),
    Split(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbePhase {
    Scan,
    Left,
    Right,
}

pub struct SizeBlackholeProber {
    pub enabled: bool,
    pub max_probes_per_min: usize,
    pub jitter_ratio: f64,
    rng: StdRng,
    probe_timestamps: Vec<f64>,
    pub blackhole_ranges: Vec<(usize, usize)>,
    phase: ProbePhase,
    cursor: usize,
    misses: usize,
    target: Option<usize>,
    limit: usize,
    anchor: usize,
    low: usize,
    high: usize,
    left: usize,
}

impl SizeBlackholeProber {
    pub fn new(
        enabled: bool,
        max_probes_per_min: usize,
        jitter_ratio: f64,
        seed: Option<u64>,
    ) -> Self {
        let rng = match seed {
            Some(s) => StdRng::seed_from_u64(s),
            None => StdRng::from_entropy(),
        };
        Self {
            enabled,
            max_probes_per_min,
            jitter_ratio,
            rng,
            probe_timestamps: Vec::new(),
            blackhole_ranges: Vec::new(),
            phase: ProbePhase::Scan,
            cursor: 0,
            misses: 0,
            target: None,
            limit: 1450,
            anchor: 0,
            low: 128,
            high: 1450,
            left: 128,
        }
    }

    pub fn reset(&mut self) {
        self.phase = ProbePhase::Scan;
        self.cursor = 0;
        self.misses = 0;
        self.target = None;
    }

    pub fn can_send_probe(&mut self, now: f64) -> bool {
        if !self.enabled {
            return false;
        }
        self.probe_timestamps.retain(|&t| now - t < 60.0);
        self.probe_timestamps.len() < self.max_probes_per_min
    }

    pub fn next_probe_size(&mut self, budget: &MtuBudget, now: f64) -> Option<usize> {
        if !self.can_send_probe(now) {
            return None;
        }
        self.probe_timestamps.push(now);
        self.limit = budget.outer_pmtu;
        if self.target.is_none() {
            match self.phase {
                ProbePhase::Scan => {
                    let mut grid = Vec::new();
                    let mut s = 256;
                    while s < self.limit {
                        grid.push(s);
                        s += 128;
                    }
                    if grid.is_empty() {
                        grid.push(self.limit);
                    }
                    self.target = Some(grid[self.cursor % grid.len()]);
                    self.cursor += 1;
                }
                ProbePhase::Left | ProbePhase::Right => {
                    self.target = Some((self.low + self.high) / 2);
                }
            }
        }
        let tgt = self.target.unwrap();
        let jitter = ((8.0 * self.jitter_ratio) as isize).min(2);
        let delta: isize = if jitter > 0 {
            self.rng.gen_range(-jitter..=jitter)
        } else {
            0
        };
        let sz = (tgt as isize + delta).clamp(128, self.limit as isize) as usize;
        Some(sz)
    }

    pub fn record_probe_outcome(&mut self, _ip_size: usize, delivered: bool) {
        let Some(n) = self.target else { return };
        if !delivered {
            self.misses += 1;
            let threshold = if self.phase == ProbePhase::Scan { 6 } else { 3 };
            if self.misses < threshold {
                return;
            }
        }
        self.target = None;
        self.misses = 0;
        if self.phase == ProbePhase::Scan {
            if delivered {
                return;
            }
            self.anchor = n;
            self.phase = ProbePhase::Left;
            self.low = 128;
            self.high = n;
            return;
        }
        if delivered == (self.phase == ProbePhase::Left) {
            self.low = n;
        } else {
            self.high = n;
        }
        if self.high.saturating_sub(self.low) > 8 {
            return;
        }
        if self.phase == ProbePhase::Left {
            self.left = self.low;
            self.low = self.anchor;
            self.high = self.limit + 1;
            self.phase = ProbePhase::Right;
        } else {
            self.add_blackhole_range(self.left.saturating_sub(2), self.limit.min(self.high + 2));
            self.phase = ProbePhase::Scan;
        }
    }

    pub fn add_blackhole_range(&mut self, lo: usize, hi: usize) {
        self.blackhole_ranges.push((lo, hi));
        self.blackhole_ranges.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (a, b) in self.blackhole_ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                if a <= last.1 + 1 {
                    last.1 = last.1.max(b);
                    continue;
                }
            }
            merged.push((a, b));
        }
        self.blackhole_ranges = merged;
    }

    pub fn is_blackholed(&self, ip_size: usize) -> bool {
        self.blackhole_ranges
            .iter()
            .any(|&(lo, hi)| lo <= ip_size && ip_size <= hi)
    }

    pub fn advise_padding_or_split(&self, inner_len: usize, budget: &MtuBudget) -> PadOrSplit {
        if inner_len > budget.max_inner_payload_bytes() {
            return PadOrSplit::Split(budget.max_inner_payload_bytes());
        }
        let wire_size = budget.wire_size_for_inner(inner_len, 0);
        if !self.is_blackholed(wire_size) {
            return PadOrSplit::Pass;
        }
        for &(lo, hi) in &self.blackhole_ranges {
            if lo <= wire_size && wire_size <= hi {
                let candidate_wire = hi + 1;
                let needed_pad = candidate_wire.saturating_sub(wire_size);
                if candidate_wire <= budget.outer_pmtu
                    && needed_pad <= budget.pad_reserve
                    && !self.is_blackholed(candidate_wire)
                {
                    return PadOrSplit::Pad(needed_pad);
                }
                let safe_wire = lo.saturating_sub(16).max(160);
                let overhead = wire_size - inner_len;
                let chunk_len = safe_wire
                    .saturating_sub(overhead)
                    .min(inner_len / 2)
                    .max(64);
                return PadOrSplit::Split(chunk_len);
            }
        }
        PadOrSplit::Pass
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_peer_mss_tightens_outer_pmtu_without_widening() {
        let mut b = MtuBudget::compute("faketcp", 1450, 20, 64).unwrap();
        assert!(!b.apply_peer_mss(1460));
        assert_eq!(b.outer_pmtu, 1450);
        assert!(b.apply_peer_mss(1300));
        assert_eq!(b.outer_pmtu, 1340);
        assert!(!b.apply_peer_mss(1400));
        assert_eq!(b.outer_pmtu, 1340);
    }

    #[test]
    fn faketcp_tls_camouflage_reserves_record_overhead() {
        let plain = MtuBudget::compute("faketcp", 1450, 20, 16).unwrap();
        let reserve = crate::tls13::CAMOUFLAGE_TLS_RESERVE;
        let tls = plain.clone().with_tls_reserve(reserve).unwrap();
        assert_eq!(plain.carrier_header, 20);
        assert_eq!(tls.tls_reserve, reserve);
        assert_eq!(
            plain.max_inner_payload_bytes() - tls.max_inner_payload_bytes(),
            reserve
        );
        assert_eq!(
            tls.wire_size_for_inner(100, 0) - plain.wire_size_for_inner(100, 0),
            reserve
        );
        // Peer MSS still maps through the TCP header, not the inner TLS reserve.
        assert_eq!(tls.pmtu_for_peer_mss(1300), 1340);
    }

    #[test]
    fn blackhole_clamp_respects_1200_and_smaller_peer_mss() {
        let mut b = MtuBudget::compute("faketcp", 1450, 20, 64).unwrap();
        assert!(b.clamp_for_blackhole(None));
        assert_eq!(b.outer_pmtu, BLACKHOLE_CLAMP_PMTU);
        assert!(!b.clamp_for_blackhole(Some(1400)));
        assert_eq!(b.outer_pmtu, BLACKHOLE_CLAMP_PMTU);
        assert!(b.clamp_for_blackhole(Some(1100)));
        assert_eq!(b.outer_pmtu, 1140);
    }
}

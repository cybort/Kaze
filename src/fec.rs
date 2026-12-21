//! Systematic GF(256) Cauchy Reed-Solomon FEC + 1-shot HARQ + Delivery-Verified Adaptive Controller.
//! 100% mathematically identical to cybort/Kaze v2 (primitive polynomial 0x11D, Cauchy 1/(x_i ^ y_j)).

use crate::config::FecHarqConfig;
use crate::metrics::DiagnosticsRegistry;
use std::collections::BTreeMap;
use std::sync::OnceLock;

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
    mul: [[u8; 256]; 256],
}

fn gf() -> &'static GfTables {
    static TABLES: OnceLock<GfTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255usize {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if (x & 0x100) != 0 {
                x ^= 0x11D;
            }
        }
        for i in 255..512usize {
            exp[i] = exp[i - 255];
        }
        let mut mul = [[0u8; 256]; 256];
        for a in 1..256usize {
            let la = log[a] as usize;
            for b in 1..256usize {
                mul[a][b] = exp[la + log[b] as usize];
            }
        }
        GfTables { exp, log, mul }
    })
}

#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    gf().mul[a as usize][b as usize]
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    assert!(a != 0, "GF(256) inverse of 0");
    let t = gf();
    t.exp[255 - t.log[a as usize] as usize]
}

#[inline]
fn gf_mul_add_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
        return;
    }
    let row = &gf().mul[coeff as usize];
    crate::vector::apply(dst, src, row);
}
#[cfg(test)]
pub(crate) fn test_table(c: u8) -> &'static [u8; 256] {
    &gf().mul[c as usize]
}
fn cauchy_row(parity_row_idx: usize, k: usize) -> Vec<u8> {
    let x_i = (k + parity_row_idx) as u8;
    (0..k).map(|y_j| gf_inv(x_i ^ (y_j as u8))).collect()
}

fn invert_matrix(mat: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, &'static str> {
    let n = mat.len();
    let mut aug: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            let mut row = Vec::with_capacity(2 * n);
            row.extend_from_slice(&mat[i]);
            for j in 0..n {
                row.push(if i == j { 1 } else { 0 });
            }
            row
        })
        .collect();

    for col in 0..n {
        let pivot = (col..n)
            .find(|&r| aug[r][col] != 0)
            .ok_or("singular GF(256) matrix")?;
        if pivot != col {
            aug.swap(col, pivot);
        }
        let inv_p = gf_inv(aug[col][col]);
        for c in 0..(2 * n) {
            aug[col][c] = gf_mul(aug[col][c], inv_p);
        }
        let pivot_row = aug[col].clone();
        for r in 0..n {
            if r != col && aug[r][col] != 0 {
                let factor = aug[r][col];
                for c in 0..(2 * n) {
                    aug[r][c] ^= gf_mul(factor, pivot_row[c]);
                }
            }
        }
    }
    Ok(aug.into_iter().map(|r| r[n..].to_vec()).collect())
}

pub struct ReedSolomonCodec;

impl ReedSolomonCodec {
    pub fn encode_parity(
        data_shards: &[Vec<u8>],
        parity_indices: &[usize],
    ) -> BTreeMap<usize, Vec<u8>> {
        let k = data_shards.len();
        let mut out = BTreeMap::new();
        if k == 0 || parity_indices.is_empty() {
            return out;
        }
        let shard_len = data_shards.iter().map(|s| s.len()).max().unwrap_or(0);
        for &p_idx in parity_indices {
            let row = cauchy_row(p_idx, k);
            let mut acc = vec![0u8; shard_len];
            for (j, &coeff) in row.iter().enumerate() {
                gf_mul_add_slice(&mut acc[..data_shards[j].len()], &data_shards[j], coeff);
            }
            out.insert(p_idx, acc);
        }
        out
    }

    pub fn decode(k: usize, received_shards: &BTreeMap<usize, Vec<u8>>) -> Option<Vec<Vec<u8>>> {
        if received_shards.len() < k {
            return None;
        }
        if (0..k).all(|i| received_shards.contains_key(&i)) {
            return Some((0..k).map(|i| received_shards[&i].clone()).collect());
        }
        // Subtract the known sources, then solve only for erasures.
        if k > 256 || received_shards.keys().any(|&i| i >= 256) {
            return None;
        }
        let missing: Vec<_> = (0..k)
            .filter(|i| !received_shards.contains_key(i))
            .collect();
        let width = received_shards.values().map(Vec::len).max()?;
        let mut rows = Vec::new();
        let mut residuals = Vec::new();
        for (&idx, parity) in received_shards.range(k..).take(missing.len()) {
            let row = cauchy_row(idx - k, k);
            let mut residual = parity.clone();
            residual.resize(width, 0);
            for (&j, known) in received_shards.range(..k) {
                gf_mul_add_slice(&mut residual, known, row[j]);
            }
            rows.push(missing.iter().map(|&m| row[m]).collect());
            residuals.push(residual);
        }
        let inverse = invert_matrix(&rows).ok()?;
        let mut recovered: Vec<_> = (0..k)
            .map(|i| received_shards.get(&i).cloned().unwrap_or_default())
            .collect();
        for (&idx, coeffs) in missing.iter().zip(inverse) {
            recovered[idx].resize(width, 0);
            for (c, data) in coeffs.into_iter().zip(&residuals) {
                gf_mul_add_slice(&mut recovered[idx], data, c);
            }
        }
        Some(recovered)
    }
}

#[derive(Debug, Clone)]
pub struct FecGroupBuffer {
    pub group_id: u32,
    pub k: usize,
    pub m: usize,
    pub created_at: f64,
    pub shards: BTreeMap<usize, Vec<u8>>,
    pub recovered: bool,
    pub harq_requested: bool,
    pub closed: bool,
}

impl FecGroupBuffer {
    pub fn new(group_id: u32, k: usize, m: usize, created_at: f64) -> Self {
        Self {
            group_id,
            k,
            m,
            created_at,
            shards: BTreeMap::new(),
            recovered: false,
            harq_requested: false,
            closed: false,
        }
    }

    pub fn missing_for_decode(&self) -> usize {
        self.k.saturating_sub(self.shards.len())
    }
}

#[derive(Debug, Clone)]
pub struct FecAdaptiveController {
    pub cfg: FecHarqConfig,
    pub tier_idx: usize,
    pub verifying: bool,
    pub cool_until: f64,
    prev_tier_idx: usize,
    baseline_delivery: f64,
    pub verify_start_t: f64,
    last_eval_t: f64,
    pub last_loss_cause: &'static str,
}

impl FecAdaptiveController {
    pub fn new(cfg: FecHarqConfig) -> Self {
        let initial = cfg.initial_tier.min(cfg.tiers.len().saturating_sub(1));
        Self {
            cfg,
            tier_idx: initial,
            verifying: false,
            cool_until: 0.0,
            prev_tier_idx: initial,
            baseline_delivery: 0.0,
            verify_start_t: 0.0,
            last_eval_t: 0.0,
            last_loss_cause: "NONE",
        }
    }

    pub fn current_km(&self) -> (usize, usize) {
        if !self.cfg.enabled {
            (10, 0)
        } else {
            self.cfg.tiers[self.tier_idx]
        }
    }

    pub fn evaluate(
        &mut self,
        now: f64,
        path_loss_rate: f64,
        avg_burst_len: f64,
        effective_delivery: f64,
        metrics: &mut DiagnosticsRegistry,
    ) -> ((usize, usize), bool) {
        if !self.cfg.enabled {
            return ((10, 0), false);
        }

        if self.verifying {
            if now - self.verify_start_t < self.cfg.verify_window_s {
                return (self.current_km(), false);
            }
            self.verifying = false;
            self.last_eval_t = now;
            if self.baseline_delivery > 0.0
                && effective_delivery < self.baseline_delivery * self.cfg.min_delivery_gain_ratio
            {
                self.cool_until = now + self.cfg.cooldown_s;
                self.tier_idx = self.prev_tier_idx;
                self.last_loss_cause = "POLICER_CONGESTION";
                metrics.record_loop_trigger("fec", "rollback_policer");
                return (self.current_km(), true);
            } else {
                self.last_loss_cause = "RANDOM";
                metrics.record_loop_trigger("fec", "step_up_confirmed");
                return (self.current_km(), false);
            }
        }

        if now - self.last_eval_t < self.cfg.eval_interval_s {
            return (self.current_km(), false);
        }
        self.last_eval_t = now;

        let target_tier = self.select_target_tier(path_loss_rate, avg_burst_len);
        if target_tier > self.tier_idx && now >= self.cool_until {
            self.prev_tier_idx = self.tier_idx;
            self.tier_idx = (self.tier_idx + 1).min(self.cfg.tiers.len() - 1);
            self.baseline_delivery = effective_delivery;
            self.verify_start_t = now;
            self.verifying = true;
            metrics.record_loop_trigger("fec", &format!("step_up_to_t{}", self.tier_idx));
        } else if target_tier < self.tier_idx {
            self.tier_idx = self.tier_idx.saturating_sub(1);
            metrics.record_loop_trigger("fec", &format!("step_down_to_t{}", self.tier_idx));
        }
        (self.current_km(), false)
    }

    fn select_target_tier(&self, loss: f64, avg_burst: f64) -> usize {
        let effective_loss = loss * (1.0 + 0.15 * (avg_burst - 1.0).max(0.0));
        if effective_loss < 0.015 {
            0
        } else if effective_loss < 0.06 {
            1
        } else if effective_loss < 0.14 {
            2
        } else if effective_loss < 0.24 {
            3
        } else {
            4.min(self.cfg.tiers.len() - 1)
        }
    }
}

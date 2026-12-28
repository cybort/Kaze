//! Configuration and explicit defaults for all 5 Kaze v2 adaptive control loops.

#[derive(Debug, Clone)]
pub struct ReorderConfig {
    pub enabled: bool,
    pub max_window_ms: f64,
    pub max_gap: u32,
}

impl Default for ReorderConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_window_ms: 25.0,
            max_gap: 16,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FecHarqConfig {
    pub stripe_size: usize,
    pub enabled: bool,
    pub harq_enabled: bool,
    pub tiers: Vec<(usize, usize)>,
    pub initial_tier: usize,
    pub eval_interval_s: f64,
    pub verify_window_s: f64,
    pub min_delivery_gain_ratio: f64,
    pub harq_max_extra_shards: usize,
    pub fec_tail_flush_ms: f64,
    pub min_sample_bytes: u64,
    pub cooldown_s: f64,
    pub harq_max_ratio: f64,
    pub harq_timeout_ms: f64,
}

impl Default for FecHarqConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            harq_enabled: true,
            stripe_size: 128,
            tiers: vec![(10, 0), (10, 2), (10, 4), (8, 5), (6, 6)],
            initial_tier: 0,
            eval_interval_s: 2.0,
            verify_window_s: 2.5,
            min_delivery_gain_ratio: 1.02,
            harq_max_extra_shards: 2,
            fec_tail_flush_ms: 4.0,
            min_sample_bytes: 8192,
            cooldown_s: 30.0,
            harq_max_ratio: 0.25,
            harq_timeout_ms: 60.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RateControlConfig {
    pub enabled: bool,
    pub target_bw_bps: u64,
    pub max_wire_bw_bps: u64,
    pub min_wire_bw_bps: u64,
    pub max_loss_compensation: f64,
    pub eval_interval_s: f64,
    pub policer_backoff_factor: f64,
    pub burst_bytes: usize,
}

impl Default for RateControlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            target_bw_bps: 20_000_000,
            max_wire_bw_bps: 30_000_000,
            min_wire_bw_bps: 500_000,
            max_loss_compensation: 0.35,
            eval_interval_s: 1.5,
            policer_backoff_factor: 0.75,
            burst_bytes: 65_536,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PathConfig {
    pub enabled: bool,
    pub eval_interval_s: f64,
    pub srtt_alpha: f64,
    pub loss_alpha: f64,
    pub initial_rto_ms: f64,
    pub max_inflight: u32,
    pub max_retries: u32,
    pub stream_stall_min_ms: f64,
    pub stream_stall_rtt_mult: f64,
    pub pin_switch_margin: f64,
}

impl Default for PathConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            eval_interval_s: 2.0,
            srtt_alpha: 0.2,
            loss_alpha: 0.25,
            initial_rto_ms: 500.0,
            max_inflight: 256,
            max_retries: 7,
            stream_stall_min_ms: 80.0,
            stream_stall_rtt_mult: 1.5,
            pin_switch_margin: 0.15,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CarrierSwitchConfig {
    pub enabled: bool,
    pub eval_interval_s: f64,
    pub degrade_hold_s: f64,
    pub cooldown_s: f64,
    pub loss_trigger_threshold: f64,
    pub drain_ms: f64,
    pub allow_faketcp: bool,
}

impl Default for CarrierSwitchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            eval_interval_s: 10.0,
            degrade_hold_s: 12.0,
            cooldown_s: 30.0,
            loss_trigger_threshold: 0.30,
            drain_ms: 200.0,
            allow_faketcp: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MtuProbeConfig {
    pub outer_pmtu: usize,
    pub ip_header_bytes: usize,
    pub pad_reserve_bytes: usize,
    pub size_probe_enabled: bool,
    pub size_probe_interval_s: f64,
    pub size_probe_max_per_min: usize,
    pub size_probe_jitter_ratio: f64,
    /// Extra bytes reserved on the outer datagram for UDP obfuscation expansion.
    pub obfs_reserve_bytes: usize,
    /// When true, fake-TCP MTU accounting includes TLS 1.3 record camouflage.
    pub faketcp_tls_camouflage: bool,
}

impl Default for MtuProbeConfig {
    fn default() -> Self {
        Self {
            outer_pmtu: 1450,
            ip_header_bytes: 20,
            pad_reserve_bytes: 16,
            obfs_reserve_bytes: 0,
            faketcp_tls_camouflage: false,
            size_probe_enabled: true,
            size_probe_interval_s: 0.5,
            size_probe_max_per_min: 120,
            size_probe_jitter_ratio: 0.25,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CarefulResumeConfig {
    pub enabled: bool,
    pub memory_ttl_s: f64,
    pub initial_rate_fraction: f64,
    pub safe_initial_cap_bps: u64,
    pub validation_rtts: u32,
    pub abort_loss_threshold: f64,
    pub abort_rtt_mult: f64,
}

impl Default for CarefulResumeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            memory_ttl_s: 300.0,
            initial_rate_fraction: 0.50,
            safe_initial_cap_bps: 10_000_000,
            validation_rtts: 3,
            abort_loss_threshold: 0.05,
            abort_rtt_mult: 1.50,
        }
    }
}

#[derive(Debug, Clone)]
pub struct KazeConfig {
    pub psk: Vec<u8>,
    pub keepalive_s: f64,
    pub idle_timeout_s: f64,
    pub delivery_limit: usize,
    pub reorder: ReorderConfig,
    pub fec: FecHarqConfig,
    pub rate: RateControlConfig,
    pub path: PathConfig,
    pub carrier: CarrierSwitchConfig,
    pub mtu: MtuProbeConfig,
    pub resume: CarefulResumeConfig,
}

impl KazeConfig {
    pub fn new(psk: Vec<u8>) -> Result<Self, String> {
        if psk.len() < 32 || psk.starts_with(b"kaze-default-psk") {
            return Err("PSK must be at least 32 non-default bytes".into());
        }
        Ok(Self {
            psk,
            keepalive_s: 5.0,
            idle_timeout_s: 45.0,
            delivery_limit: 4096,
            reorder: ReorderConfig::default(),
            fec: FecHarqConfig::default(),
            rate: RateControlConfig::default(),
            path: PathConfig::default(),
            carrier: CarrierSwitchConfig::default(),
            mtu: MtuProbeConfig::default(),
            resume: CarefulResumeConfig::default(),
        })
    }
}

//! Kaze v2 Sans-I/O Session Engine.
//!
//! Emits outbound wire frames into `outbox: VecDeque<(String, Vec<u8>)>` so the async
//! Tokio runtime can drive UDP, TLS 1.3, FakeTCP sidecar, TUN, and SOCKS5 without lock contention.

use crate::bearers::{DatagramBearer, StreamBearer};
use crate::config::KazeConfig;
use crate::control::{
    CarefulResumeController, CarrierManager, PathManager, PathMemoryEntry, PathMemoryStore,
    RateController, WireBudget,
};
use crate::crypto::{
    constant_time_eq, derive_session_keys, generate_ephemeral_keypair, hmac_sha256, ReplayWindow,
    SessionCipher,
};
use crate::fec::{FecAdaptiveController, FecGroupBuffer, ReedSolomonCodec};
use crate::metrics::DiagnosticsRegistry;
use crate::mtu::{carrier_overhead_bytes, MtuBudget, PadOrSplit, SizeBlackholeProber};
use crate::wire::{
    cap, BearerHeader, FecHeader, MsgType, SessionHeader, BEARER_HEADER_SIZE, FEC_HEADER_SIZE,
    SESSION_HEADER_SIZE,
};
use rand::RngCore;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use x25519_dalek::StaticSecret;

#[derive(Debug, Clone)]
pub struct CarrierInfo {
    pub path_id: String,
    pub carrier_type: String,
    pub writable: bool,
    pub ip_header_bytes: usize,
}

#[derive(Debug, Clone)]
struct PathObs {
    committed: u32,
    pending: BTreeMap<u32, f64>,
    received: u32,
    last: f64,
    maximum: u32,
    bursts: u32,
    gaps: u32,
    dirty: bool,
}

impl PathObs {
    // Only publish a contiguous, finalised prefix. Late packets never
    // subtract from an already reported loss counter.
    fn observe(&mut self, n: u32, now: f64, wait: f64) {
        if n <= self.committed {
            return;
        }
        if n == self.committed + 1 {
            self.committed = n;
            self.received += 1;
            self.dirty = true;
        } else {
            self.pending.entry(n).or_insert(now);
        }
        self.advance(now, wait);
    }
    fn advance(&mut self, now: f64, wait: f64) {
        while let Some((&first, &at)) = self.pending.first_key_value() {
            let gap = first - self.committed - 1;
            if gap > 0 {
                let high = *self.pending.last_key_value().unwrap().0;
                if high - self.committed <= 256 && now - at < wait {
                    break;
                }
                self.bursts += 1;
                self.gaps += gap;
                self.maximum = self.maximum.max(gap);
            }
            self.pending.pop_first();
            self.committed = first;
            self.received += 1;
            self.dirty = true;
        }
    }

    fn new() -> Self {
        Self {
            committed: 0,
            pending: BTreeMap::new(),
            received: 0,
            last: 0.0,
            maximum: 0,
            bursts: 0,
            gaps: 0,
            dirty: false,
        }
    }
}

struct PendingMigration {
    path_id: String,
    priv_key: StaticSecret,
    offer_body: Vec<u8>, // 48B: pub(32) + nonce(16)
    last_sent: f64,
}

struct CandidateMigration {
    path_id: String,
    offer_body: Vec<u8>,
    reply_body: Vec<u8>, // 96B
    cipher: SessionCipher,
    proof: [u8; 32],
    created_at: f64,
}

struct DrainingState {
    cipher: SessionCipher,
    window: ReplayWindow,
    expires_at: f64,
    paths: HashSet<String>,
}

struct BindingState {
    path_id: String,
    proof: [u8; 32],
    last_sent: f64,
}

fn counts_as_user_activity(msg_type: MsgType, category: &str) -> bool {
    if matches!(category, "keepalive" | "probe") {
        return false;
    }
    !matches!(
        msg_type,
        MsgType::Keepalive
            | MsgType::Trial
            | MsgType::TrialAck
            | MsgType::SizeProbe
            | MsgType::SizeProbeAck
    )
}

pub struct KazeSession {
    pub(crate) stripes: crate::stripe::Stripes,
    pub is_client: bool,
    pub cfg: KazeConfig,
    pub session_id: u64,
    pub local_caps: u32,
    pub negotiated_caps: u32,
    pub epoch: u32,
    pub handshake_complete: bool,
    pub timed_out: bool,

    priv_key: StaticSecret,
    pub local_pub: [u8; 32],
    pub cipher: Option<SessionCipher>,
    window: ReplayWindow,
    tx_pkt_num: u64,

    // Handshake & key rotation state
    hello: Option<Vec<u8>>,
    pub response: Option<Vec<u8>>,
    pending_mig: Option<PendingMigration>,
    candidate_mig: Option<CandidateMigration>,
    draining: Option<DrainingState>,
    binding: Option<BindingState>,
    last_response: f64,

    // Timers
    pub last_rx: f64,
    pub last_tx: f64,
    /// Last non-keepalive receive, used by idle 5-tuple rotation.
    pub last_user_rx: f64,
    /// Last non-keepalive transmit, used by idle 5-tuple rotation.
    pub last_user_tx: f64,
    last_ping: f64,
    last_round: f64,

    // Observability & control loops
    pub metrics: DiagnosticsRegistry,
    pub carriers: BTreeMap<String, CarrierInfo>,
    pub path_mgr: PathManager,
    pub carrier_mgr: CarrierManager,
    pub wire_budget: WireBudget,
    pub rate_ctrl: RateController,
    pub fec_ctrl: FecAdaptiveController,
    pub resume_ctrl: CarefulResumeController,
    pub memory_store: PathMemoryStore,
    pub mtu_budget: MtuBudget,
    /// Established fake-TCP option bytes (Linux/macOS timestamps are 12).
    pub faketcp_tcp_options_len: usize,
    pub prober: SizeBlackholeProber,
    pub peer_mss: Option<u16>,
    consecutive_blackholes: usize,

    // Bearers
    pub datagram_bearer: DatagramBearer,
    pub streams: BTreeMap<u32, StreamBearer>,
    pending_acks: BTreeMap<u32, (Vec<u8>, String)>,

    // FEC / HARQ state
    next_fec_group_id: u32,
    tx_fec_pending: Vec<Vec<u8>>,
    tx_fec_history: BTreeMap<u32, (usize, usize, Vec<Vec<u8>>)>,
    rx_fec_groups: BTreeMap<u32, FecGroupBuffer>,
    last_fec_t: f64,
    fec_pid: Option<String>,
    closed_groups: ReplayWindow,
    seen_datagrams: ReplayWindow,
    rx_frags: HashMap<(u32, u32), BTreeMap<u8, Vec<u8>>>,
    frag_times: HashMap<(u32, u32), f64>,

    // Per-path datagram telemetry & feedback
    obs: HashMap<String, PathObs>,
    tx_seq: HashMap<String, u32>,
    tx_payload: HashMap<String, u64>,
    tx_wire: HashMap<String, u64>,
    tx_history: HashMap<String, BTreeMap<u32, (f64, u64, u64)>>,
    prev_fb: HashMap<String, (u32, u32)>,
    fb_samples: HashMap<String, (u64, u64, u64)>,
    fb_baseline: HashMap<String, (u64, u64, u64)>,
    delivered_bytes: u64,
    next_probe_t: f64,
    probe_pair: Option<(u64, u64, usize)>,
    pending_probes: HashMap<u64, bool>,

    // Application delivery queues & outbound wire queue
    pub delivered_datagrams: VecDeque<Vec<u8>>,
    pub delivered_stream_data: BTreeMap<u32, VecDeque<u8>>,
    pub outbox: VecDeque<(String, Vec<u8>)>,
}

impl KazeSession {
    pub fn new(
        is_client: bool,
        cfg: KazeConfig,
        session_id: Option<u64>,
        local_caps: u32,
        has_raw_privilege: bool,
        memory_store: Option<PathMemoryStore>,
    ) -> Self {
        Self::try_new(
            is_client,
            cfg,
            session_id,
            local_caps,
            has_raw_privilege,
            memory_store,
        )
        .expect("invalid session MTU budget")
    }

    fn carrier_budget(cfg: &KazeConfig, kind: &str) -> Result<MtuBudget, String> {
        let budget = MtuBudget::compute_with_obfs(
            kind,
            cfg.mtu.outer_pmtu,
            cfg.mtu.ip_header_bytes,
            cfg.mtu.pad_reserve_bytes,
            cfg.mtu.obfs_reserve_bytes,
        )?;
        if kind == "faketcp" && cfg.mtu.faketcp_tls_camouflage {
            return budget
                .with_tls_reserve(crate::tls13::CAMOUFLAGE_TLS_RESERVE)
                .map_err(|e| format!("fake-TCP TLS reserve: {e}"));
        }
        Ok(budget)
    }

    /// Validate configured budgets before registering or activating any path.
    pub fn try_new(
        is_client: bool,
        cfg: KazeConfig,
        session_id: Option<u64>,
        mut local_caps: u32,
        has_raw_privilege: bool,
        memory_store: Option<PathMemoryStore>,
    ) -> Result<Self, String> {
        let mtu_budget = Self::carrier_budget(&cfg, "udp")?;
        if cfg.mtu.faketcp_tls_camouflage {
            Self::carrier_budget(&cfg, "faketcp")?;
        }
        if !cfg.path.enabled {
            local_caps &= !cap::MULTIPATH;
        }
        if !cfg.resume.enabled {
            local_caps &= !cap::CAREFUL_RESUME;
        }
        if !cfg.fec.enabled {
            local_caps &= !cap::FEC_RS;
            local_caps &= !cap::STRIPE;
        }
        if !cfg.fec.harq_enabled {
            local_caps &= !cap::HARQ;
        }
        if !cfg.mtu.size_probe_enabled {
            local_caps &= !cap::SIZE_PROBE;
        }

        let (priv_key, local_pub) = generate_ephemeral_keypair();
        let sid = session_id.unwrap_or_else(|| {
            let mut b = [0u8; 8];
            rand::rngs::OsRng.fill_bytes(&mut b);
            u64::from_be_bytes(b)
        });

        let wire_budget = WireBudget::new(
            cfg.rate.target_bw_bps,
            cfg.rate.max_wire_bw_bps,
            cfg.rate.burst_bytes,
            cfg.rate.min_wire_bw_bps,
        );
        let prober = SizeBlackholeProber::new(
            cfg.mtu.size_probe_enabled,
            cfg.mtu.size_probe_max_per_min,
            cfg.mtu.size_probe_jitter_ratio,
            None,
        );

        let memory =
            memory_store.unwrap_or_else(|| PathMemoryStore::new(cfg.resume.memory_ttl_s, None));
        let path_mgr = PathManager::new(cfg.path.clone());
        let carrier_mgr = CarrierManager::new(cfg.carrier.clone(), has_raw_privilege);
        let rate_ctrl = RateController::new(cfg.rate.clone());
        let fec_ctrl = FecAdaptiveController::new(cfg.fec.clone());
        let resume_ctrl = CarefulResumeController::new(cfg.resume.clone());
        let datagram_bearer = DatagramBearer::new(cfg.reorder.clone());

        Ok(Self {
            stripes: Default::default(),
            is_client,
            cfg,
            session_id: sid,
            local_caps,
            negotiated_caps: 0,
            epoch: 1,
            handshake_complete: false,
            timed_out: false,
            priv_key,
            local_pub,
            cipher: None,
            window: ReplayWindow::new(crate::crypto::SESSION_REPLAY_WINDOW),
            tx_pkt_num: 1,
            hello: None,
            response: None,
            pending_mig: None,
            candidate_mig: None,
            draining: None,
            binding: None,
            last_response: -1e9,
            last_rx: 0.0,
            last_tx: 0.0,
            last_user_rx: 0.0,
            last_user_tx: 0.0,
            last_ping: 0.0,
            last_round: 0.0,
            metrics: DiagnosticsRegistry::default(),
            carriers: BTreeMap::new(),
            path_mgr,
            carrier_mgr,
            wire_budget,
            rate_ctrl,
            fec_ctrl,
            resume_ctrl,
            memory_store: memory,
            mtu_budget,
            faketcp_tcp_options_len: 12,
            prober,
            peer_mss: None,
            consecutive_blackholes: 0,
            datagram_bearer,
            streams: BTreeMap::new(),
            pending_acks: BTreeMap::new(),
            next_fec_group_id: 1,
            tx_fec_pending: Vec::new(),
            tx_fec_history: BTreeMap::new(),
            rx_fec_groups: BTreeMap::new(),
            last_fec_t: 0.0,
            fec_pid: None,
            closed_groups: ReplayWindow::new(4096),
            seen_datagrams: ReplayWindow::new(4096),
            rx_frags: HashMap::new(),
            frag_times: HashMap::new(),
            obs: HashMap::new(),
            tx_seq: HashMap::new(),
            tx_payload: HashMap::new(),
            tx_wire: HashMap::new(),
            tx_history: HashMap::new(),
            prev_fb: HashMap::new(),
            fb_samples: HashMap::new(),
            fb_baseline: HashMap::new(),
            delivered_bytes: 0,
            next_probe_t: 0.0,
            probe_pair: None,
            pending_probes: HashMap::new(),
            delivered_datagrams: VecDeque::new(),
            delivered_stream_data: BTreeMap::new(),
            outbox: VecDeque::new(),
        })
    }

    pub fn attach_carrier(&mut self, path_id: String, carrier_type: String) {
        self.carriers.insert(
            path_id.clone(),
            CarrierInfo {
                path_id: path_id.clone(),
                carrier_type: carrier_type.clone(),
                writable: true,
                ip_header_bytes: self.cfg.mtu.ip_header_bytes,
            },
        );
        self.path_mgr
            .register_path(path_id.clone(), carrier_type.clone(), &mut self.metrics);
        if self.carriers.len() == 1 {
            self.activate(&path_id);
        } else {
            let active = carrier_type == self.carrier_mgr.active_carrier
                && (self.negotiated_caps & cap::MULTIPATH) != 0;
            if let Some(p) = self.path_mgr.paths.get_mut(&path_id) {
                p.active = active;
            }
        }
        if carrier_type == "faketcp"
            && self.cfg.carrier.allow_faketcp
            && !self
                .carrier_mgr
                .available_carriers
                .iter()
                .any(|c| c == "faketcp")
        {
            self.carrier_mgr.available_carriers.insert(
                1.min(self.carrier_mgr.available_carriers.len()),
                "faketcp".into(),
            );
        }
    }

    pub fn set_carrier_writable(&mut self, path_id: &str, writable: bool) {
        if let Some(c) = self.carriers.get_mut(path_id) {
            c.writable = writable;
        }
    }

    pub fn detach_standby(&mut self, pid: &str) -> Result<(), &'static str> {
        let is_active = self
            .path_mgr
            .paths
            .get(pid)
            .map(|p| p.active)
            .unwrap_or(true);
        if is_active {
            return Err("cannot detach active carrier");
        }
        if self.pending_mig.as_ref().map(|m| m.path_id.as_str()) == Some(pid) {
            self.pending_mig = None;
        }
        if self.candidate_mig.as_ref().map(|m| m.path_id.as_str()) == Some(pid) {
            self.candidate_mig = None;
        }
        self.carriers.remove(pid);
        self.path_mgr.paths.remove(pid);
        self.metrics.paths.remove(pid);
        self.metrics
            .record_loop_trigger("carrier", "standby_closed");
        Ok(())
    }

    pub fn activate(&mut self, pid: &str) {
        let Some(kind) = self.carriers.get(pid).map(|c| c.carrier_type.clone()) else {
            return;
        };
        let Ok(mut budget) = Self::carrier_budget(&self.cfg, &kind) else {
            self.metrics.record_loop_trigger("path", "invalid_mtu");
            return;
        };
        if let Some(mss) = self.peer_mss {
            budget.apply_peer_mss(mss);
        }
        if self.consecutive_blackholes >= 3 {
            budget.clamp_for_blackhole(self.peer_mss);
        }
        self.carrier_mgr.confirm_switch(&kind);
        let mp = (self.negotiated_caps & cap::MULTIPATH) != 0;
        for path in self.path_mgr.paths.values_mut() {
            path.active = path.path_id == pid || (path.carrier_type == kind && mp);
            if mp && self.negotiated_caps & cap::TRIAL != 0 {
                path.trial.stale = path.path_id != pid;
            }
        }
        self.mtu_budget = budget;
    }

    fn stream_chunk_budget(&self) -> Option<usize> {
        let mut budget = self.mtu_budget.max_inner_payload_bytes().max(1);
        if self.cfg.mtu.faketcp_tls_camouflage {
            let tls = Self::carrier_budget(&self.cfg, "faketcp").ok()?;
            budget = budget.min(tls.max_inner_payload_bytes());
        }
        Some(budget)
    }

    /// Apply a passively learned peer TCP MSS to this session's MTU budget.
    pub fn observe_peer_mss(&mut self, peer_mss: u16) {
        let next = match self.peer_mss {
            Some(cur) => cur.min(peer_mss),
            None => peer_mss,
        };
        self.peer_mss = Some(next);
        self.mtu_budget.apply_peer_mss(next);
    }

    pub fn network_changed(&mut self) {
        self.prober.blackhole_ranges.clear();
        self.consecutive_blackholes = 0;
        self.pending_probes.clear();
        self.probe_pair = None;
        self.prober.reset();
        if (self.negotiated_caps & cap::CAREFUL_RESUME) != 0 {
            let cap = self.resume_ctrl.on_network_changed(&mut self.metrics);
            self.wire_budget.set_rate_bps(cap);
        }
    }

    pub fn apply_careful_resume(
        &mut self,
        endpoint: &str,
        network_fingerprint: &str,
        now: f64,
    ) -> Option<u64> {
        let caps = if self.handshake_complete {
            self.negotiated_caps
        } else {
            self.local_caps
        };
        if (caps & cap::CAREFUL_RESUME) == 0 {
            return None;
        }
        let entry = self
            .memory_store
            .load_valid(endpoint, network_fingerprint, now);
        let cap = self
            .resume_ctrl
            .start_from_memory(entry.as_ref(), &mut self.metrics);
        if let Some(ref e) = entry {
            if !self.handshake_complete {
                let target_pid = self
                    .carriers
                    .values()
                    .find(|c| c.carrier_type == e.preferred_carrier)
                    .map(|c| c.path_id.clone());
                if let Some(pid) = target_pid {
                    self.activate(&pid);
                }
            }
            self.fec_ctrl.tier_idx = e.fec_tier.min(self.cfg.fec.tiers.len().saturating_sub(1));
            for &(lo, hi) in &e.blackhole_ranges {
                self.prober.add_blackhole_range(lo, hi);
            }
        }
        if let Some(c) = cap {
            let cur = self.wire_budget.rate_bps();
            self.wire_budget.set_rate_bps(cur.min(c));
        }
        cap
    }

    pub fn save_path_memory(&mut self, endpoint: &str, network_fingerprint: &str, now: f64) {
        let Some(best) = self.path_mgr.best_path() else {
            return;
        };
        let entry = PathMemoryEntry {
            network_fingerprint: network_fingerprint.to_string(),
            bw_bps: self.wire_budget.rate_bps(),
            min_rtt_ms: best.min_rtt_ms,
            fec_tier: self.fec_ctrl.tier_idx,
            blackhole_ranges: self.prober.blackhole_ranges.clone(),
            preferred_carrier: self.carrier_mgr.active_carrier.clone(),
            updated_at: now,
        };
        self.memory_store.save(endpoint.to_string(), entry);
    }

    fn next_pkt_num(&mut self) -> u64 {
        let n = self.tx_pkt_num;
        self.tx_pkt_num += 1;
        n
    }

    fn derive_cipher(
        &self,
        priv_key: &StaticSecret,
        peer_pub: &[u8; 32],
        context: &[u8],
    ) -> SessionCipher {
        let ctx_mac = hmac_sha256(&self.cfg.psk, context);
        SessionCipher::new(derive_session_keys(
            priv_key,
            peer_pub,
            &ctx_mac,
            self.session_id,
            self.is_client,
        ))
    }

    // ------------------------------------------------------------------
    // 4-Way Authenticated Handshake (Kaze v2)
    // ------------------------------------------------------------------
    /// Cached client hello, including after the handshake has completed.
    pub fn cached_handshake_init(&self) -> Option<Vec<u8>> {
        self.hello.clone()
    }

    pub fn cached_handshake_response(&self) -> Option<&[u8]> {
        self.response.as_deref()
    }

    /// Reply directly to a candidate without treating the captured init as
    /// proof of address ownership. Only a fresh encrypted packet can move it.
    pub fn path_refresh_response(&mut self, init: &[u8], now: f64) -> Option<&[u8]> {
        if self.is_client
            || !self.handshake_complete
            || self.timed_out
            || self.hello.as_deref() != Some(init)
            || now - self.last_response < 0.1
        {
            return None;
        }
        self.last_response = now;
        self.cached_handshake_response()
    }

    pub fn build_handshake_init(&mut self) -> Result<Vec<u8>, &'static str> {
        if !self.is_client || self.handshake_complete {
            return Err("invalid state for handshake init");
        }
        if let Some(ref h) = self.hello {
            return Ok(h.clone());
        }
        let pkt_num = self.next_pkt_num();
        let hdr = SessionHeader::new(MsgType::HandshakeInit, self.session_id, 1, pkt_num).pack();
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);

        let mut prefix = Vec::with_capacity(76);
        prefix.extend_from_slice(&hdr);
        prefix.extend_from_slice(&self.local_caps.to_be_bytes());
        prefix.extend_from_slice(&self.local_pub);
        prefix.extend_from_slice(&nonce);

        let tag = hmac_sha256(&self.cfg.psk, &prefix);
        let mut full = Vec::with_capacity(108);
        full.extend_from_slice(&prefix);
        full.extend_from_slice(&tag);
        self.hello = Some(full.clone());
        Ok(full)
    }

    pub fn handle_handshake_init(&mut self, raw: &[u8]) -> Result<Vec<u8>, &'static str> {
        let hdr = SessionHeader::unpack(raw)?;
        if self.is_client
            || self.handshake_complete
            || hdr.msg_type != MsgType::HandshakeInit
            || hdr.epoch != 1
            || raw.len() != 108
        {
            return Err("invalid HANDSHAKE_INIT");
        }
        if let Some(ref resp) = self.response {
            if self.hello.as_deref() == Some(raw) {
                return Ok(resp.clone());
            }
            return Err("mismatched retransmitted HANDSHAKE_INIT");
        }
        let expected_tag = hmac_sha256(&self.cfg.psk, &raw[..76]);
        if !constant_time_eq(&expected_tag, &raw[76..108]) {
            return Err("HANDSHAKE_INIT PSK MAC failed");
        }
        self.session_id = hdr.session_id;
        let remote_caps = u32::from_be_bytes(raw[24..28].try_into().unwrap());
        let caps = cap::negotiate(self.local_caps, remote_caps);

        let pkt_num = self.next_pkt_num();
        let resp_hdr =
            SessionHeader::new(MsgType::HandshakeResp, self.session_id, 1, pkt_num).pack();
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);

        let mut prefix = Vec::with_capacity(76);
        prefix.extend_from_slice(&resp_hdr);
        prefix.extend_from_slice(&caps.to_be_bytes());
        prefix.extend_from_slice(&self.local_pub);
        prefix.extend_from_slice(&nonce);

        let peer_pub: [u8; 32] = raw[28..60].try_into().unwrap();
        let mut ctx = Vec::with_capacity(raw.len() + prefix.len());
        ctx.extend_from_slice(raw);
        ctx.extend_from_slice(&prefix);
        let cipher = self.derive_cipher(&self.priv_key, &peer_pub, &ctx);

        let mut mac_in = Vec::with_capacity(6 + ctx.len());
        mac_in.extend_from_slice(b"server");
        mac_in.extend_from_slice(&ctx);
        let resp_tag = hmac_sha256(&cipher.keys.migration_key, &mac_in);

        let mut full = Vec::with_capacity(108);
        full.extend_from_slice(&prefix);
        full.extend_from_slice(&resp_tag);

        self.cipher = Some(cipher);
        self.hello = Some(raw.to_vec());
        self.response = Some(full.clone());
        self.negotiated_caps = caps;
        Ok(full)
    }

    pub fn handle_handshake_resp(&mut self, raw: &[u8]) -> Result<u32, &'static str> {
        let h = SessionHeader::unpack(raw)?;
        let Some(ref hello) = self.hello else {
            return Err("unexpected HANDSHAKE_RESP");
        };
        if !self.is_client
            || self.handshake_complete
            || h.msg_type != MsgType::HandshakeResp
            || h.session_id != self.session_id
            || h.epoch != 1
            || raw.len() != 108
        {
            return Err("invalid HANDSHAKE_RESP");
        }
        let peer_pub: [u8; 32] = raw[28..60].try_into().unwrap();
        let mut ctx = Vec::with_capacity(hello.len() + 76);
        ctx.extend_from_slice(hello);
        ctx.extend_from_slice(&raw[..76]);
        let cipher = self.derive_cipher(&self.priv_key, &peer_pub, &ctx);

        let mut mac_in = Vec::with_capacity(6 + ctx.len());
        mac_in.extend_from_slice(b"server");
        mac_in.extend_from_slice(&ctx);
        let expected = hmac_sha256(&cipher.keys.migration_key, &mac_in);
        if !constant_time_eq(&expected, &raw[76..108]) {
            return Err("HANDSHAKE_RESP MAC failed");
        }
        self.cipher = Some(cipher);
        self.response = Some(raw.to_vec());
        let remote_caps = u32::from_be_bytes(raw[24..28].try_into().unwrap());
        self.negotiated_caps = cap::negotiate(self.local_caps, remote_caps);
        Ok(self.negotiated_caps)
    }

    pub fn send_hello(&mut self, pid: &str, now: f64) {
        if let Some(ref resp) = self.response.clone() {
            self.send_encrypted(MsgType::Finish, &resp[76..108], pid, now, "payload", false);
        } else if let Ok(init) = self.build_handshake_init() {
            self.send_plain(init, pid, now);
        }
    }

    /// Send the authenticated init before attaching an additional plain fake-TCP path.
    pub fn send_path_init(&mut self, pid: &str, now: f64) {
        if self.is_client && self.handshake_complete && !self.timed_out {
            if let Some(init) = self.cached_handshake_init() {
                self.send_plain_ex(init, pid, now, false);
            }
        }
    }

    pub fn set_faketcp_tcp_options_len(&mut self, options_len: usize) {
        self.faketcp_tcp_options_len = options_len;
    }

    pub fn set_path_destination(&mut self, pid: &str, remote: std::net::SocketAddr) {
        if let Some(carrier) = self.carriers.get_mut(pid) {
            carrier.ip_header_bytes = if remote.is_ipv6() { 40 } else { 20 };
        }
    }

    fn path_encap_overhead(&self, pid: &str) -> usize {
        let Some(carrier) = self.carriers.get(pid) else {
            return 0;
        };
        let ip_header = carrier.ip_header_bytes;
        let carrier_header = carrier_overhead_bytes(&carrier.carrier_type).unwrap_or(0);
        match carrier.carrier_type.as_str() {
            "faketcp" => {
                let tls = if self.cfg.mtu.faketcp_tls_camouflage {
                    crate::tls13::CAMOUFLAGE_TLS_RESERVE
                } else {
                    0
                };
                ip_header + carrier_header + self.faketcp_tcp_options_len + tls
            }
            "udp" | "quic" | "tcp_tls" => ip_header + carrier_header,
            _ => ip_header + carrier_header,
        }
    }

    /// Send a path-local keepalive used by automatic failover. This is control
    /// traffic and does not advance the idle-rotation activity clock.
    pub fn send_path_keepalive(&mut self, pid: &str, now: f64) {
        self.send_encrypted(MsgType::Keepalive, &[], pid, now, "keepalive", false);
    }

    fn send_plain(&mut self, data: Vec<u8>, pid: &str, now: f64) {
        self.send_plain_ex(data, pid, now, true);
    }

    fn send_plain_ex(&mut self, data: Vec<u8>, pid: &str, now: f64, user: bool) {
        let billed = data.len() + self.path_encap_overhead(pid);
        if self.wire_budget.try_consume(billed, now) {
            let n = data.len();
            self.outbox.push_back((pid.to_string(), data));
            self.metrics.wire_bytes_sent += billed as u64;
            self.path_mgr.record_send(pid, n, &mut self.metrics);
            self.last_tx = now;
            if user {
                self.last_user_tx = now;
            }
        }
    }

    fn establish(&mut self, pid: &str, now: f64) {
        self.handshake_complete = true;
        self.last_rx = now;
        self.last_tx = now;
        self.last_user_rx = now;
        self.last_user_tx = now;
        self.last_ping = now;
        self.activate(pid);
        if (self.negotiated_caps & cap::CAREFUL_RESUME) == 0 {
            self.resume_ctrl.start_from_memory(None, &mut self.metrics);
            self.wire_budget
                .set_rate_bps(self.rate_ctrl.current_target_bps);
        }
    }

    fn reserve(&mut self, size: usize, now: f64) -> bool {
        if self.wire_budget.try_consume(size, now) {
            true
        } else {
            self.metrics.record_loop_trigger("tx", "backpressure");
            false
        }
    }

    pub fn send_encrypted(
        &mut self,
        msg_type: MsgType,
        plaintext: &[u8],
        path_id: &str,
        now: f64,
        category: &str,
        prepaid: bool,
    ) -> Option<u64> {
        let Some(cinfo) = self.carriers.get(path_id) else {
            return None;
        };
        let overhead = self.path_encap_overhead(path_id);
        if !prepaid && (!cinfo.writable || !self.reserve(plaintext.len() + 40 + overhead, now)) {
            return None;
        }
        let epoch = self.epoch;
        let pkt_num = self.next_pkt_num();
        let hdr = SessionHeader::new(msg_type, self.session_id, epoch, pkt_num).pack();
        let ct = self.cipher.as_ref()?.seal(epoch, pkt_num, &hdr, plaintext);

        let mut wire_pkt = Vec::with_capacity(SESSION_HEADER_SIZE + ct.len());
        wire_pkt.extend_from_slice(&hdr);
        wire_pkt.extend_from_slice(&ct);
        let wire_len = wire_pkt.len();

        self.outbox.push_back((path_id.to_string(), wire_pkt));
        self.path_mgr
            .record_send(path_id, wire_len, &mut self.metrics);
        self.metrics.wire_bytes_sent += (wire_len + overhead) as u64;
        self.last_tx = now;
        if counts_as_user_activity(msg_type, category) {
            self.last_user_tx = now;
        }
        match category {
            "fec" => self.metrics.fec_bytes_sent += wire_len as u64,
            "harq" => self.metrics.harq_bytes_sent += wire_len as u64,
            "probe" => self.metrics.probe_bytes_sent += wire_len as u64,
            "keepalive" => self.metrics.keepalive_bytes_sent += wire_len as u64,
            _ => {}
        }
        Some(pkt_num)
    }

    /// Charge obfuscation expansion (outer wire bytes minus the inner Kaze frame already billed).
    pub fn charge_obfs_expansion(&mut self, inner_len: usize, outer_len: usize, now: f64) {
        if outer_len > inner_len {
            let extra = outer_len - inner_len;
            self.wire_budget.consume_or_debt(extra, now);
            self.metrics.wire_bytes_sent += extra as u64;
        }
    }

    // ------------------------------------------------------------------
    // Make-Before-Break Key Rotation / Carrier Migration (Constraint 5)
    // ------------------------------------------------------------------
    pub fn initiate_migration(&mut self, new_path_id: &str, now: f64) -> Result<u32, &'static str> {
        if !self.is_client
            || !self.handshake_complete
            || (self.negotiated_caps & cap::MIGRATION) == 0
            || self.pending_mig.is_some()
        {
            return Err("cannot initiate migration");
        }
        let (priv_key, pub_key) = generate_ephemeral_keypair();
        self.carrier_mgr.last_switch_t = now;
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let mut body = Vec::with_capacity(48);
        body.extend_from_slice(&pub_key);
        body.extend_from_slice(&nonce);

        self.pending_mig = Some(PendingMigration {
            path_id: new_path_id.to_string(),
            priv_key,
            offer_body: body.clone(),
            last_sent: now,
        });
        self.send_encrypted(
            MsgType::MigrateInit,
            &body,
            new_path_id,
            now,
            "keepalive",
            false,
        );
        self.metrics.record_loop_trigger("carrier", "start");
        Ok(self.epoch + 1)
    }

    fn compute_binding(
        &self,
        priv_key: &StaticSecret,
        peer_pub: &[u8; 32],
        reply: &[u8],
        pid: &str,
    ) -> Result<(SessionCipher, [u8; 32]), &'static str> {
        let ctype = &self.carriers.get(pid).ok_or("unknown path")?.carrier_type;
        let proof = self
            .cipher
            .as_ref()
            .ok_or("no cipher")?
            .make_migration_proof(self.session_id, self.epoch, self.epoch + 1, ctype, reply);
        let mut ctx = Vec::with_capacity(32 + reply.len());
        ctx.extend_from_slice(&proof);
        ctx.extend_from_slice(reply);
        Ok((self.derive_cipher(priv_key, peer_pub, &ctx), proof))
    }

    fn switch_epoch(&mut self, pid: &str, new_cipher: SessionCipher, now: f64) {
        self.flush_pending_fec(now, None);
        let old_paths: HashSet<String> = self
            .path_mgr
            .paths
            .values()
            .filter(|p| p.active)
            .map(|p| p.path_id.clone())
            .collect();
        if let Some(old_cipher) = self.cipher.take() {
            self.draining = Some(DrainingState {
                cipher: old_cipher,
                window: std::mem::replace(
                    &mut self.window,
                    ReplayWindow::new(crate::crypto::SESSION_REPLAY_WINDOW),
                ),
                expires_at: now + self.cfg.carrier.drain_ms / 1000.0,
                paths: old_paths,
            });
        }
        self.epoch += 1;
        self.cipher = Some(new_cipher);
        self.activate(pid);
        self.carrier_mgr.last_switch_t = now;
        self.network_changed();
        self.metrics.record_loop_trigger("carrier", "complete");
        for st in self.streams.values_mut() {
            st.pinned_path_id = Some(pid.to_string());
            for item in st.in_flight.values_mut() {
                item.last_tx_at = -1e9;
                item.path_id = pid.to_string();
                item.moved = true;
            }
        }
    }

    // ------------------------------------------------------------------
    // Bearer 1: Datagram Send (No ARQ, RS-FEC + HARQ + MTU Pad/Split)
    // ------------------------------------------------------------------
    pub fn send_datagram(&mut self, payload: &[u8], now: f64, path_id: Option<&str>) -> bool {
        self.send_datagram_category(payload, now, path_id, "payload")
    }

    fn send_datagram_category(
        &mut self,
        payload: &[u8],
        now: f64,
        path_id: Option<&str>,
        category: &str,
    ) -> bool {
        if !self.handshake_complete
            || self.timed_out
            || (self.negotiated_caps & cap::DATAGRAM) == 0
            || payload.len() > 65535
        {
            return false;
        }
        let pid = match path_id {
            Some(p) => p.to_string(),
            None => match self.path_mgr.best_path() {
                Some(p) => p.path_id.clone(),
                None => return false,
            },
        };
        let Some(pstate) = self.path_mgr.paths.get(&pid) else {
            return false;
        };
        if !pstate.active {
            return false;
        }
        let Some(cinfo) = self.carriers.get(&pid) else {
            return false;
        };
        if !cinfo.writable {
            return false;
        }
        let carrier_type = cinfo.carrier_type.clone();

        let (chunks, pad_len): (Vec<&[u8]>, usize) = match self
            .prober
            .advise_padding_or_split(payload.len(), &self.mtu_budget)
        {
            PadOrSplit::Split(sz) => (payload.chunks(sz.max(1)).collect(), 0),
            PadOrSplit::Pad(p) => (vec![payload], p),
            PadOrSplit::Pass => (vec![payload], 0),
        };
        if chunks.len() > 255 {
            return false;
        }
        let reserve_bytes =
            payload.len() + chunks.len() * (70 + pad_len + self.path_encap_overhead(&pid));
        if !self.reserve(reserve_bytes, now) {
            return false;
        }

        let (k, m) = self.fec_ctrl.current_km();
        let use_fec = (self.negotiated_caps & cap::FEC_RS) != 0
            && self.cfg.fec.enabled
            && m > 0
            && carrier_type != "tcp_tls";

        let seq = self.datagram_bearer.next_seq();
        self.metrics.payload_bytes_sent += payload.len() as u64;

        for (idx, chunk) in chunks.iter().enumerate() {
            let bh = BearerHeader {
                channel_id: 0,
                seq,
                frag_idx: idx as u8,
                frag_total: chunks.len() as u8,
                pad_len: pad_len as u16,
            };
            let raw_len = BEARER_HEADER_SIZE + chunk.len() + pad_len;
            let mut framed = Vec::with_capacity(2 + raw_len);
            framed.extend_from_slice(&(raw_len as u16).to_be_bytes());
            framed.extend_from_slice(&bh.pack());
            framed.extend_from_slice(chunk);
            if pad_len > 0 {
                framed.resize(framed.len() + pad_len, 0u8);
            }

            let gid = if use_fec { self.next_fec_group_id } else { 0 };
            let fh = FecHeader {
                group_id: gid,
                shard_idx: if use_fec {
                    self.tx_fec_pending.len() as u16
                } else {
                    0
                },
                k: if use_fec { k as u8 } else { 1 },
                m: if use_fec { m as u8 } else { 0 },
                orig_len: framed.len() as u16,
                flags: 0,
            };

            let tx_s = self.tx_seq.entry(pid.clone()).or_insert(0);
            *tx_s += 1;
            let cur_tx_seq = *tx_s;

            let mut body = Vec::with_capacity(4 + FEC_HEADER_SIZE + framed.len());
            body.extend_from_slice(&cur_tx_seq.to_be_bytes());
            body.extend_from_slice(&fh.pack());
            body.extend_from_slice(&framed);

            self.send_encrypted(MsgType::DataDatagram, &body, &pid, now, category, true);
            *self.tx_payload.entry(pid.clone()).or_insert(0) += chunk.len() as u64;
            *self.tx_wire.entry(pid.clone()).or_insert(0) += (40 + body.len()) as u64;

            let sum_p: u64 = self.tx_payload.values().sum();
            let sum_w: u64 = self.tx_wire.values().sum();
            let hist = self.tx_history.entry(pid.clone()).or_default();
            hist.insert(cur_tx_seq, (now, sum_p, sum_w));
            if hist.len() > 4096 {
                if let Some(&oldest) = hist.keys().next() {
                    hist.remove(&oldest);
                }
            }

            if use_fec {
                self.last_fec_t = now;
                self.fec_pid = Some(pid.clone());
                self.tx_fec_pending.push(framed);
                if self.tx_fec_pending.len() >= k {
                    self.flush_fec_group(&pid, now);
                }
            }
        }
        true
    }

    fn flush_fec_group(&mut self, path_id: &str, now: f64) {
        if self.tx_fec_pending.is_empty() {
            return;
        }
        let (_k, m) = self.fec_ctrl.current_km();
        let gid = self.next_fec_group_id;
        self.next_fec_group_id += 1;
        let shards: Vec<Vec<u8>> = self.tx_fec_pending.drain(..).collect();
        let actual_k = shards.len();
        self.tx_fec_history
            .insert(gid, (actual_k, m, shards.clone()));
        if self.tx_fec_history.len() > 64 {
            if let Some(&oldest) = self.tx_fec_history.keys().next() {
                self.tx_fec_history.remove(&oldest);
            }
        }
        if m > 0 {
            let indices: Vec<usize> = (0..m).collect();
            let parities = ReedSolomonCodec::encode_parity(&shards, &indices);
            for (p_idx, p_bytes) in parities {
                let fh = FecHeader {
                    group_id: gid,
                    shard_idx: (actual_k + p_idx) as u16,
                    k: actual_k as u8,
                    m: m as u8,
                    orig_len: p_bytes.len() as u16,
                    flags: 0,
                };
                let mut body = Vec::with_capacity(4 + FEC_HEADER_SIZE + p_bytes.len());
                body.extend_from_slice(&0u32.to_be_bytes());
                body.extend_from_slice(&fh.pack());
                body.extend_from_slice(&p_bytes);
                if self
                    .send_encrypted(MsgType::FecParity, &body, path_id, now, "fec", false)
                    .is_some()
                {
                    *self.tx_wire.entry(path_id.to_string()).or_insert(0) +=
                        (56 + p_bytes.len()) as u64;
                }
            }
        }
    }

    pub fn flush_pending_fec(&mut self, now: f64, path_id: Option<&str>) {
        if !self.tx_fec_pending.is_empty() {
            let pid = self
                .fec_pid
                .clone()
                .or_else(|| path_id.map(|s| s.to_string()))
                .or_else(|| self.path_mgr.best_path().map(|p| p.path_id.clone()));
            if let Some(p) = pid {
                self.flush_fec_group(&p, now);
            }
        }
    }

    // ------------------------------------------------------------------
    // Bearer 2: Reliable Stream Send (Path-Pinned SACK ARQ)
    // ------------------------------------------------------------------
    fn get_or_create_stream(&mut self, stream_id: u32) -> Result<&mut StreamBearer, &'static str> {
        if !self.streams.contains_key(&stream_id) {
            if self.streams.len() >= 1024 {
                return Err("max stream limit (1024) reached");
            }
            self.streams.insert(
                stream_id,
                StreamBearer::new(stream_id, self.cfg.path.max_inflight),
            );
        }
        Ok(self.streams.get_mut(&stream_id).unwrap())
    }

    pub fn send_stream(&mut self, stream_id: u32, data: &[u8], now: f64) -> bool {
        if !self.handshake_complete || self.timed_out || (self.negotiated_caps & cap::STREAM) == 0 {
            return false;
        }
        if self.get_or_create_stream(stream_id).is_err() {
            return false;
        }
        let current_pin = self.streams[&stream_id].pinned_path_id.clone();
        let chosen = if current_pin.is_none() {
            self.path_mgr.new_stream_path(now)
        } else {
            self.path_mgr
                .select_pinned_path(current_pin.as_deref(), &mut self.metrics)
        };
        let Some(pid) = chosen else { return false };
        let Some(chunk_sz) = self.stream_chunk_budget() else {
            return false;
        };
        let writable = self.carriers.get(&pid).map(|c| c.writable).unwrap_or(false);
        if !writable {
            return false;
        }
        let st = self.streams.get_mut(&stream_id).unwrap();
        st.pinned_path_id = Some(pid.clone());
        if st.failed {
            return false;
        }
        let count = if data.is_empty() {
            1
        } else {
            (data.len() + chunk_sz - 1) / chunk_sz
        };
        if st.next_tx_seq + (count as u32) > st.send_base + st.window {
            return false;
        }
        if !self.reserve(
            data.len() + 52 * count + count * self.path_encap_overhead(&pid),
            now,
        ) {
            return false;
        }

        self.path_mgr
            .paths
            .get_mut(&pid)
            .unwrap()
            .note_stream(data.len(), now);
        self.metrics.payload_bytes_sent += data.len() as u64;
        for i in 0..count {
            let start = i * chunk_sz;
            let end = ((i + 1) * chunk_sz).min(data.len());
            let chunk = if start < data.len() {
                &data[start..end]
            } else {
                &[]
            };
            let seq = self.streams.get_mut(&stream_id).unwrap().queue_send(
                chunk.to_vec(),
                pid.clone(),
                now,
            );
            let bh = BearerHeader {
                channel_id: stream_id,
                seq,
                frag_idx: 0,
                frag_total: 1,
                pad_len: 0,
            };
            let mut body = Vec::with_capacity(BEARER_HEADER_SIZE + chunk.len());
            body.extend_from_slice(&bh.pack());
            body.extend_from_slice(chunk);
            self.send_encrypted(MsgType::DataStream, &body, &pid, now, "payload", true);
            self.stripe_send(stream_id, seq, chunk, &pid, now);
        }
        true
    }

    // ------------------------------------------------------------------
    // Receive & Dispatch
    // ------------------------------------------------------------------
    pub fn on_packet(&mut self, raw: &[u8], rx_path_id: &str, now: f64) -> bool {
        if self.receive_inner(raw, rx_path_id, now).is_ok() {
            true
        } else {
            self.metrics.record_loop_trigger("rx", "invalid");
            false
        }
    }

    fn open_packet(
        &mut self,
        h: &SessionHeader,
        raw: &[u8],
        pid: &str,
        now: f64,
    ) -> Result<Vec<u8>, &'static str> {
        let mut is_binding = false;
        let mut use_draining = false;

        if h.epoch != self.epoch {
            if h.epoch == self.epoch + 1 && h.msg_type == MsgType::Bind {
                let cand = self
                    .candidate_mig
                    .as_ref()
                    .ok_or("no migration candidate")?;
                if cand.path_id != pid || now - cand.created_at >= 10.0 {
                    return Err("stale or mismatched BIND");
                }
                is_binding = true;
            } else {
                let dr = self.draining.as_ref().ok_or("wrong epoch")?;
                if h.epoch + 1 != self.epoch
                    || now >= dr.expires_at
                    || !dr.paths.contains(pid)
                    || !matches!(
                        h.msg_type,
                        MsgType::DataStream
                            | MsgType::DataDatagram
                            | MsgType::FecParity
                            | MsgType::StreamAck
                    )
                {
                    return Err("rejected draining frame");
                }
                use_draining = true;
            }
        } else if self.handshake_complete
            && !matches!(h.msg_type, MsgType::MigrateInit | MsgType::MigrateAck)
        {
            if !self
                .path_mgr
                .paths
                .get(pid)
                .map(|p| p.active)
                .unwrap_or(false)
            {
                return Err("packet on inactive path");
            }
        }

        let pt = if is_binding {
            let cand = self.candidate_mig.as_ref().unwrap();
            let pt = cand
                .cipher
                .open(h.epoch, h.pkt_num, &raw[..24], &raw[24..])?;
            if !constant_time_eq(&pt, &cand.proof) {
                return Err("BIND proof mismatch");
            }
            let new_cipher = cand.cipher.clone();
            self.candidate_mig = None;
            self.switch_epoch(pid, new_cipher, now);
            pt
        } else if use_draining {
            let dr = self.draining.as_mut().unwrap();
            let pt = dr.cipher.open(h.epoch, h.pkt_num, &raw[..24], &raw[24..])?;
            if !dr.window.accept(h.pkt_num) {
                self.metrics.record_loop_trigger("rx", "replay");
                return Err("replay");
            }
            return Ok(pt);
        } else {
            let cipher = self.cipher.as_ref().ok_or("no cipher")?;
            cipher.open(h.epoch, h.pkt_num, &raw[..24], &raw[24..])?
        };

        if !self.window.accept(h.pkt_num) {
            self.metrics.record_loop_trigger("rx", "replay");
            return Err("replay");
        }
        Ok(pt)
    }

    fn receive_inner(&mut self, raw: &[u8], pid: &str, now: f64) -> Result<(), &'static str> {
        if !self.carriers.contains_key(pid) || raw.len() > 65535 || self.timed_out {
            return Err("invalid rx carrier or size");
        }
        let h = SessionHeader::unpack(raw)?;
        if h.msg_type == MsgType::HandshakeInit {
            if self.handshake_complete {
                self.metrics.record_loop_trigger("rx", "replay");
            }
            let resp = self.handle_handshake_init(raw)?;
            if now - self.last_response >= 0.1 {
                self.last_response = now;
                self.send_plain(resp, pid, now);
            }
            return Ok(());
        }
        if h.session_id != self.session_id {
            return Err("session_id mismatch");
        }
        if h.msg_type == MsgType::HandshakeResp {
            self.handle_handshake_resp(raw)?;
            self.send_hello(pid, now);
            return Ok(());
        }

        let pt = self.open_packet(&h, raw, pid, now)?;
        if matches!(h.msg_type, MsgType::Finish | MsgType::Ready) {
            let expected_is_client = h.msg_type == MsgType::Ready;
            let resp = self.response.as_ref().ok_or("no handshake resp")?;
            if expected_is_client != self.is_client || !constant_time_eq(&pt, &resp[76..108]) {
                return Err("FINISH/READY verification failed");
            }
            if !self.handshake_complete {
                self.establish(pid, now);
            }
            if h.msg_type == MsgType::Finish {
                self.send_encrypted(MsgType::Ready, &pt, pid, now, "payload", false);
            }
            return Ok(());
        }

        if !self.handshake_complete {
            return Err("data before handshake complete");
        }
        self.last_rx = now;
        let user_rx = counts_as_user_activity(h.msg_type, "");
        if h.epoch == self.epoch {
            self.binding = None;
        }

        match h.msg_type {
            MsgType::DataDatagram
            | MsgType::FecParity
            | MsgType::HarqRepair
            | MsgType::HarqNack
            | MsgType::DatagramTelemetry => {
                if (self.negotiated_caps & cap::DATAGRAM) == 0 {
                    return Err("DATAGRAM not negotiated");
                }
                if matches!(h.msg_type, MsgType::HarqRepair | MsgType::HarqNack)
                    && ((self.negotiated_caps & cap::HARQ) == 0
                        || (self.negotiated_caps & cap::FEC_RS) == 0)
                {
                    return Err("HARQ/FEC not negotiated");
                }
                match h.msg_type {
                    MsgType::DatagramTelemetry => self.handle_telemetry(&pt, pid, now)?,
                    MsgType::HarqNack => self.handle_harq_nack(&pt, pid, now)?,
                    _ => {
                        if pt.len() < 4 {
                            return Err("truncated datagram");
                        }
                        let seq_n = u32::from_be_bytes(pt[..4].try_into().unwrap());
                        if (seq_n != 0) != (h.msg_type == MsgType::DataDatagram) {
                            return Err("invalid datagram seq prefix");
                        }
                        self.handle_datagram_or_parity(
                            &pt[4..],
                            h.msg_type != MsgType::DataDatagram,
                            now,
                            h.msg_type == MsgType::HarqRepair,
                        )?;
                        if seq_n != 0 {
                            self.observe_path_seq(pid, seq_n, now);
                        }
                    }
                }
            }
            MsgType::Trial | MsgType::TrialAck => self.trial_frame(h.msg_type, &pt, pid, now)?,
            MsgType::StripeNack => self.stripe_nack(&pt, now)?,
            MsgType::StreamRepair => self.repair(&pt, pid, now)?,
            MsgType::DataStream => {
                if (self.negotiated_caps & cap::STREAM) == 0 {
                    return Err("STREAM not negotiated");
                }
                self.handle_stream_data(&pt, pid, now)?;
                self.stripe_data(&pt, pid, now)?;
            }
            MsgType::StreamAck => {
                if (self.negotiated_caps & cap::STREAM) == 0 {
                    return Err("STREAM not negotiated");
                }
                self.handle_stream_ack(&pt, now)?;
            }
            MsgType::MigrateInit => self.handle_migrate_offer(&pt, pid, now)?,
            MsgType::MigrateAck => self.handle_migrate_ack(&pt, pid, now)?,
            MsgType::Bind => {
                if self.is_client || pt.len() != 32 {
                    return Err("invalid BIND");
                }
                self.send_encrypted(MsgType::Keepalive, &[], pid, now, "keepalive", false);
            }
            MsgType::Keepalive => {
                if !pt.is_empty() {
                    return Err("non-empty keepalive");
                }
            }
            MsgType::SizeProbe => {
                if (self.negotiated_caps & cap::SIZE_PROBE) == 0 {
                    return Err("SIZE_PROBE not negotiated");
                }
                self.send_encrypted(
                    MsgType::SizeProbeAck,
                    &h.pkt_num.to_be_bytes(),
                    pid,
                    now,
                    "probe",
                    false,
                );
            }
            MsgType::SizeProbeAck => {
                if (self.negotiated_caps & cap::SIZE_PROBE) == 0 || pt.len() != 8 {
                    return Err("invalid SIZE_PROBE_ACK");
                }
                let orig = u64::from_be_bytes(pt[..8].try_into().unwrap());
                if let Some(slot) = self.pending_probes.get_mut(&orig) {
                    *slot = true;
                }
            }
            _ => {}
        }
        if user_rx {
            self.last_user_rx = now;
        }
        Ok(())
    }

    fn deliver_datagram(&mut self, dg: Vec<u8>) {
        if self.delivered_datagrams.len() >= self.cfg.delivery_limit {
            self.delivered_datagrams.pop_front();
            self.metrics.record_loop_trigger("rx", "queue_overflow");
        }
        self.delivered_bytes += dg.len() as u64;
        self.delivered_datagrams.push_back(dg);
    }

    fn deliver_framed_symbol(&mut self, framed: &[u8], now: f64) -> Result<(), &'static str> {
        if framed.len() < 2 {
            return Err("truncated framed symbol");
        }
        let raw_len = u16::from_be_bytes(framed[..2].try_into().unwrap()) as usize;
        if 2 + raw_len > framed.len() || framed[2 + raw_len..].iter().any(|&b| b != 0) {
            return Err("invalid framed symbol length/padding");
        }
        let raw_sym = &framed[2..2 + raw_len];
        let bh = BearerHeader::unpack(raw_sym)?;
        if bh.channel_id != 0 {
            return Err("non-zero datagram channel_id");
        }
        let payload_end = raw_sym.len() - bh.pad_len as usize;
        let chunk = &raw_sym[BEARER_HEADER_SIZE..payload_end];

        let full_payload = if bh.frag_total == 1 {
            chunk.to_vec()
        } else {
            let key = (bh.channel_id, bh.seq);
            if self.rx_frags.len() >= 512 && !self.rx_frags.contains_key(&key) {
                return Err("fragment table full");
            }
            self.frag_times.insert(key, now);
            let frags = self.rx_frags.entry(key).or_default();
            frags.insert(bh.frag_idx, chunk.to_vec());
            if frags.len() < bh.frag_total as usize {
                return Ok(());
            }
            let mut combined = Vec::new();
            for i in 0..bh.frag_total {
                combined.extend_from_slice(frags.get(&i).ok_or("missing frag")?);
            }
            self.rx_frags.remove(&key);
            self.frag_times.remove(&key);
            combined
        };

        if !self.seen_datagrams.accept(bh.seq as u64) {
            return Ok(());
        }
        let delivered =
            self.datagram_bearer
                .on_receive(bh.seq, full_payload, now, &mut self.metrics);
        for (_, dg) in delivered {
            self.deliver_datagram(dg);
        }
        Ok(())
    }

    fn handle_datagram_or_parity(
        &mut self,
        pt: &[u8],
        is_parity: bool,
        now: f64,
        is_harq: bool,
    ) -> Result<(), &'static str> {
        let fh = FecHeader::unpack(pt)?;
        let k = fh.k as usize;
        let m = fh.m as usize;
        let idx = fh.shard_idx as usize;
        let orig_len = fh.orig_len as usize;

        if !(1..=64).contains(&k)
            || m > 64
            || idx >= k + m
            || is_parity != (idx >= k)
            || pt.len() != 12 + orig_len
            || orig_len < 14
            || fh.flags != 0
        {
            return Err("invalid FecHeader bounds");
        }
        let valid_group = (fh.group_id == 0 && k == 1 && m == 0)
            || (fh.group_id != 0 && m > 0 && (self.negotiated_caps & cap::FEC_RS) != 0);
        if !valid_group {
            return Err("invalid FEC group");
        }
        if !is_parity {
            let sym_len = u16::from_be_bytes(pt[12..14].try_into().unwrap()) as usize;
            if sym_len + 2 != orig_len {
                return Err("symbol length mismatch");
            }
        }
        let symbol = &pt[FEC_HEADER_SIZE..FEC_HEADER_SIZE + orig_len];
        if fh.group_id == 0 {
            return self.deliver_framed_symbol(symbol, now);
        }

        if !self.rx_fec_groups.contains_key(&fh.group_id) {
            if !self.closed_groups.accept(fh.group_id as u64) {
                return Ok(());
            }
            if self.rx_fec_groups.len() >= 4096 {
                return Err("FEC group table full");
            }
            self.rx_fec_groups
                .insert(fh.group_id, FecGroupBuffer::new(fh.group_id, k, m, now));
            self.metrics.fec_groups_total += 1;
        }

        let mut deliver_now = false;
        let mut to_recover: Option<Vec<Vec<u8>>> = None;
        let mut missing_indices: Vec<usize> = Vec::new();
        {
            let grp = self.rx_fec_groups.get_mut(&fh.group_id).unwrap();
            if is_parity && k < grp.k {
                if !grp.shards.keys().all(|&s| s < k) {
                    return Err("invalid truncated group k");
                }
                grp.k = k;
            }
            if !((is_parity && k == grp.k) || (!is_parity && idx < grp.k)) {
                return Err("shard_idx out of group k");
            }
            if !grp.shards.contains_key(&idx) {
                grp.shards.insert(idx, symbol.to_vec());
                if !is_parity {
                    deliver_now = true;
                }
            }
            if !grp.recovered && grp.shards.len() >= grp.k {
                missing_indices = (0..grp.k).filter(|i| !grp.shards.contains_key(i)).collect();
                if missing_indices.is_empty() {
                    grp.recovered = true;
                } else if let Some(rec) = ReedSolomonCodec::decode(grp.k, &grp.shards) {
                    grp.recovered = true;
                    self.metrics.fec_groups_recovered += 1;
                    if is_harq {
                        self.metrics.harq_recoveries += 1;
                    }
                    to_recover = Some(rec);
                }
            }
        }

        if deliver_now {
            self.deliver_framed_symbol(symbol, now)?;
        }
        if let Some(rec) = to_recover {
            for mi in missing_indices {
                self.deliver_framed_symbol(&rec[mi], now)?;
            }
        }
        Ok(())
    }

    fn handle_harq_nack(&mut self, pt: &[u8], pid: &str, now: f64) -> Result<(), &'static str> {
        if pt.len() < 5 {
            return Err("truncated HARQ_NACK");
        }
        let gid = u32::from_be_bytes(pt[..4].try_into().unwrap());
        let needed = pt[4] as usize;
        let Some((k, m, data_shards)) = self.tx_fec_history.remove(&gid) else {
            return Ok(());
        };
        let extra = needed.min(self.cfg.fec.harq_max_extra_shards);
        let harq_indices: Vec<usize> = (m..m + extra).collect();
        let repairs = ReedSolomonCodec::encode_parity(&data_shards, &harq_indices);
        let total_payload: u64 = self.tx_payload.values().sum();
        for (p_idx, p_bytes) in repairs {
            let size = (56 + p_bytes.len()) as u64;
            if (self.metrics.harq_bytes_sent + size) as f64
                > (total_payload as f64) * self.cfg.fec.harq_max_ratio
            {
                break;
            }
            let fh = FecHeader {
                group_id: gid,
                shard_idx: (k + p_idx) as u16,
                k: k as u8,
                m: (m + extra) as u8,
                orig_len: p_bytes.len() as u16,
                flags: 0,
            };
            let mut body = Vec::with_capacity(4 + FEC_HEADER_SIZE + p_bytes.len());
            body.extend_from_slice(&0u32.to_be_bytes());
            body.extend_from_slice(&fh.pack());
            body.extend_from_slice(&p_bytes);
            if self
                .send_encrypted(MsgType::HarqRepair, &body, pid, now, "harq", false)
                .is_some()
            {
                *self.tx_wire.entry(pid.to_string()).or_insert(0) += size;
                self.metrics.harq_repairs_sent += 1;
            }
        }
        Ok(())
    }

    fn observe_path_seq(&mut self, pid: &str, n: u32, now: f64) {
        let wait = self
            .path_mgr
            .paths
            .get(pid)
            .map_or(0.025, |p| (p.srtt_ms * 0.00075).clamp(0.015, 0.080));
        let o = self.obs.entry(pid.to_string()).or_insert_with(PathObs::new);
        let before = o.received;
        o.observe(n, now, wait);
        if o.received / 64 != before / 64 {
            self.send_telemetry_report(pid, now);
        }
    }

    fn send_telemetry_report(&mut self, pid: &str, now: f64) {
        let body = {
            let Some(o) = self.obs.get(pid) else { return };
            let mut b = Vec::with_capacity(28);
            b.extend_from_slice(&o.committed.to_be_bytes());
            b.extend_from_slice(&o.received.to_be_bytes());
            b.extend_from_slice(&o.bursts.to_be_bytes());
            b.extend_from_slice(&o.gaps.to_be_bytes());
            b.extend_from_slice(&o.maximum.to_be_bytes());
            b.extend_from_slice(&self.delivered_bytes.to_be_bytes());
            b
        };
        if self
            .send_encrypted(
                MsgType::DatagramTelemetry,
                &body,
                pid,
                now,
                "keepalive",
                false,
            )
            .is_some()
        {
            if let Some(o) = self.obs.get_mut(pid) {
                o.last = now;
                o.dirty = false;
            }
        }
    }

    fn handle_telemetry(&mut self, pt: &[u8], pid: &str, now: f64) -> Result<(), &'static str> {
        if pt.len() != 28 {
            return Err("invalid DATAGRAM_TELEMETRY");
        }
        let high = u32::from_be_bytes(pt[0..4].try_into().unwrap());
        let received = u32::from_be_bytes(pt[4..8].try_into().unwrap());
        let bursts = u32::from_be_bytes(pt[8..12].try_into().unwrap());
        let gaps = u32::from_be_bytes(pt[12..16].try_into().unwrap());
        let maximum = u32::from_be_bytes(pt[16..20].try_into().unwrap());
        let delivered = u64::from_be_bytes(pt[20..28].try_into().unwrap());

        let tx_max = self.tx_seq.get(pid).copied().unwrap_or(0);
        if received > high || high > tx_max {
            return Err("telemetry sequence out of range");
        }
        let (last, count) = self.prev_fb.get(pid).copied().unwrap_or((0, 0));
        if high <= last || received < count {
            return Ok(());
        }

        let span = (high - last) as f64;
        let lost = ((high - last).saturating_sub(received - count)) as f64;
        let alpha = if last > 0 {
            (span / 512.0).min(1.0)
        } else {
            1.0
        };

        if let Some(p) = self.path_mgr.paths.get_mut(pid) {
            p.loss_rate = (1.0 - alpha) * p.loss_rate + alpha * (lost / span);
            p.burst_count = bursts as u64;
            p.burst_sum = gaps as u64;
            p.max_burst_len = maximum as u64;
            p.packets_acked += (received - count) as u64;
            p.packets_lost += lost as u64;
            PathManager::sync_diag(p, &mut self.metrics);
        }
        self.prev_fb.insert(pid.to_string(), (high, received));

        if let Some(&(sent_at, payload, wire)) = self.tx_history.get(pid).and_then(|h| h.get(&high))
        {
            self.fb_samples
                .insert(pid.to_string(), (payload, wire, delivered));
            self.metrics.peer_delivered = self.metrics.peer_delivered.max(delivered);
            self.path_mgr
                .record_rtt(pid, (now - sent_at) * 1000.0, &mut self.metrics);
            self.careful_resume_round(pid, now);
        }
        Ok(())
    }

    fn careful_resume_round(&mut self, pid: &str, now: f64) {
        if (self.negotiated_caps & cap::CAREFUL_RESUME) == 0 {
            return;
        }
        let Some(p) = self.path_mgr.paths.get(pid) else {
            return;
        };
        let srtt_s = (p.srtt_ms / 1000.0).max(0.001);
        if now - self.last_round < srtt_s {
            return;
        }
        self.last_round = now;
        let loss = p.loss_rate;
        let srtt = p.srtt_ms;
        let prev = self.resume_ctrl.rate_cap_bps();
        let cap = self.resume_ctrl.on_rtt_round(loss, srtt, &mut self.metrics);
        if prev != cap {
            let target = self.rate_ctrl.current_target_bps;
            self.wire_budget
                .set_rate_bps(target.min(cap.unwrap_or(target)));
        }
    }

    pub(crate) fn handle_stream_data(
        &mut self,
        pt: &[u8],
        pid: &str,
        now: f64,
    ) -> Result<(), &'static str> {
        let bh = BearerHeader::unpack(pt)?;
        if bh.frag_total != 1 || bh.pad_len != 0 {
            return Err("invalid stream bearer header");
        }
        let payload = &pt[BEARER_HEADER_SIZE..];
        if self.get_or_create_stream(bh.channel_id)?.failed {
            return Err("stream already failed");
        }
        let cur_buf_len = self
            .delivered_stream_data
            .get(&bh.channel_id)
            .map(|b| b.len())
            .unwrap_or(0);
        if cur_buf_len >= 4 * 1024 * 1024 {
            return Err("stream rx buffer limit");
        }
        let (chunks, cum_ack, sacks) = self.streams.get_mut(&bh.channel_id).unwrap().on_receive(
            bh.seq,
            payload.to_vec(),
            &mut self.metrics,
        );
        if !chunks.is_empty() {
            let buf = self.delivered_stream_data.entry(bh.channel_id).or_default();
            for c in chunks {
                buf.extend(c);
            }
        }
        if let Some(p) = self.path_mgr.paths.get_mut(pid) {
            p.note_stream(payload.len(), now);
        }
        let return_path = self.path_mgr.best_path().map(|p| p.path_id.clone());
        let pid = if self.negotiated_caps & cap::TRIAL != 0 {
            return_path.as_deref().unwrap_or(pid)
        } else {
            pid
        };
        // A new flow, a hole, a duplicate or a gap fill needs immediate feedback.
        // Bulk in-order traffic can share one cumulative ACK per four packets.
        let defer = cum_ack > 4
            && cum_ack % 4 != 0
            && sacks.is_empty()
            && bh.seq.checked_add(1) == Some(cum_ack)
            && payload.len() >= 512
            && self.negotiated_caps & cap::STRIPE != 0;
        let mut ack_body = Vec::with_capacity(9 + 4 * sacks.len());
        ack_body.extend_from_slice(&bh.channel_id.to_be_bytes());
        ack_body.extend_from_slice(&cum_ack.to_be_bytes());
        ack_body.push(sacks.len() as u8);
        for s in sacks {
            ack_body.extend_from_slice(&s.to_be_bytes());
        }
        if !defer
            && self
                .send_encrypted(MsgType::StreamAck, &ack_body, pid, now, "keepalive", false)
                .is_some()
        {
            self.pending_acks.remove(&bh.channel_id);
        } else {
            self.pending_acks
                .insert(bh.channel_id, (ack_body, pid.to_string()));
        }
        Ok(())
    }

    fn handle_stream_ack(&mut self, pt: &[u8], now: f64) -> Result<(), &'static str> {
        if pt.len() < 9 {
            return Err("truncated STREAM_ACK");
        }
        let stream_id = u32::from_be_bytes(pt[0..4].try_into().unwrap());
        let cum_ack = u32::from_be_bytes(pt[4..8].try_into().unwrap());
        let n_sacks = pt[8] as usize;
        if n_sacks > 16 || pt.len() != 9 + 4 * n_sacks {
            return Err("invalid STREAM_ACK length");
        }
        let st = self.streams.get_mut(&stream_id).ok_or("unknown stream")?;
        if cum_ack > st.next_tx_seq {
            return Err("cum_ack beyond next_tx_seq");
        }
        let mut sacks = Vec::with_capacity(n_sacks);
        for i in 0..n_sacks {
            sacks.push(u32::from_be_bytes(
                pt[9 + 4 * i..13 + 4 * i].try_into().unwrap(),
            ));
        }
        let samples = st.on_ack(cum_ack, &sacks);
        for (pid, sent_at) in samples {
            self.path_mgr
                .record_rtt(&pid, (now - sent_at) * 1000.0, &mut self.metrics);
            self.path_mgr.record_outcome(&pid, true, &mut self.metrics);
            self.careful_resume_round(&pid, now);
        }
        Ok(())
    }

    fn handle_migrate_offer(&mut self, pt: &[u8], pid: &str, now: f64) -> Result<(), &'static str> {
        if self.is_client || pt.len() != 48 || (self.negotiated_caps & cap::MIGRATION) == 0 {
            return Err("invalid MIGRATE_INIT");
        }
        let reply = if let Some(ref cand) = self.candidate_mig {
            if cand.path_id == pid && cand.offer_body == pt {
                cand.reply_body.clone()
            } else {
                self.create_migration_candidate(pt, pid, now)?
            }
        } else {
            self.create_migration_candidate(pt, pid, now)?
        };
        self.send_encrypted(MsgType::MigrateAck, &reply, pid, now, "keepalive", false);
        Ok(())
    }

    fn create_migration_candidate(
        &mut self,
        pt: &[u8],
        pid: &str,
        now: f64,
    ) -> Result<Vec<u8>, &'static str> {
        let (priv_key, pub_key) = generate_ephemeral_keypair();
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let mut reply = Vec::with_capacity(96);
        reply.extend_from_slice(pt);
        reply.extend_from_slice(&pub_key);
        reply.extend_from_slice(&nonce);

        let peer_pub: [u8; 32] = pt[0..32].try_into().unwrap();
        let (cipher, proof) = self.compute_binding(&priv_key, &peer_pub, &reply, pid)?;
        self.candidate_mig = Some(CandidateMigration {
            path_id: pid.to_string(),
            offer_body: pt.to_vec(),
            reply_body: reply.clone(),
            cipher,
            proof,
            created_at: now,
        });
        Ok(reply)
    }

    fn handle_migrate_ack(&mut self, pt: &[u8], pid: &str, now: f64) -> Result<(), &'static str> {
        if pt.len() != 96 {
            return Err("invalid MIGRATE_ACK");
        }
        let Some(pend) = self.pending_mig.take() else {
            return Err("unexpected MIGRATE_ACK");
        };
        if pend.path_id != pid || pend.offer_body != pt[..48] {
            self.pending_mig = Some(pend);
            return Err("mismatched MIGRATE_ACK");
        }
        let srv_pub: [u8; 32] = pt[48..80].try_into().unwrap();
        let (key, proof) = self.compute_binding(&pend.priv_key, &srv_pub, pt, pid)?;
        self.switch_epoch(pid, key, now);
        self.binding = Some(BindingState {
            path_id: pid.to_string(),
            proof,
            last_sent: now,
        });
        self.send_encrypted(MsgType::Bind, &proof, pid, now, "keepalive", false);
        Ok(())
    }

    // ------------------------------------------------------------------
    // Constraint 7: Explicit 3-Tier Time-Scale Control Loops
    // ------------------------------------------------------------------
    pub fn tick_ms(&mut self, now: f64) {
        if !self.handshake_complete || self.timed_out {
            return;
        }
        if now - self.last_rx >= self.cfg.idle_timeout_s {
            self.timed_out = true;
            self.metrics.record_loop_trigger("session", "timeout");
            return;
        }

        // Key rotation maintenance
        if self
            .draining
            .as_ref()
            .map(|d| now >= d.expires_at)
            .unwrap_or(false)
        {
            self.draining = None;
        }
        if self
            .candidate_mig
            .as_ref()
            .map(|c| now - c.created_at >= 10.0)
            .unwrap_or(false)
        {
            self.candidate_mig = None;
        }
        if let Some(ref mut pend) = self.pending_mig {
            if now - pend.last_sent >= 0.5 {
                if now - self.carrier_mgr.last_switch_t > 8.0 {
                    self.pending_mig = None;
                } else {
                    pend.last_sent = now;
                    let pid = pend.path_id.clone();
                    let body = pend.offer_body.clone();
                    self.send_encrypted(MsgType::MigrateInit, &body, &pid, now, "keepalive", false);
                }
            }
        }
        if let Some(ref mut b) = self.binding {
            if now - b.last_sent >= 0.25 {
                if now - self.carrier_mgr.last_switch_t > 8.0 {
                    self.binding = None;
                } else {
                    b.last_sent = now;
                    let pid = b.path_id.clone();
                    let proof = b.proof;
                    self.send_encrypted(MsgType::Bind, &proof, &pid, now, "keepalive", false);
                }
            }
        }

        // Retry pending stream ACKs
        let ack_sids: Vec<u32> = self.pending_acks.keys().copied().collect();
        for sid in ack_sids {
            let (body, mut pid) = self.pending_acks[&sid].clone();
            if !self
                .path_mgr
                .paths
                .get(&pid)
                .map(|p| p.active)
                .unwrap_or(false)
            {
                if let Some(best) = self.path_mgr.best_path() {
                    pid = best.path_id.clone();
                }
            }
            if self
                .send_encrypted(MsgType::StreamAck, &body, &pid, now, "keepalive", false)
                .is_some()
            {
                self.pending_acks.remove(&sid);
            }
        }

        // Flush telemetry & paired size probes
        self.feedback_tick(now);
        self.stripe_tick(now);
        self.trial_tick(now);

        // Keepalive
        if now - self.last_ping >= self.cfg.keepalive_s {
            let active_pids: Vec<String> = self
                .path_mgr
                .paths
                .values()
                .filter(|p| p.active)
                .map(|p| p.path_id.clone())
                .collect();
            for pid in active_pids {
                self.send_encrypted(MsgType::Keepalive, &[], &pid, now, "keepalive", false);
            }
            self.last_ping = now;
        }

        // Tail FEC group flush
        if !self.tx_fec_pending.is_empty()
            && now - self.last_fec_t >= self.cfg.fec.fec_tail_flush_ms / 1000.0
        {
            self.flush_pending_fec(now, None);
        }

        // Expire stale datagram fragments
        let stale_frags: Vec<(u32, u32)> = self
            .frag_times
            .iter()
            .filter(|(_, &t)| now - t > 2.0)
            .map(|(&k, _)| k)
            .collect();
        for k in stale_frags {
            self.frag_times.remove(&k);
            self.rx_frags.remove(&k);
        }

        // Flush expired datagram reorder window
        let flushed = self.datagram_bearer.flush(now, &mut self.metrics);
        for (_, dg) in flushed {
            self.deliver_datagram(dg);
        }

        // 1-shot HARQ NACK & FEC shortfall recording
        let harq_wait_s = self.cfg.fec.harq_timeout_ms / 1000.0;
        let best_pid = self.path_mgr.best_path().map(|p| p.path_id.clone());
        let gids: Vec<u32> = self.rx_fec_groups.keys().copied().collect();
        for gid in gids {
            let (done, req_nack, expired_shortfall) = {
                let grp = self.rx_fec_groups.get_mut(&gid).unwrap();
                if grp.recovered || grp.closed {
                    (true, None, None)
                } else {
                    let age = now - grp.created_at;
                    let shortfall = grp.missing_for_decode();
                    if self.cfg.fec.harq_enabled
                        && (self.negotiated_caps & cap::HARQ) != 0
                        && !grp.harq_requested
                        && shortfall > 0
                        && shortfall <= self.cfg.fec.harq_max_extra_shards
                        && age >= harq_wait_s * 0.5
                    {
                        grp.harq_requested = true;
                        (false, Some(shortfall as u8), None)
                    } else if age >= harq_wait_s * 2.5 {
                        (
                            true,
                            None,
                            if shortfall > 0 { Some(shortfall) } else { None },
                        )
                    } else {
                        (false, None, None)
                    }
                }
            };
            if let (Some(sf), Some(ref pid)) = (req_nack, &best_pid) {
                let mut nack = [0u8; 5];
                nack[0..4].copy_from_slice(&gid.to_be_bytes());
                nack[4] = sf;
                self.send_encrypted(MsgType::HarqNack, &nack, pid, now, "harq", false);
                self.metrics.harq_requests_sent += 1;
                self.metrics.record_loop_trigger("harq", "nack_sent");
            }
            if done {
                self.rx_fec_groups.remove(&gid);
                if let Some(sf) = expired_shortfall {
                    self.metrics.record_fec_shortfall(sf);
                }
            }
        }

        // Stream stall detection & cross-path re-injection
        let sids: Vec<u32> = self.streams.keys().copied().collect();
        for sid in sids {
            let seqs: Vec<u32> = self.streams[&sid].in_flight.keys().copied().collect();
            for seq in seqs {
                let (pid, moved, retries, last_tx_at) = {
                    let Some(item) = self.streams[&sid].in_flight.get(&seq) else {
                        continue;
                    };
                    (
                        item.path_id.clone(),
                        item.moved,
                        item.retries,
                        item.last_tx_at,
                    )
                };
                let reliable = self
                    .carriers
                    .get(&pid)
                    .map(|c| c.carrier_type == "tcp_tls")
                    .unwrap_or(false);
                let rto = self.path_mgr.stall_timeout_s(&pid) * (1u32 << retries.min(10)) as f64;
                if !moved && (reliable || now - last_tx_at < rto) {
                    continue;
                }
                if retries >= self.cfg.path.max_retries {
                    let st = self.streams.get_mut(&sid).unwrap();
                    st.failed = true;
                    st.in_flight.clear();
                    self.metrics.record_loop_trigger("stream", "retry_limit");
                    break;
                }
                let alt = if moved {
                    pid.clone()
                } else {
                    self.path_mgr
                        .alternate_path_for_stall(&pid, &mut self.metrics)
                };
                let bh = BearerHeader {
                    channel_id: sid,
                    seq,
                    frag_idx: 0,
                    frag_total: 1,
                    pad_len: 0,
                };
                let payload = self.streams[&sid].in_flight[&seq].payload.clone();
                // A stream sequence acknowledges a whole chunk. After an MTU
                // reduction, size new chunks to fit but retry admitted ones intact.
                // Transient clamps can recover. A persistent limit exhausts the
                // usual backoff and retry budget and fails only this stream.
                let oversized = payload.len() > self.mtu_budget.max_inner_payload_bytes();
                let mut body = Vec::with_capacity(BEARER_HEADER_SIZE + payload.len());
                body.extend_from_slice(&bh.pack());
                body.extend_from_slice(&payload);
                if self
                    .send_encrypted(MsgType::DataStream, &body, &alt, now, "payload", false)
                    .is_none()
                {
                    break;
                }
                if !moved {
                    self.path_mgr.record_outcome(&pid, false, &mut self.metrics);
                }
                if alt != pid {
                    self.metrics.stream_stall_reinjects += 1;
                }
                if let Some(item) = self
                    .streams
                    .get_mut(&sid)
                    .and_then(|s| s.in_flight.get_mut(&seq))
                {
                    item.moved = false;
                    item.last_tx_at = now;
                    item.retries += 1;
                    item.path_id = alt;
                }
                if oversized {
                    self.metrics
                        .record_loop_trigger("stream", "mtu_shrink_retry");
                }
                self.metrics.stream_retransmits += 1;
            }
        }
    }

    fn feedback_tick(&mut self, now: f64) {
        for (pid, o) in &mut self.obs {
            let wait = self
                .path_mgr
                .paths
                .get(pid)
                .map_or(0.025, |p| (p.srtt_ms * 0.00075).clamp(0.015, 0.080));
            o.advance(now, wait);
        }
        let dirty_pids: Vec<String> = self
            .obs
            .iter()
            .filter(|(pid, o)| {
                o.dirty
                    && now - o.last >= 0.1
                    && self
                        .path_mgr
                        .paths
                        .get(*pid)
                        .map(|p| p.active)
                        .unwrap_or(false)
            })
            .map(|(pid, _)| pid.clone())
            .collect();
        for pid in dirty_pids {
            self.send_telemetry_report(&pid, now);
        }

        if (self.negotiated_caps & cap::SIZE_PROBE) == 0 || now < self.next_probe_t {
            return;
        }
        let Some(best) = self.path_mgr.best_path() else {
            return;
        };
        let pid = best.path_id.clone();
        let srtt_ms = best.srtt_ms;
        if self.carriers.get(&pid).map(|c| c.carrier_type.as_str()) == Some("tcp_tls") {
            return;
        }

        if let Some((target, control, size)) = self.probe_pair.take() {
            if self.pending_probes.get(&control).copied().unwrap_or(false) {
                let delivered = self.pending_probes.get(&target).copied().unwrap_or(false);
                let prev_ranges = self.prober.blackhole_ranges.len();
                self.prober.record_probe_outcome(size, delivered);
                if delivered {
                    self.consecutive_blackholes = 0;
                } else {
                    self.consecutive_blackholes += 1;
                    if self.consecutive_blackholes >= 3
                        || self.prober.blackhole_ranges.len() > prev_ranges
                    {
                        self.mtu_budget.clamp_for_blackhole(self.peer_mss);
                    }
                }
            }
            self.pending_probes.clear();
        }
        self.next_probe_t = now
            + self
                .cfg
                .mtu
                .size_probe_interval_s
                .max(2.0 * srtt_ms / 1000.0);

        let Some(size) = self.prober.next_probe_size(&self.mtu_budget, now) else {
            return;
        };
        let overhead = self.mtu_budget.ip_header
            + self.mtu_budget.carrier_header
            + self.mtu_budget.tls_reserve
            + 40;
        // IPv6 with fake-TCP TLS can exceed the usual 128-byte control size.
        let control_size = 128.max(overhead + 1);
        if size <= control_size {
            return;
        }
        let mut t_buf = vec![0u8; size - overhead];
        let mut c_buf = vec![0u8; control_size - overhead];
        rand::rngs::OsRng.fill_bytes(&mut t_buf);
        rand::rngs::OsRng.fill_bytes(&mut c_buf);

        let target = self.send_encrypted(MsgType::SizeProbe, &t_buf, &pid, now, "probe", false);
        let control = self.send_encrypted(MsgType::SizeProbe, &c_buf, &pid, now, "probe", false);
        if let (Some(t), Some(c)) = (target, control) {
            self.probe_pair = Some((t, c, size));
            self.pending_probes.insert(t, false);
            self.pending_probes.insert(c, false);
            self.metrics.record_loop_trigger("probe", "pair");
        }
    }

    pub fn tick_sec(&mut self, now: f64) {
        let Some(best) = self.path_mgr.best_path().cloned() else {
            return;
        };
        let pid = &best.path_id;
        let enabled = best.carrier_type != "tcp_tls"
            && (self.negotiated_caps & cap::FEC_RS) != 0
            && self.cfg.fec.enabled;
        let (mut k, mut m) = if enabled {
            self.fec_ctrl.current_km()
        } else {
            (1, 0)
        };
        let (a, w, d) = self.fb_samples.get(pid).copied().unwrap_or((0, 0, 0));
        let (x, y, z) = self.fb_baseline.get(pid).copied().unwrap_or((0, 0, 0));
        if enabled && a.saturating_sub(x) >= self.cfg.fec.min_sample_bytes && w > y {
            self.flush_pending_fec(now, None);
            if !self.fec_ctrl.verifying
                || now - self.fec_ctrl.verify_start_t >= self.cfg.fec.verify_window_s
            {
                self.fb_baseline.insert(pid.clone(), (a, w, d));
            }
            self.metrics.datagram_efficiency = d.saturating_sub(z) as f64 / (w - y) as f64;
            let delivery = d.saturating_sub(z) as f64 / (a - x) as f64;
            let ((nk, nm), rollback) = self.fec_ctrl.evaluate(
                now,
                best.loss_rate,
                best.avg_burst_len(),
                delivery,
                &mut self.metrics,
            );
            k = nk;
            m = nm;
            if rollback && self.cfg.rate.enabled {
                self.rate_ctrl
                    .on_policer_signal(&mut self.wire_budget, &mut self.metrics);
            }
        }
        self.rate_ctrl.evaluate(
            now,
            best.loss_rate,
            m as f64 / k.max(1) as f64,
            self.resume_ctrl.rate_cap_bps(),
            &mut self.wire_budget,
            &mut self.metrics,
        );
    }

    pub fn tick_10sec(&mut self, now: f64, carrier_blocked: bool) -> Option<String> {
        if !self.handshake_complete
            || !self.is_client
            || self.pending_mig.is_some()
            || (self.negotiated_caps & cap::MIGRATION) == 0
        {
            return None;
        }
        let mut avail = Vec::new();
        for kind in ["udp", "faketcp", "tcp_tls"] {
            if (kind != "faketcp" || self.cfg.carrier.allow_faketcp)
                && self.carriers.values().any(|c| c.carrier_type == kind)
            {
                avail.push(kind.to_string());
            }
        }
        self.carrier_mgr.available_carriers = avail;
        let loss = self
            .path_mgr
            .best_path()
            .map(|p| p.loss_rate)
            .unwrap_or(0.0);
        let target = self
            .carrier_mgr
            .evaluate(now, loss, carrier_blocked, &mut self.metrics)?;
        let target_pid = self
            .carriers
            .values()
            .find(|c| c.carrier_type == target)
            .map(|c| c.path_id.clone())?;
        let _ = self.initiate_migration(&target_pid, now);
        Some(target)
    }
}

#[cfg(test)]
mod observation_tests {
    use super::*;
    #[test]
    fn reorder_then_loss() {
        let mut obs = PathObs::new();
        for n in [1, 3, 3, 2, 5] {
            obs.observe(n, 1., 0.025);
        }
        assert_eq!((obs.committed, obs.gaps, obs.received), (3, 0, 3));
        obs.advance(1.03, 0.025);
        obs.observe(4, 1.04, 0.025);
        assert_eq!((obs.committed, obs.gaps, obs.received), (5, 1, 4));
        obs.observe(5000, 1.05, 0.025);
        assert_eq!(obs.committed, 5000);
        assert_eq!(obs.received + obs.gaps, 5000);
    }
}

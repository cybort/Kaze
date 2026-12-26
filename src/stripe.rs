//! Negotiated parity for ordered streams. Normal data still uses DataStream.
//! Up to 256 source packets are interleaved over one or two GF(256) codes.
use crate::{
    fec::ReedSolomonCodec,
    wire::{cap, BearerHeader, MsgType},
    KazeSession,
};
use std::collections::{BTreeMap, VecDeque};
type Key = (u32, u32, u16, u8);
#[derive(Default)]
struct Batch {
    base: u32,
    path: String,
    last: f64,
    data: Vec<Vec<u8>>,
}
#[derive(Default)]
struct Repairs {
    requested: bool,
    deficit: usize,
    last: f64,
    parity: BTreeMap<usize, Vec<u8>>,
}
#[derive(Default)]
pub(crate) struct Stripes {
    tx: BTreeMap<u32, Batch>,
    history: VecDeque<Saved>,
    bytes: usize,
    sources: BTreeMap<(u32, u32), Vec<u8>>,
    order: VecDeque<(u32, u32)>,
    rx: BTreeMap<Key, Repairs>,
}
struct Saved {
    key: Key,
    time: f64,
    shards: Vec<Vec<u8>>,
    next: usize,
    bytes: usize,
}
fn header((sid, base, n, lane): Key, value: u8) -> Vec<u8> {
    let mut pt = sid.to_be_bytes().to_vec();
    pt.extend_from_slice(&base.to_be_bytes());
    pt.extend_from_slice(&n.to_be_bytes());
    pt.extend_from_slice(&[lane, value]);
    pt
}
impl Stripes {
    fn expire(&mut self, now: f64, additional: usize) {
        while self.history.front().is_some_and(|e| {
            now - e.time >= 1.5
                || self.bytes + additional > 2 * 1024 * 1024
                || (additional > 0 && self.history.len() >= 32)
        }) {
            self.bytes -= self.history.pop_front().unwrap().bytes;
        }
    }
}
fn symbol(data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}
impl KazeSession {
    pub(crate) fn stripe_send(&mut self, sid: u32, seq: u32, chunk: &[u8], pid: &str, now: f64) {
        if self.negotiated_caps & cap::STRIPE == 0 || self.carriers[pid].carrier_type == "tcp_tls" {
            return;
        }
        if self
            .stripes
            .tx
            .get(&sid)
            .is_some_and(|b| b.path != pid || b.base.checked_add(b.data.len() as u32) != Some(seq))
        {
            self.finish_stripe(sid, now);
        }
        if self.stripes.tx.len() >= 32 && !self.stripes.tx.contains_key(&sid) {
            return;
        }
        let batch = self.stripes.tx.entry(sid).or_insert_with(|| Batch {
            base: seq,
            path: pid.into(),
            ..Batch::default()
        });
        batch.data.push(symbol(chunk));
        batch.last = now;
        if batch.data.len() >= self.cfg.fec.stripe_size {
            self.finish_stripe(sid, now)
        }
    }
    fn finish_stripe(&mut self, sid: u32, now: f64) {
        let Some(batch) = self.stripes.tx.remove(&sid) else {
            return;
        };
        let Some(path) = self.path_mgr.paths.get(&batch.path) else {
            return;
        };
        if !path.active {
            return;
        }
        let n = batch.data.len();
        let loss = path.loss_rate.max(path.probe_loss).clamp(0.0, 0.5);
        let lanes = n.div_ceil(128);
        for lane in 0..lanes {
            let shards: Vec<_> = batch
                .data
                .iter()
                .skip(lane)
                .step_by(lanes)
                .cloned()
                .collect();
            let k = shards.len();
            let raw = (k as f64 * loss / (1.0 - loss)).ceil() as usize;
            // A zero measured loss still emits one repair so a short flush can
            // recover a single missing packet without waiting for retransmission.
            let count = if loss <= 0.0 { 1 } else { raw.clamp(1, 64) };
            let rows: Vec<_> = (0..count).collect();
            let key = (sid, batch.base, n as u16, lane as u8);
            let mut next = 0;
            for (row, parity) in ReedSolomonCodec::encode_parity(&shards, &rows) {
                let mut pt = header(key, row as u8);
                pt.extend_from_slice(&parity);
                if self
                    .send_encrypted(MsgType::StreamRepair, &pt, &batch.path, now, "fec", false)
                    .is_none()
                {
                    self.metrics.record_loop_trigger("stripe", "budget");
                    break;
                }
                next = row + 1;
                self.metrics.record_loop_trigger("stripe", "parity");
            }
            if self.incremental() && next > 0 && next < 64 && k > 1 {
                let bytes = shards.iter().map(Vec::capacity).sum();
                if bytes <= 2 * 1024 * 1024 {
                    self.stripes.expire(now, bytes);
                    self.stripes.bytes += bytes;
                    self.stripes.history.push_back(Saved {
                        key,
                        shards,
                        time: now,
                        bytes,
                        next,
                    });
                }
            }
        }
    }
    pub(crate) fn stripe_tick(&mut self, now: f64) {
        let due: Vec<_> = self
            .stripes
            .tx
            .iter()
            .filter(|(_, b)| now - b.last >= 0.012)
            .map(|(&id, _)| id)
            .collect();
        for id in due {
            self.finish_stripe(id, now)
        }
        self.stripes.rx.retain(|_, b| now - b.last < 2.0);
        self.stripes.expire(now, 0);
        if !self.incremental() {
            return;
        }
        let Some(best) = self.path_mgr.best_path() else {
            return;
        };
        let pid = best.path_id.clone();
        let wait = (best.srtt_ms * 0.00075).clamp(0.015, 0.080);
        let requests: Vec<_> = self
            .stripes
            .rx
            .iter()
            .filter(|(_, b)| {
                !b.requested
                    && now - b.last >= wait
                    && b.deficit > 0
                    && b.deficit <= self.cfg.fec.harq_max_extra_shards.min(8)
            })
            .map(|(&key, b)| (key, b.deficit))
            .take(8)
            .collect();
        for (key, count) in requests {
            if self
                .send_encrypted(
                    MsgType::StripeNack,
                    &header(key, count as u8),
                    &pid,
                    now,
                    "harq",
                    false,
                )
                .is_some()
            {
                self.stripes.rx.get_mut(&key).unwrap().requested = true;
                self.metrics.harq_requests_sent += 1;
            }
        }
    }
    fn incremental(&self) -> bool {
        let required = cap::STRIPE_HARQ | cap::HARQ | cap::STREAM | cap::STRIPE;
        self.cfg.fec.harq_enabled && self.negotiated_caps & required == required
    }
    pub(crate) fn stripe_nack(&mut self, pt: &[u8], now: f64) -> Result<(), &'static str> {
        if !self.incremental() || pt.len() != 12 || !(1..=8).contains(&pt[11]) {
            return Err("invalid stripe request");
        }
        let key = (
            u32::from_be_bytes(pt[..4].try_into().unwrap()),
            u32::from_be_bytes(pt[4..8].try_into().unwrap()),
            u16::from_be_bytes([pt[8], pt[9]]),
            pt[10],
        );
        self.stripes.expire(now, 0);
        let Some(i) = self.stripes.history.iter().position(|v| v.key == key) else {
            return Ok(());
        };
        let saved = self.stripes.history.remove(i).unwrap();
        self.stripes.bytes -= saved.bytes;
        let Some(pid) = self.path_mgr.best_path().map(|p| p.path_id.clone()) else {
            return Ok(());
        };
        let count = (pt[11] as usize)
            .min(self.cfg.fec.harq_max_extra_shards)
            .min(64 - saved.next);
        let rows: Vec<_> = (saved.next..saved.next + count).collect();
        for (row, parity) in ReedSolomonCodec::encode_parity(&saved.shards, &rows) {
            let mut body = header(key, row as u8);
            body.extend_from_slice(&parity);
            if (self.metrics.harq_bytes_sent + body.len() as u64 + 40) as f64
                > self.metrics.payload_bytes_sent as f64 * self.cfg.fec.harq_max_ratio
            {
                break;
            }
            if self
                .send_encrypted(MsgType::StreamRepair, &body, &pid, now, "harq", false)
                .is_none()
            {
                break;
            }
            self.metrics.harq_repairs_sent += 1;
        }
        Ok(())
    }
    fn remember(&mut self, id: (u32, u32), data: Vec<u8>) {
        if self.stripes.sources.insert(id, data).is_none() {
            self.stripes.order.push_back(id);
            if self.stripes.order.len() > 4096 {
                self.stripes
                    .sources
                    .remove(&self.stripes.order.pop_front().unwrap());
            }
        }
    }
    pub(crate) fn stripe_data(
        &mut self,
        pt: &[u8],
        pid: &str,
        now: f64,
    ) -> Result<(), &'static str> {
        if self.negotiated_caps & cap::STRIPE == 0 || self.carriers[pid].carrier_type == "tcp_tls" {
            return Ok(());
        }
        let h = BearerHeader::unpack(pt)?;
        self.remember((h.channel_id, h.seq), symbol(&pt[12..]));
        let keys: Vec<_> = self
            .stripes
            .rx
            .keys()
            .filter(|&&(id, base, n, _)| {
                id == h.channel_id && h.seq >= base && h.seq - base < u32::from(n)
            })
            .copied()
            .collect();
        for key in keys {
            self.rebuild(key, pid, now)?
        }
        Ok(())
    }
    pub(crate) fn repair(&mut self, pt: &[u8], pid: &str, now: f64) -> Result<(), &'static str> {
        if self.negotiated_caps & cap::STRIPE == 0
            || pt.len() < 14
            || pt.len() > self.cfg.mtu.outer_pmtu
        {
            return Err("invalid stream repair");
        }
        let sid = u32::from_be_bytes(pt[..4].try_into().unwrap());
        let base = u32::from_be_bytes(pt[4..8].try_into().unwrap());
        let n = u16::from_be_bytes([pt[8], pt[9]]);
        let (lane, row) = (pt[10], pt[11]);
        if !(1..=256).contains(&n) || lane as u16 >= n.div_ceil(128) || row >= 64 {
            return Err("stripe bounds");
        }
        let end = base.checked_add(n as u32).ok_or("stripe overflow")?;
        let next = self.streams.get(&sid).map_or(0, |s| s.next_rx_seq);
        if end <= next {
            return Ok(());
        }
        if base > next.saturating_add(self.cfg.path.max_inflight) {
            return Err("outside stream window");
        }
        let key = (sid, base, n, lane);
        if self.stripes.rx.len() >= 64 && !self.stripes.rx.contains_key(&key) {
            return Err("repair capacity");
        }
        let batch = self.stripes.rx.entry(key).or_default();
        batch.last = now;
        batch.parity.insert(row as usize, pt[12..].to_vec());
        self.rebuild(key, pid, now)
    }
    fn rebuild(&mut self, key: Key, pid: &str, now: f64) -> Result<(), &'static str> {
        let (sid, base, n, lane) = key;
        let seqs: Vec<_> = (lane as u32..n as u32)
            .step_by(n.div_ceil(128) as usize)
            .map(|i| base + i)
            .collect();
        let k = seqs.len();
        let missing: Vec<_> = (0..k)
            .filter(|&i| !self.stripes.sources.contains_key(&(sid, seqs[i])))
            .collect();
        let pending = self.stripes.rx.get_mut(&key).unwrap();
        pending.deficit = missing.len().saturating_sub(pending.parity.len());
        if pending.deficit > 0 {
            return Ok(());
        }
        let batch = self.stripes.rx.remove(&key).unwrap();
        if missing.is_empty() {
            return Ok(());
        }
        let mut input: BTreeMap<_, _> = seqs
            .iter()
            .enumerate()
            .filter_map(|(i, &s)| self.stripes.sources.get(&(sid, s)).map(|v| (i, v.clone())))
            .collect();
        for (r, p) in batch.parity {
            input.insert(k + r, p);
        }
        let decoded = ReedSolomonCodec::decode(k, &input).ok_or("invalid stripe")?;
        for i in missing {
            let sym = &decoded[i];
            let len = u16::from_be_bytes([sym[0], sym[1]]) as usize;
            let chunk = sym.get(2..2 + len).ok_or("invalid stripe length")?;
            let seq = seqs[i];
            let mut body = BearerHeader {
                channel_id: sid,
                seq,
                frag_idx: 0,
                frag_total: 1,
                pad_len: 0,
            }
            .pack()
            .to_vec();
            body.extend_from_slice(chunk);
            self.handle_stream_data(&body, pid, now)?;
            self.remember((sid, seq), symbol(chunk));
            self.metrics.record_loop_trigger("stripe", "recovered");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repair_history_has_three_limits() {
        let mut h = Stripes::default();
        for n in 0..65 {
            let bytes = if n < 64 { 1024 } else { 2 * 1024 * 1024 };
            h.expire(1., bytes);
            h.history.push_back(Saved {
                key: (n, 0, 2, 0),
                time: 1.,
                shards: vec![],
                bytes,
                next: 1,
            });
            h.bytes += bytes;
            assert_eq!(
                h.history.len(),
                if n < 64 { (n as usize + 1).min(32) } else { 1 }
            );
        }
        h.expire(2.5, 0);
        assert_eq!(h.bytes, 0);
        assert!(h.history.is_empty());
    }
}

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
    last: f64,
    parity: BTreeMap<usize, Vec<u8>>,
}
#[derive(Default)]
pub(crate) struct Stripes {
    tx: BTreeMap<u32, Batch>,
    sources: BTreeMap<(u32, u32), Vec<u8>>,
    order: VecDeque<(u32, u32)>,
    rx: BTreeMap<Key, Repairs>,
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
            for (row, parity) in ReedSolomonCodec::encode_parity(&shards, &rows) {
                let mut pt = sid.to_be_bytes().to_vec();
                pt.extend_from_slice(&batch.base.to_be_bytes());
                pt.extend_from_slice(&(n as u16).to_be_bytes());
                pt.extend_from_slice(&[lane as u8, row as u8]);
                pt.extend_from_slice(&parity);
                if self
                    .send_encrypted(MsgType::StreamRepair, &pt, &batch.path, now, "fec", false)
                    .is_none()
                {
                    self.metrics.record_loop_trigger("stripe", "budget");
                    break;
                }
                self.metrics.record_loop_trigger("stripe", "parity");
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
        if missing.len() > self.stripes.rx[&key].parity.len() {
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

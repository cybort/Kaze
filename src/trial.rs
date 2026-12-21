//! Independent one-way delivery measurements. A report may travel via
//! another active path, so return loss need not penalize the measured path.
use crate::{
    wire::{cap, MsgType},
    KazeSession,
};
#[derive(Default, Debug, Clone)]
pub struct Trial {
    next: f64,
    started: Option<f64>,
    sent: u32,
    received: u32,
    reported: u32,
    acknowledged: u32,
    last: Option<f64>,
    pub stale: bool,
}
impl KazeSession {
    pub(crate) fn trial_tick(&mut self, now: f64) {
        if self.negotiated_caps & (cap::MULTIPATH | cap::TRIAL) != (cap::MULTIPATH | cap::TRIAL) {
            return;
        }
        let mut send = Vec::new();
        for (id, p) in &mut self.path_mgr.paths {
            if !p.active
                || !matches!(p.carrier_type.as_str(), "udp" | "faketcp")
                || now < p.trial.next
            {
                continue;
            }
            let t = &mut p.trial;
            t.next = now + 0.25;
            if now - t.last.unwrap_or(*t.started.get_or_insert(now)) > (p.srtt_ms * 0.004).max(1.5)
                && !t.stale
            {
                t.stale = true;
                self.metrics.record_loop_trigger("path", "trial_timeout");
            }
            send.push((id.clone(), t.sent + 1));
        }
        for (pid, n) in send {
            let mut body = n.to_be_bytes().to_vec();
            body.extend_from_slice(&now.to_be_bytes());
            body.extend_from_slice(pid.as_bytes());
            if self
                .send_encrypted(MsgType::Trial, &body, &pid, now, "probe", false)
                .is_some()
            {
                self.path_mgr.paths.get_mut(&pid).unwrap().trial.sent = n;
            }
        }
    }
    pub(crate) fn trial_frame(
        &mut self,
        typ: MsgType,
        pt: &[u8],
        pid: &str,
        now: f64,
    ) -> Result<(), &'static str> {
        if self.negotiated_caps & (cap::TRIAL | cap::MULTIPATH) != (cap::TRIAL | cap::MULTIPATH)
            || pt.len() < 13
            || pt.len() > 80
        {
            return Err("invalid trial");
        }
        let n = u32::from_be_bytes(pt[..4].try_into().unwrap());
        if typ == MsgType::Trial {
            let p = self.path_mgr.paths.get_mut(pid).ok_or("unknown port")?;
            p.trial.received = p.trial.received.saturating_add(1);
            let mut report = pt.to_vec();
            report.extend_from_slice(&p.trial.received.to_be_bytes());
            self.send_encrypted(MsgType::TrialAck, &report, pid, now, "probe", false);
            let best = self.path_mgr.best_path().map(|p| p.path_id.clone());
            if let Some(other) = best.filter(|s| s != pid).or_else(|| {
                self.path_mgr
                    .paths
                    .values()
                    .find(|p| p.active && p.path_id != pid)
                    .map(|p| p.path_id.clone())
            }) {
                self.send_encrypted(MsgType::TrialAck, &report, &other, now, "probe", false);
            }
        } else {
            if pt.len() < 17 {
                return Err("short trial report");
            }
            let i = pt.len() - 4;
            let id = std::str::from_utf8(&pt[12..i]).map_err(|_| "bad path id")?;
            let count = u32::from_be_bytes(pt[i..].try_into().unwrap());
            let sent = f64::from_be_bytes(pt[4..12].try_into().unwrap());
            let p = self
                .path_mgr
                .paths
                .get_mut(id)
                .ok_or("unregistered trial")?;
            let t = &mut p.trial;
            if n <= t.reported {
                return Ok(());
            }
            if n > t.sent || count < t.acknowledged || !sent.is_finite() || sent > now || sent < 0.0
            {
                return Err("bad trial report");
            }
            let gap = n - t.reported;
            let loss = 1.0 - ((count - t.acknowledged).min(gap) as f64 / gap as f64);
            p.probe_loss = 0.75 * p.probe_loss + 0.25 * loss;
            t.reported = n;
            t.acknowledged = count;
            t.last = Some(now);
            t.stale = false;
            if id == pid {
                self.path_mgr
                    .record_rtt(id, (now - sent) * 1000., &mut self.metrics)
            }
        }
        Ok(())
    }
}

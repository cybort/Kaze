//! Fair, bounded admission to the shared session. Only the head of each
//! stream may be attempted, including its OPEN and half-close frames.
use super::{encode_stream_frame, KazeSession, StreamEvent};
use std::collections::{HashMap, VecDeque};
struct Frame {
    data: Vec<u8>,
    _credit: Option<tokio::sync::OwnedSemaphorePermit>,
}
#[derive(Default)]
pub(super) struct Dispatch {
    queues: HashMap<u32, VecDeque<Frame>>,
    ready: VecDeque<u32>,
    count: usize,
}
impl Dispatch {
    pub fn room(&self) -> bool {
        self.count < 256
    }
    pub fn push(&mut self, ev: StreamEvent) {
        let (sid, data, credit) = match ev {
            StreamEvent::Read(id, v, c) => (id, v, Some(c)),
            StreamEvent::Data(id, v) => (id, v, None),
            StreamEvent::Closed(id) => (id, Vec::new(), None),
            StreamEvent::Abort(_, _) => return,
        };
        let q = self.queues.entry(sid).or_default();
        if q.is_empty() {
            self.ready.push_back(sid)
        }
        q.push_back(Frame {
            data: encode_stream_frame(&data),
            _credit: credit,
        });
        self.count += 1;
    }
    pub fn pump(&mut self, s: &mut KazeSession, now: f64) {
        let mut stalled = 0;
        for _ in 0..64 {
            if stalled >= self.ready.len() {
                break;
            }
            let sid = self.ready.pop_front().unwrap();
            let q = self.queues.get_mut(&sid).unwrap();
            if s.send_stream(sid, &q[0].data, now) || s.streams.get(&sid).is_none_or(|st| st.failed)
            {
                q.pop_front();
                self.count -= 1;
                stalled = 0;
            } else {
                stalled += 1;
            }
            if q.is_empty() {
                self.queues.remove(&sid);
            } else {
                self.ready.push_back(sid);
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blocked_stream_does_not_hold_new_open() {
        let mut s = KazeSession::new(
            true,
            kaze::KazeConfig::new(vec![3; 32]).unwrap(),
            None,
            kaze::cap::ALL,
            false,
            None,
        );
        s.attach_carrier("p".into(), "udp".into());
        s.handshake_complete = true;
        s.negotiated_caps = kaze::cap::ALL;
        s.streams.insert(1, kaze::bearers::StreamBearer::new(1, 0));
        let mut d = Dispatch::default();
        let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        d.push(StreamEvent::Read(
            1,
            vec![7; 8192],
            permits.clone().try_acquire_owned().unwrap(),
        ));
        d.push(StreamEvent::Closed(1));
        d.push(StreamEvent::Data(2, b"OPEN".to_vec()));
        d.pump(&mut s, 1.);
        assert_eq!(d.count, 2);
        assert_eq!(permits.available_permits(), 0);
        assert_eq!(s.streams[&2].next_tx_seq, 1);
        s.streams.get_mut(&1).unwrap().window = 64;
        d.pump(&mut s, 1.1);
        assert_eq!(d.count, 0);
        assert_eq!(permits.available_permits(), 1);
        assert_eq!(
            s.streams[&1].in_flight.values().last().unwrap().payload,
            encode_stream_frame(&[])
        );
    }
}

#[tokio::test]
async fn outbound_source_family_is_enforced() {
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest = server.local_addr().unwrap().to_string();
    assert!(super::connect_target(&dest, Some("::1".parse().unwrap()))
        .await
        .is_err());
    let _stream = super::connect_target(&dest, Some("127.0.0.1".parse().unwrap()))
        .await
        .unwrap();
    assert_eq!(
        server.accept().await.unwrap().1.ip().to_string(),
        "127.0.0.1"
    );
}

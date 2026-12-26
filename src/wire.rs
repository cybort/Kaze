//! Protocol v2 wire framing and capability-bitmask negotiation.

pub const PROTOCOL_MAJOR: u8 = 2;
pub const MAGIC: [u8; 2] = *b"KZ";
pub const SESSION_HEADER_SIZE: usize = 24;
pub const FEC_HEADER_SIZE: usize = 12;
pub const BEARER_HEADER_SIZE: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    HandshakeInit = 0x01,
    HandshakeResp = 0x02,
    Finish = 3,
    Ready = 4,
    Bind = 5,
    DataDatagram = 0x10,
    DataStream = 0x11,
    FecParity = 0x12,
    HarqNack = 0x13,
    HarqRepair = 0x14,
    StreamAck = 0x15,
    DatagramTelemetry = 0x16,
    StreamRepair = 0x17,
    StripeNack = 0x1a,
    Trial = 0x18,
    TrialAck = 0x19,
    MigrateInit = 0x20,
    MigrateAck = 0x21,
    SizeProbe = 0x30,
    SizeProbeAck = 0x31,
    Keepalive = 0x40,
}

impl TryFrom<u8> for MsgType {
    type Error = &'static str;

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x01 => Ok(Self::HandshakeInit),
            0x02 => Ok(Self::HandshakeResp),
            3 => Ok(Self::Finish),
            4 => Ok(Self::Ready),
            5 => Ok(Self::Bind),
            0x10 => Ok(Self::DataDatagram),
            0x11 => Ok(Self::DataStream),
            0x12 => Ok(Self::FecParity),
            0x13 => Ok(Self::HarqNack),
            0x14 => Ok(Self::HarqRepair),
            0x15 => Ok(Self::StreamAck),
            0x16 => Ok(Self::DatagramTelemetry),
            0x17 => Ok(Self::StreamRepair),
            0x1a => Ok(Self::StripeNack),
            0x18 => Ok(Self::Trial),
            0x19 => Ok(Self::TrialAck),
            0x20 => Ok(Self::MigrateInit),
            0x21 => Ok(Self::MigrateAck),
            0x30 => Ok(Self::SizeProbe),
            0x31 => Ok(Self::SizeProbeAck),
            0x40 => Ok(Self::Keepalive),
            _ => Err("unknown msg_type"),
        }
    }
}

pub mod cap {
    pub const DATAGRAM: u32 = 1 << 0;
    pub const STREAM: u32 = 1 << 1;
    pub const FEC_RS: u32 = 1 << 2;
    pub const HARQ: u32 = 1 << 3;
    pub const SIZE_PROBE: u32 = 1 << 4;
    pub const MIGRATION: u32 = 1 << 5;
    pub const CAREFUL_RESUME: u32 = 1 << 6;
    pub const MULTIPATH: u32 = 1 << 7;
    pub const STRIPE: u32 = 1 << 8;
    pub const TRIAL: u32 = 1 << 9;
    pub const STRIPE_HARQ: u32 = 1 << 10;
    pub const ALL: u32 = ALL_V1 | STRIPE | TRIAL | STRIPE_HARQ;
    pub const ALL_V1: u32 =
        DATAGRAM | STREAM | FEC_RS | HARQ | SIZE_PROBE | MIGRATION | CAREFUL_RESUME | MULTIPATH;

    #[inline]
    pub fn negotiate(local: u32, remote: u32) -> u32 {
        local & remote & ALL
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionHeader {
    pub major: u8,
    pub msg_type: MsgType,
    pub session_id: u64,
    pub epoch: u32,
    pub pkt_num: u64,
}

impl SessionHeader {
    pub fn new(msg_type: MsgType, session_id: u64, epoch: u32, pkt_num: u64) -> Self {
        Self {
            major: PROTOCOL_MAJOR,
            msg_type,
            session_id,
            epoch,
            pkt_num,
        }
    }

    pub fn pack(&self) -> [u8; SESSION_HEADER_SIZE] {
        let mut buf = [0u8; SESSION_HEADER_SIZE];
        buf[0..2].copy_from_slice(&MAGIC);
        buf[2] = self.major;
        buf[3] = self.msg_type as u8;
        buf[4..12].copy_from_slice(&self.session_id.to_be_bytes());
        buf[12..16].copy_from_slice(&self.epoch.to_be_bytes());
        buf[16..24].copy_from_slice(&self.pkt_num.to_be_bytes());
        buf
    }

    pub fn unpack(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < SESSION_HEADER_SIZE {
            return Err("packet too short for SessionHeader");
        }
        if data[0..2] != MAGIC {
            return Err("invalid magic");
        }
        let major = data[2];
        let msg_type = MsgType::try_from(data[3])?;
        let session_id = u64::from_be_bytes(data[4..12].try_into().unwrap());
        let epoch = u32::from_be_bytes(data[12..16].try_into().unwrap());
        let pkt_num = u64::from_be_bytes(data[16..24].try_into().unwrap());
        if major != PROTOCOL_MAJOR || epoch == 0 || pkt_num == 0 {
            return Err("invalid session header");
        }
        Ok(Self {
            major,
            msg_type,
            session_id,
            epoch,
            pkt_num,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecHeader {
    pub group_id: u32,
    pub shard_idx: u16,
    pub k: u8,
    pub m: u8,
    pub orig_len: u16,
    pub flags: u16,
}

impl FecHeader {
    pub fn pack(&self) -> [u8; FEC_HEADER_SIZE] {
        let mut buf = [0u8; FEC_HEADER_SIZE];
        buf[0..4].copy_from_slice(&self.group_id.to_be_bytes());
        buf[4..6].copy_from_slice(&self.shard_idx.to_be_bytes());
        buf[6] = self.k;
        buf[7] = self.m;
        buf[8..10].copy_from_slice(&self.orig_len.to_be_bytes());
        buf[10..12].copy_from_slice(&self.flags.to_be_bytes());
        buf
    }

    pub fn unpack(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < FEC_HEADER_SIZE {
            return Err("truncated FecHeader");
        }
        Ok(Self {
            group_id: u32::from_be_bytes(data[0..4].try_into().unwrap()),
            shard_idx: u16::from_be_bytes(data[4..6].try_into().unwrap()),
            k: data[6],
            m: data[7],
            orig_len: u16::from_be_bytes(data[8..10].try_into().unwrap()),
            flags: u16::from_be_bytes(data[10..12].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BearerHeader {
    pub channel_id: u32,
    pub seq: u32,
    pub frag_idx: u8,
    pub frag_total: u8,
    pub pad_len: u16,
}

impl BearerHeader {
    pub fn pack(&self) -> [u8; BEARER_HEADER_SIZE] {
        let mut buf = [0u8; BEARER_HEADER_SIZE];
        buf[0..4].copy_from_slice(&self.channel_id.to_be_bytes());
        buf[4..8].copy_from_slice(&self.seq.to_be_bytes());
        buf[8] = self.frag_idx;
        buf[9] = self.frag_total;
        buf[10..12].copy_from_slice(&self.pad_len.to_be_bytes());
        buf
    }

    pub fn unpack(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < BEARER_HEADER_SIZE {
            return Err("truncated BearerHeader");
        }
        let channel_id = u32::from_be_bytes(data[0..4].try_into().unwrap());
        let seq = u32::from_be_bytes(data[4..8].try_into().unwrap());
        let frag_idx = data[8];
        let frag_total = data[9];
        let pad_len = u16::from_be_bytes(data[10..12].try_into().unwrap());
        if frag_total == 0
            || frag_idx >= frag_total
            || (pad_len as usize) > data.len() - BEARER_HEADER_SIZE
        {
            return Err("invalid bearer header");
        }
        Ok(Self {
            channel_id,
            seq,
            frag_idx,
            frag_total,
            pad_len,
        })
    }
}

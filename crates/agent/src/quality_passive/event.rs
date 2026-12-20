use crate::flow::FlowKey;

pub(super) struct Event {
    pub time: u64,
    pub first: u64,
    pub key: FlowKey,
    pub generation: u32,
    pub seq: u32,
    pub ack: u32,
    pub bytes: u32,
    pub question: u32,
    pub tx: u16,
    pub flags: u8,
    pub detail: u8,
}

impl Event {
    pub fn decode(data: &[u8]) -> Option<Self> {
        let data: &[u8; 88] = data.try_into().ok()?;
        let word = |i: usize| u32::from_ne_bytes(data[i..i + 4].try_into().unwrap());
        let key = FlowKey::try_from(&data[16..60]).ok()?;
        if !matches!(key.protocol, 6 | 17)
            || !matches!(key.hook, 1 | 2)
            || key.addresses().is_none()
            || word(84) != 0
        {
            return None;
        }
        Some(Self {
            time: u64::from_ne_bytes(data[..8].try_into().ok()?),
            first: u64::from_ne_bytes(data[8..16].try_into().ok()?),
            key,
            generation: word(60),
            seq: word(64),
            ack: word(68),
            bytes: word(72),
            question: word(76),
            tx: u16::from_ne_bytes(data[80..82].try_into().ok()?),
            flags: data[82],
            detail: data[83],
        })
    }
}

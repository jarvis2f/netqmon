use super::event::Event;
use crate::conntrack::{ConntrackContext, ConntrackEntry, FlowTuple};
use crate::normalization::{self, Direction, FlowScope};
use crate::topology::{NetworkPrefix, TopologyContext};
use sha2::{Digest as _, Sha256};

#[derive(Clone, Debug)]
pub struct Identity {
    pub quality_flow_id: [u8; 16],
    pub original: FlowTuple,
    pub nat: Option<ConntrackEntry>,
    pub segment: Option<NetworkPrefix>,
    pub ifindex: u32,
    pub direction: Direction,
    pub client_to_router: bool,
    pub generation: u32,
    pub first_seen_ns: u64,
}

impl Identity {
    pub(super) fn resolve(
        e: &Event,
        topology: &TopologyContext,
        ct: &ConntrackContext,
    ) -> Option<Self> {
        let flow = normalization::normalize(&e.key, topology, ct)?;
        let local = flow.scope == FlowScope::RouterLocal;
        let (client, port, server, service, up, segment) = if local {
            if e.key.protocol != 17 || flow.client_port != 53 || topology.is_local(flow.remote_addr)
            {
                return None;
            }
            let segment = topology.classify_address(flow.remote_addr).0?;
            if !segment.role.is_internal() {
                return None;
            }
            (
                flow.remote_addr,
                flow.remote_port,
                flow.client_addr,
                flow.client_port,
                flow.direction == Direction::Download,
                Some(segment.subnet),
            )
        } else {
            if flow.scope != FlowScope::Client {
                return None;
            }
            let up = flow.direction == Direction::Upload;
            (
                flow.client_addr,
                flow.client_port,
                flow.remote_addr,
                flow.remote_port,
                up,
                if up {
                    flow.source_segment
                } else {
                    flow.destination_segment
                },
            )
        };
        if e.key.protocol == 17 && (service != 53 || up == (e.flags & 128 != 0)) {
            return None;
        }
        let original = FlowTuple {
            protocol: e.key.protocol,
            source: client,
            source_port: port,
            destination: server,
            destination_port: service,
        };
        let hash = Sha256::new()
            .chain_update(e.key.bpf_key_bytes())
            .chain_update(e.first.to_be_bytes())
            .chain_update(
                if e.key.protocol == 17 {
                    e.time
                } else {
                    u64::from(e.seq)
                }
                .to_be_bytes(),
            )
            .chain_update(e.generation.to_be_bytes())
            .finalize();
        Some(Self {
            quality_flow_id: hash[..16].try_into().ok()?,
            original,
            nat: ct.resolve(&e.key),
            segment,
            ifindex: e.key.ifindex,
            direction: if up {
                Direction::Upload
            } else {
                Direction::Download
            },
            client_to_router: local,
            generation: e.generation,
            first_seen_ns: e.first,
        })
    }
}

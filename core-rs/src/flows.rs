//! Table de flux bidirectionnelle bornée.
//!
//! Elle ne sert pas encore aux règles d'Ōkami (les scans/floods travaillent
//! par source), mais c'est la base de l'inférence IA côté Rust : les mêmes
//! caractéristiques que `okami/ml.py` (octets et paquets par sens, durée,
//! drapeaux) sont accumulées ici, sans allocation par paquet au-delà de la
//! création du flux.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use crate::packet::PacketInfo;

pub type Endpoint = (IpAddr, u16);

/// Clé canonique : les deux extrémités sont triées, le sens est retrouvé
/// ensuite via `Flow::initiator`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: u8,
    pub a: Endpoint,
    pub b: Endpoint,
}

/// État d'un flux (sens initiateur / réponse, comme la version Python).
#[derive(Debug, Clone)]
pub struct Flow {
    pub key: FlowKey,
    pub initiator: Endpoint,
    pub first_seen: f64,
    pub last_seen: f64,
    pub up_pkts: u64,
    pub down_pkts: u64,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub syn_seen: bool,
    pub ack_seen: bool,
}

impl Flow {
    pub fn pkts(&self) -> u64 {
        self.up_pkts + self.down_pkts
    }

    pub fn bytes(&self) -> u64 {
        self.up_bytes + self.down_bytes
    }

    pub fn duration(&self) -> f64 {
        (self.last_seen - self.first_seen).max(0.0)
    }
}

/// Table de flux à éviction FIFO : la mémoire reste bornée même sous un
/// flot de scans (un flux par port source).
#[derive(Debug)]
pub struct FlowTable {
    max: usize,
    map: HashMap<FlowKey, Flow>,
    order: VecDeque<FlowKey>,
}

impl FlowTable {
    pub fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn get(&self, key: &FlowKey) -> Option<&Flow> {
        self.map.get(key)
    }

    /// Met à jour le flux du paquet ; `None` si le paquet n'a pas
    /// d'extrémités IP exploitables.
    pub fn observe(&mut self, pkt: &PacketInfo) -> Option<&mut Flow> {
        let src_ip = pkt.src_ip?;
        let dst_ip = pkt.dst_ip?;
        let proto = pkt.ip_proto?;
        let src: Endpoint = (src_ip, pkt.src_port.unwrap_or(0));
        let dst: Endpoint = (dst_ip, pkt.dst_port.unwrap_or(0));

        let (a, b) = if src <= dst { (src, dst) } else { (dst, src) };
        let key = FlowKey { proto, a, b };

        if !self.map.contains_key(&key) {
            if self.map.len() >= self.max {
                self.evict_one();
            }
            let initiator = choose_initiator(pkt, src, dst);
            self.map.insert(
                key.clone(),
                Flow {
                    key: key.clone(),
                    initiator,
                    first_seen: pkt.ts,
                    last_seen: pkt.ts,
                    up_pkts: 0,
                    down_pkts: 0,
                    up_bytes: 0,
                    down_bytes: 0,
                    syn_seen: false,
                    ack_seen: false,
                },
            );
            self.order.push_back(key.clone());
        }

        let flow = self.map.get_mut(&key)?;
        flow.last_seen = pkt.ts;
        if pkt.tcp_flags.is_some_and(|f| f & 0x02 != 0) {
            flow.syn_seen = true;
        }
        if pkt.tcp_flags.is_some_and(|f| f & 0x10 != 0) {
            flow.ack_seen = true;
        }
        if src == flow.initiator {
            flow.up_pkts += 1;
            flow.up_bytes += pkt.payload_len as u64;
        } else {
            flow.down_pkts += 1;
            flow.down_bytes += pkt.payload_len as u64;
        }
        Some(flow)
    }

    fn evict_one(&mut self) {
        while let Some(key) = self.order.pop_front() {
            if self.map.remove(&key).is_some() {
                return;
            }
        }
    }
}

/// Initiateur : le SYN pur s'il existe, sinon le port le plus élevé
/// (port éphémère côté client) — même heuristique que `okami/ml.py`.
fn choose_initiator(pkt: &PacketInfo, src: Endpoint, dst: Endpoint) -> Endpoint {
    let pure_syn = pkt.ip_proto == Some(6)
        && pkt
            .tcp_flags
            .is_some_and(|f| f & 0x02 != 0 && f & 0x10 == 0);
    if pure_syn || src.1 > dst.1 {
        src
    } else {
        dst
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{parse, LinkType};

    fn syn(src: &str, dst: &str, sport: u16, dport: u16, ts: f64) -> crate::packet::PacketInfo {
        let data = crate::testutil::eth_ipv4_tcp(src, dst, sport, dport, 0x02, &[]);
        parse(LinkType::Ethernet, &data, ts, data.len())
    }

    #[test]
    fn flux_bidirectionnel_et_borne() {
        let mut table = FlowTable::new(2);
        let a = syn("10.0.0.1", "10.0.0.2", 40000, 80, 1.0);
        table.observe(&a);
        assert_eq!(table.len(), 1);
        let flow = table.get(&FlowKey {
            proto: 6,
            a: ("10.0.0.1".parse().unwrap(), 40000),
            b: ("10.0.0.2".parse().unwrap(), 80),
        });
        assert!(flow.is_some());
        let flow = flow.unwrap();
        assert_eq!(flow.initiator.1, 40000);
        assert!(flow.syn_seen);

        // Deux autres flux chassent le premier (max = 2).
        table.observe(&syn("10.0.0.3", "10.0.0.4", 40001, 80, 2.0));
        table.observe(&syn("10.0.0.5", "10.0.0.6", 40002, 80, 3.0));
        assert_eq!(table.len(), 2);
    }
}

//! Dissection des en-têtes réseau vers une structure plate.
//!
//! On ne construit aucun objet riche : une seule [`PacketInfo`] par paquet,
//! remplie par des accès indexés bornés. C'est ce qui permet d'aller vite
//! (pas d'allocation par couche, pas de graphe d'objets comme Scapy).
//!
//! Les captures tronquées ne sont pas une erreur : [`parse`] retourne
//! toujours une structure, avec `malformed = true` si un en-tête annoncé
//! dépasse les octets disponibles. Les compteurs restent justes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Type de lien d'une capture (`pcap`/`pcapng`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    /// Ethernet II (LINKTYPE_ETHERNET = 1).
    Ethernet,
    /// IPv4/IPv6 brut, sans en-tête de lien (LINKTYPE_RAW = 101).
    RawIp,
    /// BSD loopback : famille sur 4 octets puis IP (LINKTYPE_NULL = 0).
    Null,
    /// Linux cooked capture v1 (LINKTYPE_LINUX_SLL = 113).
    LinuxSll,
    /// Type inconnu (conservé pour l'affichage).
    Other(u32),
}

impl LinkType {
    pub fn from_u32(value: u32) -> Self {
        match value {
            1 => Self::Ethernet,
            101 => Self::RawIp,
            0 => Self::Null,
            113 => Self::LinuxSll,
            other => Self::Other(other),
        }
    }

    pub fn as_u32(self) -> u32 {
        match self {
            Self::Ethernet => 1,
            Self::RawIp => 101,
            Self::Null => 0,
            Self::LinuxSll => 113,
            Self::Other(other) => other,
        }
    }
}

/// Vue plate d'un paquet, indépendante de la couche de capture.
#[derive(Debug, Clone)]
pub struct PacketInfo {
    pub ts: f64,
    pub linktype: LinkType,
    pub caplen: usize,
    pub wirelen: usize,
    pub malformed: bool,

    pub ethertype: u16,
    pub vlan: Option<u16>,
    pub src_mac: Option<[u8; 6]>,
    pub dst_mac: Option<[u8; 6]>,

    pub ip_version: Option<u8>,
    pub ip_proto: Option<u8>,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,

    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<u8>,
    pub tcp_seq: Option<u32>,
    pub tcp_ack: Option<u32>,
    pub icmp_type: Option<u8>,
    pub payload_len: usize,

    pub arp_op: Option<u16>,
    pub arp_sender_ip: Option<Ipv4Addr>,
    pub arp_target_ip: Option<Ipv4Addr>,
}

impl PacketInfo {
    fn new(ts: f64, linktype: LinkType, caplen: usize, wirelen: usize) -> Self {
        Self {
            ts,
            linktype,
            caplen,
            wirelen,
            malformed: false,
            ethertype: 0,
            vlan: None,
            src_mac: None,
            dst_mac: None,
            ip_version: None,
            ip_proto: None,
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            tcp_seq: None,
            tcp_ack: None,
            icmp_type: None,
            payload_len: 0,
            arp_op: None,
            arp_sender_ip: None,
            arp_target_ip: None,
        }
    }

    pub fn is_tcp(&self) -> bool {
        self.ip_proto == Some(6) && self.src_port.is_some()
    }

    pub fn is_udp(&self) -> bool {
        self.ip_proto == Some(17) && self.src_port.is_some()
    }

    pub fn is_icmp(&self) -> bool {
        self.ip_proto == Some(1)
    }
}

/// Dissèque un paquet. Ne panique jamais, même sur des octets arbitraires.
pub fn parse(linktype: LinkType, data: &[u8], ts: f64, wirelen: usize) -> PacketInfo {
    let mut info = PacketInfo::new(ts, linktype, data.len(), wirelen);
    let ok = match linktype {
        LinkType::Ethernet => parse_ethernet(&mut info, data),
        LinkType::RawIp => parse_network(&mut info, data),
        LinkType::Null => {
            if data.len() >= 4 {
                parse_network(&mut info, &data[4..])
            } else {
                false
            }
        }
        LinkType::LinuxSll => parse_linux_sll(&mut info, data),
        LinkType::Other(_) => false,
    };
    if !ok {
        info.malformed = true;
    }
    info
}

fn be16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn parse_ethernet(info: &mut PacketInfo, data: &[u8]) -> bool {
    if data.len() < 14 {
        return false;
    }
    let mut dst = [0u8; 6];
    dst.copy_from_slice(&data[0..6]);
    let mut src = [0u8; 6];
    src.copy_from_slice(&data[6..12]);
    info.dst_mac = Some(dst);
    info.src_mac = Some(src);

    let mut ethertype = be16(&data[12..14]);
    let mut offset = 14;
    // VLAN 802.1Q / QinQ : on traverse les étiquettes pour atteindre l'IP.
    while matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
        if data.len() < offset + 4 {
            return false;
        }
        info.vlan = Some(be16(&data[offset..offset + 2]) & 0x0FFF);
        ethertype = be16(&data[offset + 2..offset + 4]);
        offset += 4;
    }
    info.ethertype = ethertype;
    parse_ethertype(info, ethertype, &data[offset..])
}

fn parse_linux_sll(info: &mut PacketInfo, data: &[u8]) -> bool {
    // En-tête SLL v1 : 16 octets, protocole en 14..16.
    if data.len() < 16 {
        return false;
    }
    let ethertype = be16(&data[14..16]);
    info.ethertype = ethertype;
    parse_ethertype(info, ethertype, &data[16..])
}

fn parse_ethertype(info: &mut PacketInfo, ethertype: u16, payload: &[u8]) -> bool {
    match ethertype {
        0x0800 => parse_ipv4(info, payload),
        0x86DD => parse_ipv6(info, payload),
        0x0806 => parse_arp(info, payload),
        // Trame valide mais protocole non analysé (LLDP, STP…) : pas une
        // erreur, on la compte simplement comme « autre ».
        _ => true,
    }
}

fn parse_network(info: &mut PacketInfo, data: &[u8]) -> bool {
    match data.first().map(|b| b >> 4) {
        Some(4) => parse_ipv4(info, data),
        Some(6) => parse_ipv6(info, data),
        _ => false,
    }
}

fn parse_ipv4(info: &mut PacketInfo, data: &[u8]) -> bool {
    if data.len() < 20 || data[0] >> 4 != 4 {
        return false;
    }
    let ihl = usize::from(data[0] & 0x0F) * 4;
    if ihl < 20 || data.len() < ihl {
        return false;
    }
    let total_len = usize::from(be16(&data[2..4]));
    if total_len < ihl {
        return false;
    }
    info.ethertype = 0x0800;
    info.ip_version = Some(4);
    info.ip_proto = Some(data[9]);
    info.src_ip = Some(IpAddr::V4(Ipv4Addr::new(
        data[12], data[13], data[14], data[15],
    )));
    info.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(
        data[16], data[17], data[18], data[19],
    )));
    // Une capture peut être tronquée : on borne à ce qui est réellement là.
    let end = (total_len).min(data.len());
    parse_l4(info, &data[ihl..end], data[9]);
    true
}

fn parse_ipv6(info: &mut PacketInfo, data: &[u8]) -> bool {
    if data.len() < 40 || data[0] >> 4 != 6 {
        return false;
    }
    let payload_len = usize::from(be16(&data[4..6]));
    let next_header = data[6];
    let mut src = [0u8; 16];
    src.copy_from_slice(&data[8..24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&data[24..40]);
    info.ethertype = 0x86DD;
    info.ip_version = Some(6);
    info.ip_proto = Some(next_header);
    info.src_ip = Some(IpAddr::V6(Ipv6Addr::from(src)));
    info.dst_ip = Some(IpAddr::V6(Ipv6Addr::from(dst)));
    let end = (40 + payload_len).min(data.len());
    parse_l4(info, &data[40..end], next_header);
    true
}

fn parse_l4(info: &mut PacketInfo, l4: &[u8], proto: u8) {
    match proto {
        6 => {
            if l4.len() < 20 {
                return;
            }
            info.src_port = Some(be16(&l4[0..2]));
            info.dst_port = Some(be16(&l4[2..4]));
            info.tcp_seq = Some(be32(&l4[4..8]));
            info.tcp_ack = Some(be32(&l4[8..12]));
            let data_offset = usize::from(l4[12] >> 4) * 4;
            let data_offset = data_offset.max(20);
            info.tcp_flags = Some(l4[13]);
            info.payload_len = l4.len().saturating_sub(data_offset);
        }
        17 => {
            if l4.len() < 8 {
                return;
            }
            info.src_port = Some(be16(&l4[0..2]));
            info.dst_port = Some(be16(&l4[2..4]));
            let udp_len = usize::from(be16(&l4[4..6]));
            let available = l4.len().saturating_sub(8);
            info.payload_len = udp_len.saturating_sub(8).min(available);
        }
        1 | 58 => {
            if let Some(first) = l4.first() {
                info.icmp_type = Some(*first);
            }
            info.payload_len = l4.len();
        }
        _ => {}
    }
}

fn parse_arp(info: &mut PacketInfo, data: &[u8]) -> bool {
    // ARP pour Ethernet/IPv4 : 8 octets fixes + 2*(6+4) adresses = 28.
    if data.len() < 8 {
        return false;
    }
    info.ethertype = 0x0806;
    info.arp_op = Some(be16(&data[6..8]));
    let hlen = usize::from(data[4]);
    let plen = usize::from(data[5]);
    if data.len() < 8 + 2 * (hlen + plen) {
        return false;
    }
    if hlen == 6 && plen == 4 && be16(&data[0..2]) == 1 && be16(&data[2..4]) == 0x0800 {
        let spa = Ipv4Addr::new(data[14], data[15], data[16], data[17]);
        let tpa = Ipv4Addr::new(data[24], data[25], data[26], data[27]);
        info.arp_sender_ip = Some(spa);
        info.arp_target_ip = Some(tpa);
        info.src_ip = Some(IpAddr::V4(spa));
        info.dst_ip = Some(IpAddr::V4(tpa));
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_tcp_syn() -> Vec<u8> {
        let mut p = Vec::new();
        // Ethernet
        p.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]); // dst
        p.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]); // src
        p.extend_from_slice(&0x0800u16.to_be_bytes());
        // IPv4
        p.push(0x45);
        p.push(0);
        p.extend_from_slice(&40u16.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0x40, 0]);
        p.push(64);
        p.push(6);
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(&[10, 0, 0, 1]);
        p.extend_from_slice(&[10, 0, 0, 2]);
        // TCP
        p.extend_from_slice(&1234u16.to_be_bytes());
        p.extend_from_slice(&80u16.to_be_bytes());
        p.extend_from_slice(&1u32.to_be_bytes());
        p.extend_from_slice(&0u32.to_be_bytes());
        p.push(0x50);
        p.push(0x02); // SYN
        p.extend_from_slice(&[0x04, 0x00, 0, 0, 0, 0]);
        p
    }

    #[test]
    fn parse_ether_ipv4_tcp() {
        let data = ipv4_tcp_syn();
        let info = parse(LinkType::Ethernet, &data, 1.5, data.len());
        assert!(!info.malformed);
        assert_eq!(info.src_ip, Some("10.0.0.1".parse().unwrap()));
        assert_eq!(info.dst_ip, Some("10.0.0.2".parse().unwrap()));
        assert_eq!(info.src_port, Some(1234));
        assert_eq!(info.dst_port, Some(80));
        assert_eq!(info.tcp_flags, Some(0x02));
        assert!(info.is_tcp());
    }

    #[test]
    fn vlan_est_traverse() {
        let mut data = Vec::new();
        data.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        data.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        data.extend_from_slice(&0x8100u16.to_be_bytes());
        data.extend_from_slice(&[0x00, 0x2A]); // VLAN 42
        data.extend_from_slice(&0x0800u16.to_be_bytes());
        data.extend_from_slice(&ipv4_tcp_syn()[14..]);
        let info = parse(LinkType::Ethernet, &data, 0.0, data.len());
        assert_eq!(info.vlan, Some(42));
        assert_eq!(info.dst_port, Some(80));
    }

    #[test]
    fn capture_tronquee_ne_panique_pas() {
        let data = [0u8; 10];
        let info = parse(LinkType::Ethernet, &data, 0.0, 10);
        assert!(info.malformed);
        assert!(info.src_ip.is_none());
    }

    #[test]
    fn ipv6_udp() {
        let mut p = Vec::new();
        p.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        p.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        p.extend_from_slice(&0x86DDu16.to_be_bytes());
        p.push(0x60);
        p.extend_from_slice(&[0, 0, 0]);
        p.extend_from_slice(&8u16.to_be_bytes()); // payload len
        p.push(17); // UDP
        p.push(64);
        p.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p.extend_from_slice(&53u16.to_be_bytes());
        p.extend_from_slice(&5353u16.to_be_bytes());
        p.extend_from_slice(&8u16.to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        let info = parse(LinkType::Ethernet, &p, 0.0, p.len());
        assert!(!info.malformed);
        assert_eq!(info.ip_version, Some(6));
        assert_eq!(info.src_port, Some(53));
        assert!(info.is_udp());
    }
}

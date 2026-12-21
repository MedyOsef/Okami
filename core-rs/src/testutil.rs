//! Constructeurs de paquets pour les tests unitaires (jamais compilés en
//! dehors de `cfg(test)`).
//!
//! Les en-têtes sont minimaux : la dissection et les détecteurs ne vérifient
//! ni les sommes de contrôle ni le contenu applicatif, seuls les champs de
//! routage et les drapeaux comptent.

use std::net::Ipv4Addr;

fn ipv4_header(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4_len: usize) -> Vec<u8> {
    let total = 20 + l4_len;
    let mut h = Vec::with_capacity(20);
    h.push(0x45);
    h.push(0);
    h.extend_from_slice(&(total as u16).to_be_bytes());
    h.extend_from_slice(&[0, 0, 0x40, 0]); // id + DF
    h.push(64);
    h.push(proto);
    h.extend_from_slice(&[0, 0]); // checksum (non validé)
    h.extend_from_slice(&src.octets());
    h.extend_from_slice(&dst.octets());
    h
}

fn ethernet(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(14 + payload.len());
    p.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]); // dst
    p.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]); // src
    p.extend_from_slice(&ethertype.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

fn parse_ipv4(s: &str) -> Ipv4Addr {
    s.parse().expect("adresse IPv4 de test invalide")
}

pub fn eth_ipv4_tcp(
    src: &str,
    dst: &str,
    sport: u16,
    dport: u16,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20 + payload.len());
    tcp.extend_from_slice(&sport.to_be_bytes());
    tcp.extend_from_slice(&dport.to_be_bytes());
    tcp.extend_from_slice(&1u32.to_be_bytes()); // seq
    tcp.extend_from_slice(&0u32.to_be_bytes()); // ack
    tcp.push(0x50); // data offset 5
    tcp.push(flags);
    tcp.extend_from_slice(&[0x04, 0x00, 0, 0, 0, 0]);
    tcp.extend_from_slice(payload);

    let ip = ipv4_header(parse_ipv4(src), parse_ipv4(dst), 6, tcp.len());
    let mut payload = ip;
    payload.extend_from_slice(&tcp);
    ethernet(0x0800, &payload)
}

pub fn eth_ipv4_udp(src: &str, dst: &str, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);

    let ip = ipv4_header(parse_ipv4(src), parse_ipv4(dst), 17, udp.len());
    let mut payload = ip;
    payload.extend_from_slice(&udp);
    ethernet(0x0800, &payload)
}

pub fn eth_ipv4_icmp(src: &str, dst: &str, icmp_type: u8) -> Vec<u8> {
    let mut icmp = Vec::with_capacity(8);
    icmp.push(icmp_type);
    icmp.push(0);
    icmp.extend_from_slice(&[0, 0]); // checksum
    icmp.extend_from_slice(&[0, 1, 0, 1]); // id + seq

    let ip = ipv4_header(parse_ipv4(src), parse_ipv4(dst), 1, icmp.len());
    let mut payload = ip;
    payload.extend_from_slice(&icmp);
    ethernet(0x0800, &payload)
}

pub fn eth_arp(op: u16, sender: &str, target: &str) -> Vec<u8> {
    let spa = parse_ipv4(sender);
    let tpa = parse_ipv4(target);
    let mut arp = Vec::with_capacity(28);
    arp.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
    arp.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    arp.push(6); // hlen
    arp.push(4); // plen
    arp.extend_from_slice(&op.to_be_bytes());
    arp.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]); // sha
    arp.extend_from_slice(&spa.octets());
    arp.extend_from_slice(&[0u8; 6]); // tha
    arp.extend_from_slice(&tpa.octets());
    ethernet(0x0806, &arp)
}

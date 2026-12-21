//! Helpers partagés par les tests d'intégration : construction de paquets
//! et écriture de captures `.pcap`/`.pcapng` temporaires.
#![allow(dead_code)]

use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn ipv4(s: &str) -> Ipv4Addr {
    s.parse().expect("adresse IPv4 de test invalide")
}

fn ipv4_header(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4_len: usize) -> Vec<u8> {
    let total = 20 + l4_len;
    let mut h = Vec::with_capacity(20);
    h.push(0x45);
    h.push(0);
    h.extend_from_slice(&(total as u16).to_be_bytes());
    h.extend_from_slice(&[0, 0, 0x40, 0]);
    h.push(64);
    h.push(proto);
    h.extend_from_slice(&[0, 0]);
    h.extend_from_slice(&src.octets());
    h.extend_from_slice(&dst.octets());
    h
}

fn ethernet(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(14 + payload.len());
    p.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    p.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
    p.extend_from_slice(&ethertype.to_be_bytes());
    p.extend_from_slice(payload);
    p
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
    tcp.extend_from_slice(&1u32.to_be_bytes());
    tcp.extend_from_slice(&0u32.to_be_bytes());
    tcp.push(0x50);
    tcp.push(flags);
    tcp.extend_from_slice(&[0x04, 0x00, 0, 0, 0, 0]);
    tcp.extend_from_slice(payload);

    let mut ip = ipv4_header(ipv4(src), ipv4(dst), 6, tcp.len());
    ip.extend_from_slice(&tcp);
    ethernet(0x0800, &ip)
}

pub fn eth_ipv4_udp(src: &str, dst: &str, sport: u16, dport: u16) -> Vec<u8> {
    let mut udp = Vec::with_capacity(8);
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&8u16.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);

    let mut ip = ipv4_header(ipv4(src), ipv4(dst), 17, udp.len());
    ip.extend_from_slice(&udp);
    ethernet(0x0800, &ip)
}

/// Écrit une capture pcap classique (little-endian, microsecondes).
pub fn write_classic_pcap(path: &Path, packets: &[(f64, Vec<u8>)]) {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65_535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
    for (ts, packet) in packets {
        let sec = ts.floor() as u32;
        let usec = ((ts - f64::from(sec)) * 1_000_000.0).round() as u32;
        out.extend_from_slice(&sec.to_le_bytes());
        out.extend_from_slice(&usec.to_le_bytes());
        out.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        out.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        out.extend_from_slice(packet);
    }
    write_file(path, &out);
}

/// Écrit une capture pcapng minimale : SHB + IDB + un EPB par paquet.
pub fn write_pcapng(path: &Path, packets: &[(f64, Vec<u8>)]) {
    let mut out = Vec::new();
    // Section Header Block
    out.extend_from_slice(&0x0A0D_0D0Au32.to_le_bytes());
    out.extend_from_slice(&28u32.to_le_bytes());
    out.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(-1i64).to_le_bytes());
    out.extend_from_slice(&28u32.to_le_bytes());
    // Interface Description Block (Ethernet, 65535 octets)
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&20u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&65_535u32.to_le_bytes());
    out.extend_from_slice(&20u32.to_le_bytes());
    for (ts, packet) in packets {
        let ticks = (ts * 1_000_000.0).round() as u64;
        let padded = (packet.len() + 3) & !3;
        let total = (32 + padded) as u32;
        out.extend_from_slice(&6u32.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&((ticks >> 32) as u32).to_le_bytes());
        out.extend_from_slice(&((ticks & 0xFFFF_FFFF) as u32).to_le_bytes());
        out.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        out.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        out.extend_from_slice(packet);
        out.resize(out.len() + padded - packet.len(), 0);
        out.extend_from_slice(&total.to_le_bytes());
    }
    write_file(path, &out);
}

fn write_file(path: &Path, content: &[u8]) {
    let mut file = fs::File::create(path).expect("création du fichier de test");
    file.write_all(content)
        .expect("écriture du fichier de test");
}

/// Répertoire temporaire unique pour un test.
pub fn temp_dir(tag: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("okami-core-{tag}-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("création du répertoire temporaire");
    dir
}

pub fn cleanup(dir: &Path) {
    let _ = fs::remove_dir_all(dir);
}

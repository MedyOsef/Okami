//! Chaîne complète : capture → lecture → détection, sur les deux formats.

mod common;

use std::collections::HashSet;

use common::{cleanup, eth_ipv4_tcp, eth_ipv4_udp, temp_dir, write_classic_pcap, write_pcapng};
use okami_core::{run_pcap_file, LinkType, PcapReader, RuleConfig};

fn syn_scan(n: usize) -> Vec<(f64, Vec<u8>)> {
    (0..n)
        .map(|i| {
            (
                f64::from(i as u32) * 0.01,
                eth_ipv4_tcp(
                    "203.0.113.7",
                    "10.0.0.9",
                    (40_000 + i) as u16,
                    80,
                    0x02,
                    &[],
                ),
            )
        })
        .collect()
}

#[test]
fn scan_syn_detecte_sur_pcap_classique() {
    let dir = temp_dir("pcap");
    let path = dir.join("scan.pcap");
    write_classic_pcap(&path, &syn_scan(25));

    let report = run_pcap_file(&path, RuleConfig::default(), HashSet::new()).unwrap();
    assert_eq!(report.stats.packets, 25);
    assert_eq!(report.stats.tcp, 25);
    assert!(
        report.alerts.iter().any(|a| a.kind == "scan_syn"),
        "alertes : {:?}",
        report.alerts.iter().map(|a| a.kind).collect::<Vec<_>>()
    );

    cleanup(&dir);
}

#[test]
fn scan_fin_detecte_sur_pcapng() {
    let dir = temp_dir("pcapng");
    let path = dir.join("scan.pcapng");
    let packets: Vec<(f64, Vec<u8>)> = (0..5)
        .map(|i| {
            (
                f64::from(i as u32) * 0.1,
                eth_ipv4_tcp(
                    "203.0.113.8",
                    "10.0.0.9",
                    (41_000 + i) as u16,
                    80,
                    0x01,
                    &[],
                ),
            )
        })
        .collect();
    write_pcapng(&path, &packets);

    let report = run_pcap_file(&path, RuleConfig::default(), HashSet::new()).unwrap();
    assert_eq!(report.stats.packets, 5);
    assert!(report.alerts.iter().any(|a| a.kind == "scan_fin"));

    cleanup(&dir);
}

#[test]
fn source_locale_exclue_de_bout_en_bout() {
    let dir = temp_dir("local");
    let path = dir.join("local.pcap");
    write_classic_pcap(&path, &syn_scan(25));
    let local = ["203.0.113.7".parse().unwrap()].into_iter().collect();

    let report = run_pcap_file(&path, RuleConfig::default(), local).unwrap();
    assert_eq!(report.stats.packets, 25);
    assert!(!report.alerts.iter().any(|a| a.kind == "scan_syn"));

    cleanup(&dir);
}

#[test]
fn flood_udp_detecte() {
    let dir = temp_dir("flood");
    let path = dir.join("flood.pcap");
    let mut packets = Vec::new();
    for i in 0..1_000 {
        packets.push((
            f64::from(i) / 2_000.0,
            eth_ipv4_udp("203.0.113.50", "10.0.0.9", 50_000, 53),
        ));
    }
    write_classic_pcap(&path, &packets);

    let report = run_pcap_file(&path, RuleConfig::default(), HashSet::new()).unwrap();
    assert!(report.alerts.iter().any(|a| a.kind == "udp_flood"));

    cleanup(&dir);
}

#[test]
fn lecteur_pcapng_public() {
    let dir = temp_dir("reader");
    let path = dir.join("deux.pcapng");
    write_pcapng(
        &path,
        &[
            (
                1.0,
                eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 1234, 80, 0x02, &[]),
            ),
            (
                2.0,
                eth_ipv4_tcp("10.0.0.3", "10.0.0.4", 1235, 443, 0x10, &[]),
            ),
        ],
    );
    let records: Vec<_> = PcapReader::open(&path)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].linktype, LinkType::Ethernet);
    assert!((records[1].ts - 2.0).abs() < 1e-6);

    cleanup(&dir);
}

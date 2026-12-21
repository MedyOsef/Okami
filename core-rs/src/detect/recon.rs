//! Reconnaissance : scan UDP, balayage ICMP, découverte ARP, probes port 0.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr};

use super::Alert;
use crate::config::RuleConfig;
use crate::packet::PacketInfo;
use crate::util::format_utc;

/// Valeurs distinctes observées dans une fenêtre glissante.
///
/// Reproduit la sémantique de `_track` côté Python (une valeur ne compte
/// qu'à partir de sa **première** occurrence et les doublons sont ignorés)
/// mais en temps constant amorti au lieu de re-filtrer toute la liste.
#[derive(Debug)]
struct DistinctWindow<T> {
    order: VecDeque<(f64, T)>,
    first: HashMap<T, f64>,
}

impl<T: Copy + Eq + Hash> DistinctWindow<T> {
    fn record(&mut self, ts: f64, value: T, window: f64) -> usize {
        if let std::collections::hash_map::Entry::Vacant(slot) = self.first.entry(value) {
            slot.insert(ts);
            self.order.push_back((ts, value));
        }
        while let Some((old_ts, old_value)) = self.order.front().copied() {
            if ts - old_ts <= window {
                break;
            }
            self.order.pop_front();
            if self.first.get(&old_value) == Some(&old_ts) {
                self.first.remove(&old_value);
            }
        }
        self.first.len()
    }
}

impl<T> Default for DistinctWindow<T> {
    fn default() -> Self {
        Self {
            order: VecDeque::new(),
            first: HashMap::new(),
        }
    }
}

pub struct ReconDetector {
    /// Source -> ports de destination distincts.
    udp_ports: HashMap<IpAddr, DistinctWindow<u16>>,
    /// Source -> hôtes ICMP distincts.
    icmp_hosts: HashMap<IpAddr, DistinctWindow<IpAddr>>,
    /// Source -> cibles ARP distinctes.
    arp_hosts: HashMap<IpAddr, DistinctWindow<Ipv4Addr>>,
    /// Source -> horodatages des probes port 0.
    port0: HashMap<IpAddr, VecDeque<f64>>,
    /// Cooldown partagé entre les quatre signaux, par source.
    cooldown: HashMap<IpAddr, f64>,
    since_purge: u32,
}

impl ReconDetector {
    pub fn new() -> Self {
        Self {
            udp_ports: HashMap::new(),
            icmp_hosts: HashMap::new(),
            arp_hosts: HashMap::new(),
            port0: HashMap::new(),
            cooldown: HashMap::new(),
            since_purge: 0,
        }
    }

    pub fn feed(
        &mut self,
        pkt: &PacketInfo,
        cfg: &RuleConfig,
        local_srcs: &std::collections::HashSet<IpAddr>,
        out: &mut Vec<Alert>,
    ) {
        // --- Découverte ARP (who-has) ----------------------------------
        if pkt.ethertype == 0x0806 && pkt.arp_op == Some(1) {
            if let (Some(sender), Some(target)) = (pkt.arp_sender_ip, pkt.arp_target_ip) {
                let src = IpAddr::V4(sender);
                if !local_srcs.contains(&src) {
                    let count = self
                        .arp_hosts
                        .entry(src)
                        .or_default()
                        .record(pkt.ts, target, cfg.window);
                    if count >= cfg.arp_threshold {
                        if let Some(alert) = self.alert(
                            "arp_recon",
                            src,
                            IpAddr::V4(target),
                            "Découverte ARP",
                            format!("{count} cibles"),
                            pkt.ts,
                            cfg,
                        ) {
                            out.push(alert);
                        }
                    }
                }
            }
        }

        let (src, dst) = match (pkt.src_ip, pkt.dst_ip) {
            (Some(src), Some(dst)) => (src, dst),
            _ => {
                self.maybe_purge(pkt.ts, cfg);
                return;
            }
        };
        if local_srcs.contains(&src) {
            self.maybe_purge(pkt.ts, cfg);
            return;
        }

        if pkt.is_udp() {
            let dport = pkt.dst_port.unwrap_or(0);
            let count = self
                .udp_ports
                .entry(src)
                .or_default()
                .record(pkt.ts, dport, cfg.window);
            if count >= cfg.udp_threshold {
                if let Some(alert) = self.alert(
                    "udp_scan",
                    src,
                    dst,
                    "Scan UDP",
                    format!("{count} ports différents"),
                    pkt.ts,
                    cfg,
                ) {
                    out.push(alert);
                }
            }
        } else if pkt.is_icmp() && pkt.icmp_type == Some(8) {
            let count = self
                .icmp_hosts
                .entry(src)
                .or_default()
                .record(pkt.ts, dst, cfg.window);
            if count >= cfg.icmp_threshold {
                if let Some(alert) = self.alert(
                    "icmp_sweep",
                    src,
                    dst,
                    "Balayage ICMP",
                    format!("{count} hôtes différents"),
                    pkt.ts,
                    cfg,
                ) {
                    out.push(alert);
                }
            }
        }

        if pkt.is_tcp() && (pkt.src_port == Some(0) || pkt.dst_port == Some(0)) {
            let count = {
                let stamps = self.port0.entry(src).or_default();
                stamps.push_back(pkt.ts);
                while stamps.front().is_some_and(|t| pkt.ts - *t > cfg.window) {
                    stamps.pop_front();
                }
                stamps.len()
            };
            if count >= cfg.port0_threshold {
                if let Some(alert) = self.alert(
                    "port0",
                    src,
                    dst,
                    "Probe port 0",
                    format!("{count} paquets"),
                    pkt.ts,
                    cfg,
                ) {
                    out.push(alert);
                }
            }
        }

        self.maybe_purge(pkt.ts, cfg);
    }

    // Une alerte a besoin de son type, de ses deux adresses, d'un libellé,
    // d'un détail, de l'horodatage et de la config : les regrouper dans une
    // structure de passage ne gagnerait rien ici.
    #[allow(clippy::too_many_arguments)]
    fn alert(
        &mut self,
        kind: &'static str,
        src: IpAddr,
        dst: IpAddr,
        what: &str,
        detail: String,
        ts: f64,
        cfg: &RuleConfig,
    ) -> Option<Alert> {
        if let Some(last) = self.cooldown.get(&src) {
            if ts - *last < cfg.window {
                return None;
            }
        }
        self.cooldown.insert(src, ts);
        Some(Alert {
            ts,
            kind,
            src: Some(src),
            dst: Some(dst),
            message: format!(
                "[ALERTE] {} de {} ({}) et signalé {}",
                what,
                src,
                detail,
                format_utc(ts)
            ),
        })
    }

    fn maybe_purge(&mut self, now: f64, cfg: &RuleConfig) {
        self.since_purge += 1;
        if self.since_purge >= cfg.purge_every {
            self.since_purge = 0;
            self.purge(now, cfg);
        }
    }

    fn purge(&mut self, now: f64, cfg: &RuleConfig) {
        let window = cfg.window;
        retain_fresh(&mut self.udp_ports, now, window);
        retain_fresh(&mut self.icmp_hosts, now, window);
        retain_fresh(&mut self.arp_hosts, now, window);
        self.port0.retain(|_, stamps| {
            while stamps.front().is_some_and(|t| now - *t > window) {
                stamps.pop_front();
            }
            !stamps.is_empty()
        });
        self.cooldown.retain(|_, ts| now - *ts <= window);
    }
}

fn retain_fresh<T: Copy + Eq + Hash>(
    table: &mut HashMap<IpAddr, DistinctWindow<T>>,
    now: f64,
    window: f64,
) {
    table.retain(|_, window_values| {
        while let Some((ts, value)) = window_values.order.front().copied() {
            if now - ts <= window {
                break;
            }
            window_values.order.pop_front();
            if window_values.first.get(&value) == Some(&ts) {
                window_values.first.remove(&value);
            }
        }
        !window_values.first.is_empty()
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{parse, LinkType};

    fn feed(det: &mut ReconDetector, data: &[u8], ts: f64, cfg: &RuleConfig) -> Vec<Alert> {
        let info = parse(LinkType::Ethernet, data, ts, data.len());
        let local = std::collections::HashSet::new();
        let mut out = Vec::new();
        det.feed(&info, cfg, &local, &mut out);
        out
    }

    #[test]
    fn scan_udp_ports_distincts() {
        let cfg = RuleConfig::default();
        let mut det = ReconDetector::new();
        let mut alerts = Vec::new();
        for i in 0..10 {
            let pkt =
                crate::testutil::eth_ipv4_udp("203.0.113.40", "10.0.0.9", 44000, 1000 + i, b"");
            alerts.extend(feed(&mut det, &pkt, f64::from(i), &cfg));
        }
        assert!(alerts.iter().any(|a| a.kind == "udp_scan"));
    }

    #[test]
    fn balayage_icmp_hotes_distincts() {
        let cfg = RuleConfig::default();
        let mut det = ReconDetector::new();
        let mut alerts = Vec::new();
        for i in 0..10 {
            let pkt =
                crate::testutil::eth_ipv4_icmp("203.0.113.41", &format!("10.0.0.{}", i + 1), 8);
            alerts.extend(feed(&mut det, &pkt, f64::from(i), &cfg));
        }
        assert!(alerts.iter().any(|a| a.kind == "icmp_sweep"));
    }

    #[test]
    fn decouverte_arp() {
        let cfg = RuleConfig::default();
        let mut det = ReconDetector::new();
        let mut alerts = Vec::new();
        for i in 0..10 {
            let pkt = crate::testutil::eth_arp(1, "203.0.113.42", &format!("10.0.0.{}", i + 1));
            alerts.extend(feed(&mut det, &pkt, f64::from(i), &cfg));
        }
        assert!(alerts.iter().any(|a| a.kind == "arp_recon"));
    }

    #[test]
    fn probe_port_zero() {
        let cfg = RuleConfig::default();
        let mut det = ReconDetector::new();
        let mut alerts = Vec::new();
        for i in 0..5 {
            let pkt =
                crate::testutil::eth_ipv4_tcp("203.0.113.43", "10.0.0.9", 45000 + i, 0, 0x02, &[]);
            alerts.extend(feed(&mut det, &pkt, f64::from(i), &cfg));
        }
        assert!(alerts.iter().any(|a| a.kind == "port0"));
    }
}

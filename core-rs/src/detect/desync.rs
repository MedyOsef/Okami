//! Désynchronisation TCP : drapeaux impossibles et ACK hors connexion.
//!
//! Reproduit exactement les garde-fous de `okami/detection/desync.py` :
//! suivi **avant** le filtre des sources locales, adoption d'un flux vu
//! d'abord en ACK, et délai de grâce après le premier paquet TCP.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use super::Alert;
use crate::config::RuleConfig;
use crate::packet::PacketInfo;
use crate::util::format_utc;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;
const ALL: u8 = 0x3F;

type Flow4 = (IpAddr, IpAddr, u16, u16);

/// Nom de l'anomalie si `flags` est interdit par la RFC 793.
pub fn invalid_flags(flags: u8) -> Option<&'static str> {
    if flags == ALL {
        return Some("tous les drapeaux");
    }
    if flags & SYN != 0 && flags & FIN != 0 {
        return Some("SYN+FIN");
    }
    if flags & SYN != 0 && flags & RST != 0 {
        return Some("SYN+RST");
    }
    if flags & FIN != 0 && flags & RST != 0 {
        return Some("FIN+RST");
    }
    None
}

pub struct DesyncDetector {
    /// Flux vus s'ouvrir : (src, dst, sport, dport).
    opened: HashMap<Flow4, ()>,
    order: VecDeque<Flow4>,
    /// ACK hors connexion par source (file horodatée, O(1) amorti).
    stray: HashMap<IpAddr, VecDeque<f64>>,
    cooldown: HashMap<IpAddr, f64>,
    started_at: Option<f64>,
    since_purge: u32,
}

impl DesyncDetector {
    pub fn new() -> Self {
        Self {
            opened: HashMap::new(),
            order: VecDeque::new(),
            stray: HashMap::new(),
            cooldown: HashMap::new(),
            started_at: None,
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
        if !pkt.is_tcp() {
            return;
        }
        let (flags, sport, dport) = match (pkt.tcp_flags, pkt.src_port, pkt.dst_port) {
            (Some(flags), Some(sport), Some(dport)) => (flags, sport, dport),
            _ => return,
        };
        let (src, dst) = match (pkt.src_ip, pkt.dst_ip) {
            (Some(src), Some(dst)) => (src, dst),
            _ => return,
        };
        if self.started_at.is_none() {
            self.started_at = Some(pkt.ts);
        }
        let forward = (src, dst, sport, dport);
        let reverse = (dst, src, dport, sport);

        // --- Suivi AVANT le filtre local_srcs --------------------------
        // Nos SYN sortants doivent être enregistrés, sinon l'ACK de retour
        // paraîtrait « hors connexion ».
        if flags & SYN != 0 {
            if !self.opened.contains_key(&forward) && self.opened.len() >= 100_000 {
                self.evict_one();
            }
            if self.opened.insert(forward, ()).is_none() {
                self.order.push_back(forward);
            }
        } else if flags & (FIN | RST) != 0 {
            self.opened.remove(&forward);
            self.opened.remove(&reverse);
        }

        if local_srcs.contains(&src) {
            self.maybe_purge(pkt.ts, cfg);
            return;
        }

        // --- Drapeaux impossibles (signal immédiat, sans état) ---------
        if cfg.desync_invalid {
            if let Some(anomaly) = invalid_flags(flags) {
                if self.accept(src, pkt.ts, cfg) {
                    out.push(self.alert(
                        "desync_flags",
                        src,
                        dst,
                        format!("Drapeaux TCP invalides ({anomaly})"),
                        pkt.ts,
                    ));
                }
            }
        }

        // --- ACK sans connexion ouverte (scan ACK / paquet spoofé) -----
        if flags & ACK != 0 && flags & (SYN | RST) == 0 {
            let known = self.opened.contains_key(&forward) || self.opened.contains_key(&reverse);
            if !known {
                if self.in_grace(pkt.ts, cfg) {
                    // Capture démarrée au milieu d'une connexion : on adopte.
                    if self.opened.insert(forward, ()).is_none() {
                        self.order.push_back(forward);
                    }
                } else {
                    let count = {
                        let hits = self.stray.entry(src).or_default();
                        hits.push_back(pkt.ts);
                        while hits.front().is_some_and(|t| pkt.ts - *t > cfg.window) {
                            hits.pop_front();
                        }
                        hits.len()
                    };
                    if count >= cfg.desync_ack_threshold && self.accept(src, pkt.ts, cfg) {
                        out.push(self.alert(
                            "desync_ack",
                            src,
                            dst,
                            format!("ACK hors connexion ({count} paquets)"),
                            pkt.ts,
                        ));
                    }
                }
            }
        }

        self.maybe_purge(pkt.ts, cfg);
    }

    fn alert(&self, kind: &'static str, src: IpAddr, dst: IpAddr, what: String, ts: f64) -> Alert {
        Alert {
            ts,
            kind,
            src: Some(src),
            dst: Some(dst),
            message: format!(
                "[ALERTE] {} de {} vers {} et signalé {}",
                what,
                src,
                dst,
                format_utc(ts)
            ),
        }
    }

    fn accept(&mut self, src: IpAddr, now: f64, cfg: &RuleConfig) -> bool {
        if let Some(last) = self.cooldown.get(&src) {
            if now - *last < cfg.window {
                return false;
            }
        }
        self.cooldown.insert(src, now);
        true
    }

    fn in_grace(&self, now: f64, cfg: &RuleConfig) -> bool {
        cfg.desync_ack_grace > 0.0
            && self
                .started_at
                .is_some_and(|start| now - start < cfg.desync_ack_grace)
    }

    fn evict_one(&mut self) {
        while let Some(key) = self.order.pop_front() {
            if self.opened.remove(&key).is_some() {
                return;
            }
        }
    }

    fn maybe_purge(&mut self, now: f64, cfg: &RuleConfig) {
        self.since_purge += 1;
        if self.since_purge >= cfg.purge_every {
            self.since_purge = 0;
            self.purge(now, cfg);
        }
    }

    fn purge(&mut self, now: f64, cfg: &RuleConfig) {
        self.stray.retain(|_, hits| {
            while hits.front().is_some_and(|t| now - *t > cfg.window) {
                hits.pop_front();
            }
            !hits.is_empty()
        });
        self.cooldown.retain(|_, ts| now - *ts <= cfg.window);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{parse, LinkType};

    fn feed(det: &mut DesyncDetector, data: &[u8], ts: f64, cfg: &RuleConfig) -> Vec<Alert> {
        let info = parse(LinkType::Ethernet, data, ts, data.len());
        let local = std::collections::HashSet::new();
        let mut out = Vec::new();
        det.feed(&info, cfg, &local, &mut out);
        out
    }

    #[test]
    fn drapeaux_syn_fin_invalides() {
        let cfg = RuleConfig::default();
        let mut det = DesyncDetector::new();
        let pkt =
            crate::testutil::eth_ipv4_tcp("203.0.113.30", "10.0.0.9", 43000, 80, SYN | FIN, &[]);
        let alerts = feed(&mut det, &pkt, 0.0, &cfg);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, "desync_flags");
    }

    #[test]
    fn ack_hors_connexion_apres_grace() {
        let cfg = RuleConfig::default();
        let mut det = DesyncDetector::new();
        // Premier paquet TCP à t=0 : la grâce de 30 s démarre.
        let syn = crate::testutil::eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 40000, 80, SYN, &[]);
        feed(&mut det, &syn, 0.0, &cfg);

        let mut alerts = Vec::new();
        for i in 0..10 {
            let ack =
                crate::testutil::eth_ipv4_tcp("198.51.100.9", "10.0.0.9", 50000 + i, 80, ACK, &[]);
            alerts.extend(feed(&mut det, &ack, 31.0 + f64::from(i), &cfg));
        }
        assert!(alerts.iter().any(|a| a.kind == "desync_ack"));
    }

    #[test]
    fn pas_d_ack_hors_connexion_pendant_la_grace() {
        let cfg = RuleConfig::default();
        let mut det = DesyncDetector::new();
        let syn = crate::testutil::eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 40000, 80, SYN, &[]);
        feed(&mut det, &syn, 0.0, &cfg);
        let mut alerts = Vec::new();
        for i in 0..20 {
            let ack =
                crate::testutil::eth_ipv4_tcp("198.51.100.9", "10.0.0.9", 50000 + i, 80, ACK, &[]);
            alerts.extend(feed(&mut det, &ack, 1.0 + f64::from(i), &cfg));
        }
        assert!(alerts.is_empty());
    }
}

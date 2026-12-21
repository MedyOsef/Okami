//! Rafales (floods) : taux de paquets par source sur une fenêtre courte.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use super::Alert;
use crate::config::RuleConfig;
use crate::packet::PacketInfo;
use crate::util::format_utc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FloodKind {
    Syn,
    Udp,
    Icmp,
}

impl FloodKind {
    fn label(self) -> &'static str {
        match self {
            Self::Syn => "SYN flood",
            Self::Udp => "UDP flood",
            Self::Icmp => "ICMP flood",
        }
    }

    fn alert_kind(self) -> &'static str {
        match self {
            Self::Syn => "syn_flood",
            Self::Udp => "udp_flood",
            Self::Icmp => "icmp_flood",
        }
    }

    fn rate(self, cfg: &RuleConfig) -> usize {
        match self {
            Self::Syn => cfg.syn_flood_rate,
            Self::Udp => cfg.udp_flood_rate,
            Self::Icmp => cfg.icmp_flood_rate,
        }
    }
}

type Key = (FloodKind, IpAddr);

pub struct FloodDetector {
    times: HashMap<Key, VecDeque<f64>>,
    cooldown: HashMap<Key, f64>,
    since_purge: u32,
}

impl FloodDetector {
    pub fn new() -> Self {
        Self {
            times: HashMap::new(),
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
        let kind = match pkt.ip_proto {
            Some(6) if pkt.tcp_flags.is_some_and(|f| f & 0x02 != 0) => Some(FloodKind::Syn),
            Some(17) => Some(FloodKind::Udp),
            Some(1) => Some(FloodKind::Icmp),
            _ => None,
        };
        if let Some(kind) = kind {
            let key = (kind, src);
            let rate = kind.rate(cfg);
            let (count, fire) = {
                let times = self.times.entry(key).or_default();
                times.push_back(pkt.ts);
                let cutoff = pkt.ts - cfg.flood_window;
                while times.front().is_some_and(|t| *t < cutoff) {
                    times.pop_front();
                }
                let count = times.len();
                let allowed = match self.cooldown.get(&key) {
                    Some(last) => pkt.ts - *last >= cfg.window,
                    None => true,
                };
                if count >= rate && allowed {
                    times.clear();
                    (count, true)
                } else {
                    (count, false)
                }
            };
            if fire {
                self.cooldown.insert(key, pkt.ts);
                out.push(Alert {
                    ts: pkt.ts,
                    kind: kind.alert_kind(),
                    src: Some(src),
                    dst: Some(dst),
                    message: format!(
                        "[ALERTE] {} de {} vers {} ({} paquets/{}s) et signalé {}",
                        kind.label(),
                        src,
                        dst,
                        count,
                        cfg.flood_window,
                        format_utc(pkt.ts),
                    ),
                });
            }
        }

        self.maybe_purge(pkt.ts, cfg);
    }

    fn maybe_purge(&mut self, now: f64, cfg: &RuleConfig) {
        self.since_purge += 1;
        if self.since_purge >= cfg.purge_every {
            self.since_purge = 0;
            self.purge(now, cfg);
        }
    }

    fn purge(&mut self, now: f64, cfg: &RuleConfig) {
        let cutoff = now - cfg.flood_window;
        self.times
            .retain(|_, times| !times.is_empty() && times.back().is_some_and(|t| *t >= cutoff));
        self.cooldown.retain(|_, ts| now - *ts <= cfg.window);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{parse, LinkType};

    #[test]
    fn syn_flood_au_taux() {
        let cfg = RuleConfig {
            syn_flood_rate: 10, // petit seuil pour le test
            ..RuleConfig::default()
        };
        let mut det = FloodDetector::new();
        let local = std::collections::HashSet::new();
        let mut alerts = Vec::new();
        for i in 0..10 {
            let pkt =
                crate::testutil::eth_ipv4_tcp("203.0.113.20", "10.0.0.9", 42000 + i, 80, 0x02, &[]);
            let info = parse(LinkType::Ethernet, &pkt, f64::from(i) / 10.0, pkt.len());
            det.feed(&info, &cfg, &local, &mut alerts);
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, "syn_flood");
    }

    #[test]
    fn udp_ne_declenche_pas_le_syn_flood() {
        let cfg = RuleConfig {
            syn_flood_rate: 2,
            ..RuleConfig::default()
        };
        let mut det = FloodDetector::new();
        let local = std::collections::HashSet::new();
        let mut alerts = Vec::new();
        for i in 0..10 {
            let pkt = crate::testutil::eth_ipv4_udp("203.0.113.21", "8.8.8.8", 42000 + i, 53, b"x");
            let info = parse(LinkType::Ethernet, &pkt, f64::from(i) / 100.0, pkt.len());
            det.feed(&info, &cfg, &local, &mut alerts);
        }
        assert!(alerts.iter().all(|a| a.kind != "syn_flood"));
    }
}

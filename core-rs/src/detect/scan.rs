//! Scans TCP : SYN, FIN, NULL, XMAS (comptage dans une fenêtre glissante).

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use super::Alert;
use crate::config::RuleConfig;
use crate::packet::PacketInfo;
use crate::util::format_utc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanKind {
    Syn,
    Fin,
    Null,
    Xmas,
}

impl ScanKind {
    fn label(self) -> &'static str {
        match self {
            Self::Syn => "SYN",
            Self::Fin => "FIN",
            Self::Null => "NULL",
            Self::Xmas => "XMAS",
        }
    }

    fn alert_kind(self) -> &'static str {
        match self {
            Self::Syn => "scan_syn",
            Self::Fin => "scan_fin",
            Self::Null => "scan_null",
            Self::Xmas => "scan_xmas",
        }
    }

    fn threshold(self, cfg: &RuleConfig) -> usize {
        match self {
            Self::Syn => cfg.syn_threshold,
            Self::Fin => cfg.fin_threshold,
            Self::Null => cfg.null_threshold,
            Self::Xmas => cfg.xmas_threshold,
        }
    }
}

pub struct ScanDetector {
    /// Source -> tentatives récentes et compteur par type.
    attempts: HashMap<IpAddr, SourceScan>,
    /// Source -> fin du cooldown.
    alerted: HashMap<IpAddr, f64>,
    since_purge: u32,
}

/// Tentatives d'une source dans la fenêtre, avec un compteur par type.
///
/// La version Python recompte toute la liste à chaque paquet (O(n²) par
/// source). Ici, une file horodatée et quatre compteurs donnent le même
/// résultat en temps constant amorti : indispensable face à un flood SYN
/// (un million de paquets d'une même source ne doit pas figer le cœur).
#[derive(Debug, Default)]
struct SourceScan {
    events: VecDeque<(ScanKind, f64)>,
    counts: [usize; 4],
}

impl SourceScan {
    fn record(&mut self, kind: ScanKind, ts: f64, window: f64) -> usize {
        self.events.push_back((kind, ts));
        self.counts[kind as usize] += 1;
        while let Some((old_kind, old_ts)) = self.events.front().copied() {
            if ts - old_ts <= window {
                break;
            }
            self.events.pop_front();
            self.counts[old_kind as usize] -= 1;
        }
        self.counts[kind as usize]
    }
}

impl ScanDetector {
    pub fn new() -> Self {
        Self {
            attempts: HashMap::new(),
            alerted: HashMap::new(),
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
        if !pkt.is_tcp() {
            self.maybe_purge(pkt.ts, cfg);
            return;
        }
        let flags = match pkt.tcp_flags {
            Some(flags) => flags,
            None => {
                self.maybe_purge(pkt.ts, cfg);
                return;
            }
        };
        let kind = match flags {
            0x02 => Some(ScanKind::Syn),
            0x01 => Some(ScanKind::Fin),
            0x00 => Some(ScanKind::Null),
            0x29 => Some(ScanKind::Xmas),
            _ => None,
        };

        if let Some(kind) = kind {
            let (count, threshold) = {
                let attempts = self.attempts.entry(src).or_default();
                (
                    attempts.record(kind, pkt.ts, cfg.window),
                    kind.threshold(cfg),
                )
            };
            if count >= threshold && self.accept(src, pkt.ts, cfg, local_srcs) {
                out.push(Alert {
                    ts: pkt.ts,
                    kind: kind.alert_kind(),
                    src: Some(src),
                    dst: Some(dst),
                    message: message(kind, src, count, pkt.ts),
                });
            }
        }

        self.maybe_purge(pkt.ts, cfg);
    }

    fn accept(
        &mut self,
        src: IpAddr,
        now: f64,
        cfg: &RuleConfig,
        local_srcs: &std::collections::HashSet<IpAddr>,
    ) -> bool {
        if local_srcs.contains(&src) {
            return false;
        }
        if let Some(last) = self.alerted.get(&src) {
            if now - *last < cfg.window {
                return false;
            }
        }
        self.alerted.insert(src, now);
        true
    }

    fn maybe_purge(&mut self, now: f64, cfg: &RuleConfig) {
        self.since_purge += 1;
        if self.since_purge >= cfg.purge_every {
            self.since_purge = 0;
            self.purge(now, cfg);
        }
    }

    fn purge(&mut self, now: f64, cfg: &RuleConfig) {
        self.alerted.retain(|_, ts| now - *ts <= cfg.window);
        self.attempts.retain(|_, scan| {
            scan.events
                .back()
                .is_some_and(|(_, ts)| now - *ts <= cfg.window)
        });
    }
}

fn message(kind: ScanKind, src: IpAddr, count: usize, ts: f64) -> String {
    if kind == ScanKind::Syn {
        format!(
            "[ALERTE] Scan SYN détecté de {} et signalé {}",
            src,
            format_utc(ts)
        )
    } else {
        format!(
            "[ALERTE] Scan {} détecté de {} avec {} tentatives {}.",
            kind.label(),
            src,
            count,
            kind.label(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{parse, LinkType};

    fn feed(det: &mut ScanDetector, data: &[u8], ts: f64, cfg: &RuleConfig) -> Vec<Alert> {
        let info = parse(LinkType::Ethernet, data, ts, data.len());
        let local = std::collections::HashSet::new();
        let mut out = Vec::new();
        det.feed(&info, cfg, &local, &mut out);
        out
    }

    #[test]
    fn cinq_fin_declenchent_une_alerte() {
        let cfg = RuleConfig::default();
        let mut det = ScanDetector::new();
        let mut alerts = Vec::new();
        for i in 0..5 {
            let pkt =
                crate::testutil::eth_ipv4_tcp("203.0.113.10", "10.0.0.9", 41000 + i, 80, 0x01, &[]);
            alerts.extend(feed(&mut det, &pkt, f64::from(i), &cfg));
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, "scan_fin");
    }

    #[test]
    fn cooldown_empeche_le_spam() {
        let cfg = RuleConfig::default();
        let mut det = ScanDetector::new();
        let mut alerts = Vec::new();
        for i in 0..30 {
            let pkt =
                crate::testutil::eth_ipv4_tcp("203.0.113.10", "10.0.0.9", 41000 + i, 80, 0x02, &[]);
            alerts.extend(feed(&mut det, &pkt, f64::from(i), &cfg));
        }
        // 30 SYN en 29 s : le seuil est franchi vers t=19, puis le cooldown
        // de 20 s empêche le spam.
        assert_eq!(alerts.len(), 1);
    }
}

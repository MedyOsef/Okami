//! Moteur de détection : les règles d'Ōkami, réunies.
//!
//! Ordre identique à la version Python (`RULE_DETECTORS`) :
//! scans → reconnaissance → rafales → désynchronisation TCP. Les alertes
//! portent un `kind` stable (machine) et un message français lisible.

mod desync;
mod flood;
mod recon;
mod scan;

use std::collections::HashSet;
use std::net::IpAddr;

use crate::config::RuleConfig;
use crate::flows::FlowTable;
use crate::packet::PacketInfo;
use crate::util::{json_escape, opt_ip_json};

use desync::DesyncDetector;
use flood::FloodDetector;
use recon::ReconDetector;
use scan::ScanDetector;

/// Alerte produite par une règle.
#[derive(Debug, Clone)]
pub struct Alert {
    pub ts: f64,
    /// Type machine stable : `scan_syn`, `syn_flood`, `desync_ack`…
    pub kind: &'static str,
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    /// Message lisible, au format de la version Python.
    pub message: String,
}

impl Alert {
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"type\":\"alert\",\"ts\":{:.6},\"kind\":\"{}\",",
                "\"src\":{},\"dst\":{},\"message\":\"{}\"}}"
            ),
            self.ts,
            self.kind,
            opt_ip_json(self.src),
            opt_ip_json(self.dst),
            json_escape(&self.message),
        )
    }
}

/// Moteur complet : seuils + état des quatre détecteurs + flux.
pub struct Engine {
    pub cfg: RuleConfig,
    local_srcs: HashSet<IpAddr>,
    pub flows: FlowTable,
    scan: ScanDetector,
    recon: ReconDetector,
    flood: FloodDetector,
    desync: DesyncDetector,
}

impl Engine {
    pub fn new(cfg: RuleConfig, local_srcs: HashSet<IpAddr>) -> Self {
        let max_flows = cfg.max_flows;
        Self {
            cfg,
            local_srcs,
            flows: FlowTable::new(max_flows),
            scan: ScanDetector::new(),
            recon: ReconDetector::new(),
            flood: FloodDetector::new(),
            desync: DesyncDetector::new(),
        }
    }

    /// Traite un paquet et retourne les alertes qu'il déclenche.
    pub fn process(&mut self, pkt: &PacketInfo) -> Vec<Alert> {
        let mut out = Vec::new();
        if pkt.malformed {
            return out;
        }
        self.scan.feed(pkt, &self.cfg, &self.local_srcs, &mut out);
        self.recon.feed(pkt, &self.cfg, &self.local_srcs, &mut out);
        self.flood.feed(pkt, &self.cfg, &self.local_srcs, &mut out);
        self.desync.feed(pkt, &self.cfg, &self.local_srcs, &mut out);
        self.flows.observe(pkt);
        out
    }

    pub fn local_sources(&self) -> &HashSet<IpAddr> {
        &self.local_srcs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{parse, LinkType};

    fn process(engine: &mut Engine, data: &[u8], ts: f64) -> Vec<Alert> {
        let info = parse(LinkType::Ethernet, data, ts, data.len());
        engine.process(&info)
    }

    #[test]
    fn alerte_json_valide() {
        let alert = Alert {
            ts: 1.5,
            kind: "scan_syn",
            src: Some("203.0.113.7".parse().unwrap()),
            dst: Some("10.0.0.9".parse().unwrap()),
            message: "Scan \"SYN\" détecté".to_string(),
        };
        let json = alert.to_json();
        assert!(json.contains("\"kind\":\"scan_syn\""));
        assert!(json.contains("\\\"SYN\\\""));
        assert!(json.contains("\"src\":\"203.0.113.7\""));
    }

    #[test]
    fn scan_syn_seuil() {
        let mut engine = Engine::new(RuleConfig::default(), HashSet::new());
        let mut alerts = Vec::new();
        for i in 0..20 {
            let pkt =
                crate::testutil::eth_ipv4_tcp("203.0.113.7", "10.0.0.9", 40_000 + i, 80, 0x02, &[]);
            alerts.extend(process(&mut engine, &pkt, f64::from(i)));
        }
        assert!(alerts.iter().any(|a| a.kind == "scan_syn"));
    }

    #[test]
    fn source_locale_jamais_signalee() {
        let local: HashSet<IpAddr> = ["10.0.0.5".parse().unwrap()].into_iter().collect();
        let mut engine = Engine::new(RuleConfig::default(), local);
        let mut alerts = Vec::new();
        for i in 0..50 {
            let pkt =
                crate::testutil::eth_ipv4_tcp("10.0.0.5", "10.0.0.9", 40_000 + i, 80, 0x02, &[]);
            alerts.extend(process(&mut engine, &pkt, f64::from(i)));
        }
        assert!(alerts.is_empty());
    }
}

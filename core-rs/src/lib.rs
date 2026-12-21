//! Cœur de capture et de détection d'Ōkami — **fondations**.
//!
//! Le but est de déplacer un jour le chemin chaud (dissection + règles) hors
//! de Python/Scapy, sans réécrire l'application : l'interface, l'IA et la base
//! restent en Python. Ce crate fournit la partie qui doit être rapide :
//!
//! - [`packet`] : dissection en accès indexé (aucune allocation par couche)
//!   des en-têtes Ethernet, VLAN, IPv4, IPv6, TCP, UDP, ICMP, ARP vers une
//!   structure plate ;
//! - [`flows`] : table de flux bidirectionnelle bornée ;
//! - [`detect`] : les détecteurs de règles d'Ōkami (scans, floods, désync,
//!   reconnaissance), avec **les mêmes seuils et la même logique** que la
//!   version Python ;
//! - [`pcapfile`] : lecture des captures classiques `.pcap` et `.pcapng` ;
//! - [`stats`] : compteurs et résumé de session.
//!
//! Le backend de capture *live* (Npcap/libpcap) n'est pas encore branché :
//! c'est une couche mince au-dessus de [`packet::parse`] (phase 2, voir
//! `core-rs/README.md`). En attendant, le crate traite les fichiers PCAP et
//! sert de banc de mesure.
//!
//! Aucune dépendance externe : le crate compile et se teste hors ligne.

pub mod config;
pub mod detect;
pub mod flows;
pub mod packet;
pub mod pcapfile;
pub mod stats;
pub mod util;

#[cfg(feature = "live")]
pub mod live;

#[cfg(test)]
mod testutil;

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;

pub use config::RuleConfig;
pub use detect::{Alert, Engine};
pub use packet::{LinkType, PacketInfo};
pub use pcapfile::{PcapError, PcapReader, RawRecord};
pub use stats::Stats;

/// État d'une session : moteur de détection + compteurs.
pub struct Core {
    pub engine: Engine,
    pub stats: Stats,
}

impl Core {
    pub fn new(cfg: RuleConfig, local_srcs: HashSet<IpAddr>) -> Self {
        Self {
            engine: Engine::new(cfg, local_srcs),
            stats: Stats::new(),
        }
    }

    /// Traite un enregistrement brut (capture PCAP) et retourne ses alertes.
    pub fn process_record(&mut self, rec: &RawRecord) -> Vec<Alert> {
        let info = packet::parse(rec.linktype, &rec.data, rec.ts, rec.wirelen);
        self.process_info(&info)
    }

    /// Variante pratique pour les tests et les flux live.
    pub fn process_bytes(
        &mut self,
        linktype: LinkType,
        data: &[u8],
        ts: f64,
        wirelen: usize,
    ) -> Vec<Alert> {
        let info = packet::parse(linktype, data, ts, wirelen);
        self.process_info(&info)
    }

    fn process_info(&mut self, info: &PacketInfo) -> Vec<Alert> {
        self.stats.observe(info);
        let alerts = self.engine.process(info);
        self.stats.alerts += alerts.len() as u64;
        alerts
    }

    pub fn finish(&mut self) {
        self.stats.finish();
    }
}

/// Résultat complet d'un fichier PCAP (utile aux tests et aux intégrations).
pub struct RunReport {
    pub stats: Stats,
    pub alerts: Vec<Alert>,
}

/// Traite un fichier `.pcap`/`.pcapng` et collecte toutes les alertes.
pub fn run_pcap_file<P: AsRef<Path>>(
    path: P,
    cfg: RuleConfig,
    local_srcs: HashSet<IpAddr>,
) -> Result<RunReport, PcapError> {
    let mut reader = PcapReader::open(path)?;
    let mut core = Core::new(cfg, local_srcs);
    let mut alerts = Vec::new();
    run_reader(&mut reader, &mut core, |alert| alerts.push(alert.clone()))?;
    Ok(RunReport {
        stats: core.stats,
        alerts,
    })
}

/// Boucle de traitement commune : lit les enregistrements et appelle
/// `on_alert` au fil de l'eau (pas d'accumulation mémoire illimitée).
pub fn run_reader<R: std::io::Read, F: FnMut(&Alert)>(
    reader: &mut PcapReader<R>,
    core: &mut Core,
    mut on_alert: F,
) -> Result<(), PcapError> {
    for record in reader {
        let record = record?;
        let alerts = core.process_record(&record);
        for alert in &alerts {
            on_alert(alert);
        }
    }
    core.finish();
    Ok(())
}

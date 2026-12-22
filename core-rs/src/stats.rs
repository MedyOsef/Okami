//! Compteurs de session et résumé (texte ou JSON).

use crate::packet::PacketInfo;

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub packets: u64,
    pub bytes: u64,
    pub alerts: u64,
    pub malformed: u64,
    pub tcp: u64,
    pub udp: u64,
    pub icmp: u64,
    pub arp: u64,
    pub other: u64,
    pub ipv4: u64,
    pub ipv6: u64,
    /// Horodatage du premier et du dernier paquet (temps du fichier PCAP).
    pub started: f64,
    pub finished: f64,
    /// Compteurs du pilote en capture live (`None` pour un fichier PCAP).
    pub live_received: Option<u64>,
    pub live_dropped: Option<u64>,
}

impl Stats {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, pkt: &PacketInfo) {
        self.packets += 1;
        self.bytes += pkt.wirelen as u64;
        if pkt.malformed {
            self.malformed += 1;
        }
        if self.packets == 1 {
            self.started = pkt.ts;
        }
        self.finished = pkt.ts;

        match pkt.ip_version {
            Some(4) => self.ipv4 += 1,
            Some(6) => self.ipv6 += 1,
            _ => {}
        }
        if pkt.ethertype == 0x0806 {
            self.arp += 1;
            return;
        }
        match pkt.ip_proto {
            Some(6) => self.tcp += 1,
            Some(17) => self.udp += 1,
            Some(1) => self.icmp += 1,
            Some(_) => self.other += 1,
            None => {}
        }
    }

    pub fn finish(&mut self) {
        // Rien à consolider : `finished` suit déjà chaque paquet observé
        // (fichier ou live). Conservé pour l'API publique.
    }

    pub fn seconds(&self) -> f64 {
        (self.finished - self.started).max(0.0)
    }

    pub fn pps(&self) -> f64 {
        let s = self.seconds();
        if s > 0.0 {
            self.packets as f64 / s
        } else {
            0.0
        }
    }

    pub fn to_json(&self) -> String {
        let mut out = format!(
            concat!(
                "{{\"type\":\"summary\",\"packets\":{},\"bytes\":{},\"alerts\":{},",
                "\"malformed\":{},\"seconds\":{:.3},\"pps\":{:.1},",
                "\"tcp\":{},\"udp\":{},\"icmp\":{},\"arp\":{},\"other\":{},",
                "\"ipv4\":{},\"ipv6\":{}"
            ),
            self.packets,
            self.bytes,
            self.alerts,
            self.malformed,
            self.seconds(),
            self.pps(),
            self.tcp,
            self.udp,
            self.icmp,
            self.arp,
            self.other,
            self.ipv4,
            self.ipv6,
        );
        if let Some(received) = self.live_received {
            out.push_str(&format!(",\"received\":{received}"));
        }
        if self.packets > 0 {
            out.push_str(&format!(
                ",\"first_at\":{:.6},\"last_at\":{:.6}",
                self.started, self.finished
            ));
        }
        if let Some(dropped) = self.live_dropped {
            out.push_str(&format!(",\"dropped\":{dropped}"));
        }
        out.push('}');
        out
    }

    pub fn to_human(&self) -> String {
        let mut out = format!(
            "{} paquets ({} octets) en {:.2} s — {:.0} p/s\n\
             TCP {} · UDP {} · ICMP {} · ARP {} · autres {}\n\
             IPv4 {} · IPv6 {} · malformés {} · alertes {}",
            self.packets,
            self.bytes,
            self.seconds(),
            self.pps(),
            self.tcp,
            self.udp,
            self.icmp,
            self.arp,
            self.other,
            self.ipv4,
            self.ipv6,
            self.malformed,
            self.alerts,
        );
        if let (Some(received), Some(dropped)) = (self.live_received, self.live_dropped) {
            out.push_str(&format!(
                "\nPilote : {received} paquets remis, {dropped} perdus"
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{parse, LinkType};

    #[test]
    fn compteurs_coherents() {
        let mut stats = Stats::new();
        let syn = crate::testutil::eth_ipv4_tcp("10.0.0.1", "10.0.0.2", 1234, 80, 0x02, &[]);
        let info = parse(LinkType::Ethernet, &syn, 10.0, syn.len());
        stats.observe(&info);
        let info2 = parse(LinkType::Ethernet, &syn, 12.0, syn.len());
        stats.observe(&info2);
        assert_eq!(stats.tcp, 2);
        assert_eq!(stats.packets, 2);
        assert_eq!(stats.seconds(), 2.0);
        assert_eq!(stats.pps(), 1.0);
        let json = stats.to_json();
        assert!(json.contains("\"packets\":2"));
        assert!(json.contains("\"first_at\":10.000000,\"last_at\":12.000000}"));
        let empty = Stats::new().to_json();
        assert!(empty.ends_with("\"ipv6\":0}"));
    }

    #[test]
    fn resume_live_ajoute_les_compteurs_du_pilote() {
        let mut stats = Stats::new();
        stats.live_received = Some(12);
        stats.live_dropped = Some(1);
        assert!(stats.to_json().contains("\"received\":12,\"dropped\":1}"));
        assert!(stats.to_human().contains("12 paquets remis, 1 perdus"));
    }
}

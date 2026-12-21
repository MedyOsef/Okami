//! Seuils des règles — miroir de `okami.conf` section `[Rules]`.
//!
//! Les valeurs par défaut sont **identiques** au `RuleSet` Python
//! (`okami/detection/rules.py`), pour que les deux moteurs signalent les
//! mêmes paquets. Le chargement de `okami.conf` depuis Rust viendra plus
//! tard : la CLI permet déjà de surcharger les seuils principaux.

/// Ensemble des seuils utilisés par les détecteurs.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleConfig {
    /// Fenêtre glissante des scans (secondes).
    pub window: f64,
    /// Purge de la mémoire tous les N paquets.
    pub purge_every: u32,

    pub syn_threshold: usize,
    pub fin_threshold: usize,
    pub null_threshold: usize,
    pub xmas_threshold: usize,

    pub udp_threshold: usize,
    pub icmp_threshold: usize,
    pub arp_threshold: usize,
    pub port0_threshold: usize,

    /// Fenêtre courte des rafales (secondes).
    pub flood_window: f64,
    pub syn_flood_rate: usize,
    pub udp_flood_rate: usize,
    pub icmp_flood_rate: usize,

    pub desync_invalid: bool,
    pub desync_ack_threshold: usize,
    /// Délai de grâce après le premier paquet TCP (secondes).
    pub desync_ack_grace: f64,

    /// Taille maximale de la table de flux (mémoire bornée).
    pub max_flows: usize,
}

impl Default for RuleConfig {
    fn default() -> Self {
        Self {
            window: 20.0,
            purge_every: 1_000,
            syn_threshold: 20,
            fin_threshold: 5,
            null_threshold: 5,
            xmas_threshold: 5,
            udp_threshold: 10,
            icmp_threshold: 10,
            arp_threshold: 10,
            port0_threshold: 5,
            flood_window: 1.0,
            syn_flood_rate: 100,
            udp_flood_rate: 1_000,
            icmp_flood_rate: 100,
            desync_invalid: true,
            desync_ack_threshold: 10,
            desync_ack_grace: 30.0,
            max_flows: 20_000,
        }
    }
}

impl RuleConfig {
    /// Toutes les valeurs positives, cohérentes entre elles.
    pub fn validate(&self) -> Result<(), String> {
        if self.window <= 0.0 {
            return Err("la fenêtre doit être strictement positive".into());
        }
        if self.flood_window <= 0.0 {
            return Err("la fenêtre de rafale doit être strictement positive".into());
        }
        if self.purge_every == 0 {
            return Err("purge_every doit être >= 1".into());
        }
        if self.desync_ack_grace < 0.0 {
            return Err("le délai de grâce doit être >= 0".into());
        }
        if self.max_flows == 0 {
            return Err("max_flows doit être >= 1".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defauts_identiques_au_python() {
        let cfg = RuleConfig::default();
        assert_eq!(cfg.syn_threshold, 20);
        assert_eq!(cfg.udp_flood_rate, 1_000);
        assert_eq!(cfg.desync_ack_grace, 30.0);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validation_rejette_les_valeurs_absurdes() {
        let cfg = RuleConfig {
            window: 0.0,
            ..RuleConfig::default()
        };
        assert!(cfg.validate().is_err());
    }
}

//! Seuils des règles — miroir de `okami.conf` section `[Rules]`.
//!
//! Les valeurs par défaut sont **identiques** au `RuleSet` Python
//! (`okami/detection/rules.py`), et la lecture d'`okami.conf` reproduit
//! `okami/config.py` : mêmes clés, même section `[Rules]`, mêmes bornes
//! (`window` >= 0,1 s, seuils >= 1, grâce >= 0) et mêmes replis en cas de
//! valeur absente ou illisible. La CLI surcharge ensuite les seuils
//! explicitement passés en option.

use std::path::Path;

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

    /// Lit la section `[Rules]` d'`okami.conf` (fichier absent ou illisible :
    /// valeurs par défaut, comme côté Python).
    pub fn from_conf_file<P: AsRef<Path>>(path: P) -> Self {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::from_conf_str(&text),
            Err(_) => Self::default(),
        }
    }

    /// Variante stricte pour `--conf` : un fichier absent ou illisible est une
    /// erreur au lieu d'un repli silencieux.
    pub fn from_conf_file_strict<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let path = path.as_ref();
        let text =
            std::fs::read_to_string(path).map_err(|err| format!("{} : {err}", path.display()))?;
        Ok(Self::from_conf_str(&text))
    }

    /// Analyse un contenu INI et applique la section `[Rules]`.
    ///
    /// Reproduit `configparser` + `okami/config.py` : commentaires `#`/`;`
    /// en début de ligne, séparateur `=` ou `:`, noms de clés insensibles à
    /// la casse, valeurs numériques invalides -> défaut, bornes appliquées
    /// après lecture.
    pub fn from_conf_str(text: &str) -> Self {
        let mut cfg = Self::default();
        let mut section = String::new();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(rest) = line.strip_prefix('[') {
                if let Some(end) = rest.find(']') {
                    section = rest[..end].trim().to_ascii_lowercase();
                }
                continue;
            }
            if section != "rules" {
                continue;
            }
            let Some(sep) = line.find(['=', ':']) else {
                continue;
            };
            let key = line[..sep].trim().to_ascii_lowercase();
            let value = line[sep + 1..].trim();
            match key.as_str() {
                "window" => cfg.window = conf_float(value, cfg.window, 0.1),
                "purge_every" => cfg.purge_every = conf_u32(value, cfg.purge_every),
                "syn_threshold" => cfg.syn_threshold = conf_usize(value, cfg.syn_threshold),
                "fin_threshold" => cfg.fin_threshold = conf_usize(value, cfg.fin_threshold),
                "null_threshold" => cfg.null_threshold = conf_usize(value, cfg.null_threshold),
                "xmas_threshold" => cfg.xmas_threshold = conf_usize(value, cfg.xmas_threshold),
                "udp_threshold" => cfg.udp_threshold = conf_usize(value, cfg.udp_threshold),
                "icmp_threshold" => cfg.icmp_threshold = conf_usize(value, cfg.icmp_threshold),
                "arp_threshold" => cfg.arp_threshold = conf_usize(value, cfg.arp_threshold),
                "port0_threshold" => cfg.port0_threshold = conf_usize(value, cfg.port0_threshold),
                "flood_window" => cfg.flood_window = conf_float(value, cfg.flood_window, 0.1),
                "syn_flood_rate" => cfg.syn_flood_rate = conf_usize(value, cfg.syn_flood_rate),
                "udp_flood_rate" => cfg.udp_flood_rate = conf_usize(value, cfg.udp_flood_rate),
                "icmp_flood_rate" => cfg.icmp_flood_rate = conf_usize(value, cfg.icmp_flood_rate),
                "desync_invalid" => cfg.desync_invalid = conf_bool(value, cfg.desync_invalid),
                "desync_ack_threshold" => {
                    cfg.desync_ack_threshold = conf_usize(value, cfg.desync_ack_threshold)
                }
                "desync_ack_grace" => {
                    cfg.desync_ack_grace = conf_float(value, cfg.desync_ack_grace, 0.0)
                }
                // Extension Rust (absente de okami.conf.example).
                "max_flows" => cfg.max_flows = conf_usize(value, cfg.max_flows),
                _ => {}
            }
        }
        cfg
    }
}

/// Entier de configuration : valeur invalide -> défaut, puis borne >= 1
/// (comme `max(1, _as_int(...))` côté Python).
fn conf_usize(value: &str, default: usize) -> usize {
    match value.parse::<i64>() {
        Ok(n) => n.max(1) as usize,
        Err(_) => default,
    }
}

/// Même règle pour `purge_every`, stocké en `u32`.
fn conf_u32(value: &str, default: u32) -> u32 {
    match value.parse::<i64>() {
        Ok(n) => n.max(1) as u32,
        Err(_) => default,
    }
}

/// Flottant de configuration : valeur invalide -> défaut, puis borne `min`
/// (comme `max(0.1, _as_float(...))` côté Python).
fn conf_float(value: &str, default: f64, min: f64) -> f64 {
    match value.parse::<f64>() {
        Ok(v) => v.max(min),
        Err(_) => default,
    }
}

/// Booléen de configuration : vide -> défaut ; toute autre valeur suit la
/// règle Python (`1`, `true`, `yes`, `on` sont vrais, le reste est faux).
fn conf_bool(value: &str, default: bool) -> bool {
    if value.is_empty() {
        default
    } else {
        matches!(
            value.to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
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

    #[test]
    fn conf_lit_la_section_rules_et_ignore_le_reste() {
        let conf = "\
# commentaire
[General]
interface = Ethernet
syn_threshold = 999

[Rules]
window = 5.0
purge_every = 250
syn_threshold = 3
fin_threshold: 4
null_threshold = 6
xmas_threshold = 7
udp_threshold = 11
icmp_threshold = 12
arp_threshold = 13
port0_threshold = 14
flood_window = 0.5
syn_flood_rate = 50
udp_flood_rate = 500
icmp_flood_rate = 60
desync_invalid = false
desync_ack_threshold = 8
desync_ack_grace = 12.5

[Ban]
mode = simulate
";
        let cfg = RuleConfig::from_conf_str(conf);
        assert_eq!(cfg.window, 5.0);
        assert_eq!(cfg.purge_every, 250);
        assert_eq!(cfg.syn_threshold, 3); // pas 999 de [General]
        assert_eq!(cfg.fin_threshold, 4);
        assert_eq!(cfg.null_threshold, 6);
        assert_eq!(cfg.xmas_threshold, 7);
        assert_eq!(cfg.udp_threshold, 11);
        assert_eq!(cfg.icmp_threshold, 12);
        assert_eq!(cfg.arp_threshold, 13);
        assert_eq!(cfg.port0_threshold, 14);
        assert_eq!(cfg.flood_window, 0.5);
        assert_eq!(cfg.syn_flood_rate, 50);
        assert_eq!(cfg.udp_flood_rate, 500);
        assert_eq!(cfg.icmp_flood_rate, 60);
        assert!(!cfg.desync_invalid);
        assert_eq!(cfg.desync_ack_threshold, 8);
        assert_eq!(cfg.desync_ack_grace, 12.5);
        assert_eq!(cfg.max_flows, 20_000);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn conf_applique_les_bornes_et_les_replis_python() {
        let conf = "\
[Rules]
window = 0
purge_every = 0
syn_threshold = -5
fin_threshold = abc
null_threshold =
flood_window = 0.01
desync_ack_threshold = 0
desync_ack_grace = -10
desync_invalid = maybe
udp_flood_rate = 12.5
";
        let cfg = RuleConfig::from_conf_str(conf);
        assert_eq!(cfg.window, 0.1);
        assert_eq!(cfg.purge_every, 1);
        assert_eq!(cfg.syn_threshold, 1);
        assert_eq!(cfg.fin_threshold, 5); // valeur illisible -> défaut
        assert_eq!(cfg.null_threshold, 5); // valeur vide -> défaut
        assert_eq!(cfg.flood_window, 0.1);
        assert_eq!(cfg.desync_ack_threshold, 1);
        assert_eq!(cfg.desync_ack_grace, 0.0);
        assert!(!cfg.desync_invalid); // non vide non vrai -> faux (Python)
        assert_eq!(cfg.udp_flood_rate, 1_000); // entier invalide -> défaut
    }

    #[test]
    fn conf_bool_accepte_les_variantes_python() {
        for truthy in ["1", "true", "TRUE", "Yes", "on"] {
            let cfg = RuleConfig::from_conf_str(&format!("[Rules]\ndesync_invalid = {truthy}\n"));
            assert!(cfg.desync_invalid, "{truthy}");
        }
        for falsy in ["0", "false", "no", "off", "autre"] {
            let cfg = RuleConfig::from_conf_str(&format!("[Rules]\ndesync_invalid = {falsy}\n"));
            assert!(!cfg.desync_invalid, "{falsy}");
        }
        let empty = RuleConfig::from_conf_str("[Rules]\ndesync_invalid =\n");
        assert!(empty.desync_invalid);
    }

    #[test]
    fn conf_fichier_absent_donne_les_defauts_et_strict_echoue() {
        let missing = std::env::temp_dir().join("okami-conf-qui-nexiste-pas.conf");
        assert_eq!(RuleConfig::from_conf_file(&missing), RuleConfig::default());
        assert!(RuleConfig::from_conf_file_strict(&missing).is_err());
    }

    #[test]
    fn conf_section_insensible_a_la_casse_et_aux_espaces() {
        let cfg = RuleConfig::from_conf_str("[ rules ]\n  WINDOW = 7 \n  Syn_Threshold = 2\n");
        assert_eq!(cfg.window, 7.0);
        assert_eq!(cfg.syn_threshold, 2);
    }
}

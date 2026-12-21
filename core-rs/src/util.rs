//! Petites fonctions partagées : temps, échappement JSON, formatage.

use std::time::{SystemTime, UNIX_EPOCH};

/// Temps Unix courant en secondes flottantes.
pub fn now_unix() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Convertit un temps Unix en `JJ/MM/AAAA HH:MM:SS` (UTC).
///
/// Le cœur Rust reste volontairement sans dépendance : il n'a pas de fuseau
/// horaire. Les messages destinés à l'utilisateur sont donc horodatés en UTC
/// et l'interface Python (qui a `datetime`) les localise si besoin.
pub fn format_utc(ts: f64) -> String {
    if !ts.is_finite() {
        return "?".to_string();
    }
    let secs = ts.floor() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3_600, (rem % 3_600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02} UTC")
}

/// Date civile (année, mois, jour) depuis le nombre de jours Unix.
///
/// Algorithme de Howard Hinnant (`civil_from_days`), valable pour toutes les
/// dates grégoriennes modernes.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// Échappe une chaîne pour l'insérer entre guillemets JSON.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Représentation JSON d'une adresse optionnelle (`null` si absente).
pub fn opt_ip_json(ip: Option<std::net::IpAddr>) -> String {
    match ip {
        Some(ip) => format!("\"{ip}\""),
        None => "null".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_connues() {
        // 1970-01-01, 2000-03-01 (bissextile), 2026-12-11.
        assert_eq!(format_utc(0.0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc(951_868_800.0), "2000-03-01 00:00:00 UTC");
        assert_eq!(format_utc(1_797_000_000.0), "2026-12-11 14:40:00 UTC");
    }

    #[test]
    fn echappe_json() {
        assert_eq!(json_escape("a\"b\\c\n"), "a\\\"b\\\\c\\n");
    }
}

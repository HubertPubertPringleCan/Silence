//! Which time zone a VPN server is in. A browser reports the computer's own time zone, so a
//! server somewhere else shows that a VPN is in use. Looked up in a table here: nothing is asked
//! online.

/// Splits "us-lax-wg-101", "us lax", "CH#12"... into a country and, if there is one, a place code.
fn place(server: &str) -> Option<(String, Option<String>)> {
    let s = server.trim().to_ascii_lowercase();
    let mut parts = s.split(|c: char| !c.is_ascii_alphanumeric()).filter(|p| !p.is_empty());
    let country = parts.next().filter(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_alphabetic()))?;
    let city = parts.next().filter(|p| p.len() == 3 && p.chars().all(|c| c.is_ascii_alphabetic()));
    Some((country.to_string(), city.map(str::to_string)))
}

/// The IANA time zone of a server name or location; `None` when it can't be told for sure.
pub fn for_server(server: &str) -> Option<&'static str> {
    let (country, city) = place(server)?;
    let city = city.as_deref();
    Some(match country.as_str() {
        // Countries with several time zones need the city.
        "us" => match city? {
            "qas" | "atl" | "bos" | "mia" | "nyc" | "rag" | "uyk" | "was" => "America/New_York",
            "det" => "America/Detroit",
            "chi" | "dal" | "hou" | "mkc" | "txc" | "okc" => "America/Chicago",
            "den" | "slc" => "America/Denver",
            "phx" => "America/Phoenix",
            "lax" | "pdx" | "sfo" | "sjc" | "sea" => "America/Los_Angeles",
            _ => return None,
        },
        "ca" => match city? {
            "yyc" => "America/Edmonton",
            "mtr" | "tor" => "America/Toronto",
            "van" => "America/Vancouver",
            _ => return None,
        },
        "au" => match city? {
            "adl" => "Australia/Adelaide",
            "bne" => "Australia/Brisbane",
            "mel" => "Australia/Melbourne",
            "per" => "Australia/Perth",
            "syd" => "Australia/Sydney",
            _ => return None,
        },
        "br" => match city? {
            "for" => "America/Fortaleza",
            "sao" => "America/Sao_Paulo",
            _ => return None,
        },
        "mx" => match city? {
            "qro" => "America/Mexico_City",
            _ => return None,
        },
        "id" => match city? {
            "jpu" => "Asia/Jakarta",
            _ => return None,
        },
        "al" => "Europe/Tirane",
        "ar" => "America/Argentina/Buenos_Aires",
        "at" => "Europe/Vienna",
        "be" => "Europe/Brussels",
        "bg" => "Europe/Sofia",
        "ch" => "Europe/Zurich",
        "cl" => "America/Santiago",
        "co" => "America/Bogota",
        "cy" => "Asia/Nicosia",
        "cz" => "Europe/Prague",
        "de" => "Europe/Berlin",
        "dk" => "Europe/Copenhagen",
        "ee" => "Europe/Tallinn",
        "es" => "Europe/Madrid",
        "fi" => "Europe/Helsinki",
        "fr" => "Europe/Paris",
        "gb" | "uk" => "Europe/London",
        "gr" => "Europe/Athens",
        "hk" => "Asia/Hong_Kong",
        "hr" => "Europe/Zagreb",
        "hu" => "Europe/Budapest",
        "ie" => "Europe/Dublin",
        "il" => "Asia/Jerusalem",
        "is" => "Atlantic/Reykjavik",
        "it" => "Europe/Rome",
        "jp" => "Asia/Tokyo",
        "kr" => "Asia/Seoul",
        "lt" => "Europe/Vilnius",
        "lu" => "Europe/Luxembourg",
        "lv" => "Europe/Riga",
        "md" => "Europe/Chisinau",
        "my" => "Asia/Kuala_Lumpur",
        "ng" => "Africa/Lagos",
        "nl" => "Europe/Amsterdam",
        "no" => "Europe/Oslo",
        "nz" => "Pacific/Auckland",
        "pe" => "America/Lima",
        "ph" => "Asia/Manila",
        "pl" => "Europe/Warsaw",
        "pt" => "Europe/Lisbon",
        "ro" => "Europe/Bucharest",
        "rs" => "Europe/Belgrade",
        "se" => "Europe/Stockholm",
        "sg" => "Asia/Singapore",
        "si" => "Europe/Ljubljana",
        "sk" => "Europe/Bratislava",
        "th" => "Asia/Bangkok",
        "tr" => "Europe/Istanbul",
        "tw" => "Asia/Taipei",
        "ua" => "Europe/Kyiv",
        "za" => "Africa/Johannesburg",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::for_server;

    #[test]
    fn servers_to_time_zones() {
        assert_eq!(for_server("us-lax-wg-101"), Some("America/Los_Angeles"));
        assert_eq!(for_server("us nyc"), Some("America/New_York"));
        assert_eq!(for_server("se-got-wg-001 in Gothenburg, Sweden"), Some("Europe/Stockholm"));
        assert_eq!(for_server("CH#12"), Some("Europe/Zurich"));
        // Not certain, so nothing is claimed.
        assert_eq!(for_server("us"), None);
        assert_eq!(for_server("US-CA#12"), None);
        assert_eq!(for_server("wg0"), None);
        assert_eq!(for_server("Office VPN"), None);
    }

    /// Every Mullvad city (December 2026) has one, and this computer knows each zone.
    #[test]
    fn covers_mullvad_cities() {
        let cities = "al-tia ar-bue au-adl au-bne au-mel au-per au-syd at-vie be-bru br-for br-sao bg-sof ca-yyc ca-mtr ca-tor ca-van cl-scl co-bog hr-zag cz-prg dk-cph ee-tll fi-hel fr-bod fr-mrs fr-par de-ber de-dus de-fra gr-ath hk-hkg hu-bud id-jpu ie-dub il-tlv it-mil it-pmo jp-osa jp-tyo my-kul mx-qro nl-ams nz-akl ng-los no-osl no-svg pe-lim ph-mnl pl-waw pt-lis ro-buh rs-beg sg-sin sk-bts si-lju za-jnb es-bcn es-mad es-vlc se-got se-mma se-sto ch-zrh th-bkk tr-ist gb-glw gb-lon gb-mnc ua-iev us-qas us-atl us-bos us-chi us-dal us-den us-det us-hou us-mkc us-lax us-txc us-mia us-nyc us-okc us-phx us-pdx us-rag us-slc us-sfo us-sjc us-sea us-uyk us-was";
        let zones = std::path::Path::new("/usr/share/zoneinfo");
        for c in cities.split(' ') {
            let z = for_server(c).unwrap_or_else(|| panic!("no time zone for {c}"));
            if zones.join("Europe").is_dir() {
                assert!(zones.join(z).exists(), "{z} isn't a real time zone");
            }
        }
    }
}

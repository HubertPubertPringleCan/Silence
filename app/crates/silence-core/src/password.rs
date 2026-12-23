//! Password and passphrase generation. Randomness comes from the operating system (`OsRng`) only.

use crate::{Error, Result};
use rand::rngs::OsRng;
use rand::Rng;
use secrecy::SecretString;
use std::sync::OnceLock;
use zeroize::Zeroizing;

pub const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
pub const DIGITS: &str = "0123456789";
pub const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.<>?/~";
/// Characters that are easy to misread (left out when `avoid_ambiguous` is on).
pub const AMBIGUOUS: &str = "Il1O0o|`'\";:,.";

/// What a character password must look like. Sites differ (some cap the length, some ban symbols).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordSpec {
    pub length: usize,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
}

impl Default for PasswordSpec {
    fn default() -> Self {
        Self { length: 24, upper: true, lower: true, digits: true, symbols: true, avoid_ambiguous: false }
    }
}

/// Characters or words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasswordMode {
    Chars(PasswordSpec),
    /// Words from the EFF large wordlist, joined by `separator`.
    Passphrase { words: usize, separator: String },
}

impl Default for PasswordMode {
    fn default() -> Self {
        PasswordMode::Chars(PasswordSpec::default())
    }
}

impl PasswordSpec {
    /// The character classes that are switched on, each filtered for ambiguity.
    pub fn classes(&self) -> Vec<Vec<char>> {
        let mut out = Vec::new();
        for (on, set) in [(self.upper, UPPER), (self.lower, LOWER), (self.digits, DIGITS), (self.symbols, SYMBOLS)] {
            if on {
                let chars: Vec<char> =
                    set.chars().filter(|c| !(self.avoid_ambiguous && AMBIGUOUS.contains(*c))).collect();
                out.push(chars);
            }
        }
        out
    }
}

pub fn generate(mode: &PasswordMode) -> Result<SecretString> {
    match mode {
        PasswordMode::Chars(spec) => generate_chars(spec),
        PasswordMode::Passphrase { words, separator } => generate_passphrase(*words, separator),
    }
}

/// A random password with at least one character of every class that is switched on.
pub fn generate_chars(spec: &PasswordSpec) -> Result<SecretString> {
    let classes = spec.classes();
    if classes.is_empty() {
        return Err(Error::Password("switch on at least one kind of character".into()));
    }
    if spec.length < classes.len() {
        return Err(Error::Password(format!(
            "a length of {} is too short for {} kinds of character",
            spec.length,
            classes.len()
        )));
    }
    if spec.length > 512 {
        return Err(Error::Password("length above 512 is not supported".into()));
    }
    let all: Vec<char> = classes.iter().flatten().copied().collect();
    let mut rng = OsRng;
    let mut chars: Zeroizing<Vec<char>> = Zeroizing::new(Vec::with_capacity(spec.length));
    for class in &classes {
        chars.push(class[rng.gen_range(0..class.len())]);
    }
    while chars.len() < spec.length {
        chars.push(all[rng.gen_range(0..all.len())]);
    }
    // Fisher–Yates, so the guaranteed characters aren't always at the front.
    for i in (1..chars.len()).rev() {
        let j = rng.gen_range(0..=i);
        chars.swap(i, j);
    }
    let s: String = chars.iter().collect();
    Ok(SecretString::from(s))
}

static WORDLIST: &str = include_str!("../assets/eff_large_wordlist.txt");

/// The EFF large wordlist (7776 words), embedded in the program.
pub fn wordlist() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        WORDLIST
            .lines()
            .filter_map(|l| l.split('\t').nth(1))
            .map(str::trim)
            .filter(|w| !w.is_empty())
            .collect()
    })
}

pub fn generate_passphrase(words: usize, separator: &str) -> Result<SecretString> {
    if words < 3 {
        return Err(Error::Password("use at least 3 words".into()));
    }
    if words > 64 {
        return Err(Error::Password("more than 64 words is not supported".into()));
    }
    let list = wordlist();
    let mut rng = OsRng;
    let mut out = Zeroizing::new(String::new());
    for i in 0..words {
        if i > 0 {
            out.push_str(separator);
        }
        out.push_str(list[rng.gen_range(0..list.len())]);
    }
    Ok(SecretString::from(out.to_string()))
}

/// Rough strength in bits, for display.
pub fn entropy_bits(mode: &PasswordMode) -> f64 {
    match mode {
        PasswordMode::Chars(spec) => {
            let n: usize = spec.classes().iter().map(Vec::len).sum();
            if n == 0 {
                0.0
            } else {
                spec.length as f64 * (n as f64).log2()
            }
        }
        PasswordMode::Passphrase { words, .. } => *words as f64 * (wordlist().len() as f64).log2(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn default_has_every_class_and_length() {
        for _ in 0..2000 {
            let p = generate_chars(&PasswordSpec::default()).unwrap();
            let p = p.expose_secret();
            assert_eq!(p.chars().count(), 24);
            assert!(p.chars().any(|c| UPPER.contains(c)));
            assert!(p.chars().any(|c| LOWER.contains(c)));
            assert!(p.chars().any(|c| DIGITS.contains(c)));
            assert!(p.chars().any(|c| SYMBOLS.contains(c)));
        }
    }

    #[test]
    fn respects_switched_off_classes_and_ambiguity() {
        let spec = PasswordSpec { length: 16, symbols: false, avoid_ambiguous: true, ..Default::default() };
        for _ in 0..1000 {
            let p = generate_chars(&spec).unwrap();
            let p = p.expose_secret();
            assert_eq!(p.len(), 16);
            assert!(!p.chars().any(|c| SYMBOLS.contains(c)));
            assert!(!p.chars().any(|c| AMBIGUOUS.contains(c)));
        }
    }

    #[test]
    fn minimum_length_is_number_of_classes() {
        let spec = PasswordSpec { length: 4, ..Default::default() };
        let p = generate_chars(&spec).unwrap();
        assert_eq!(p.expose_secret().len(), 4);
        assert!(generate_chars(&PasswordSpec { length: 3, ..Default::default() }).is_err());
        let none = PasswordSpec { upper: false, lower: false, digits: false, symbols: false, ..Default::default() };
        assert!(generate_chars(&none).is_err());
    }

    #[test]
    fn distribution_is_roughly_uniform() {
        // Lowercase only: 26 letters, 260,000 draws > 10,000 expected each.
        let spec = PasswordSpec { length: 100, upper: false, digits: false, symbols: false, ..Default::default() };
        let mut counts = [0usize; 26];
        for _ in 0..2600 {
            for c in generate_chars(&spec).unwrap().expose_secret().chars() {
                counts[(c as u8 - b'a') as usize] += 1;
            }
        }
        let expected = 10_000.0;
        let chi2: f64 = counts.iter().map(|&n| (n as f64 - expected).powi(2) / expected).sum();
        // 25 degrees of freedom; 60 is far beyond p = 0.0001, so a failure means real bias.
        assert!(chi2 < 60.0, "chi-squared {chi2} too high: {counts:?}");
        // Every position gets every class eventually (the shuffle works).
        let p = PasswordSpec::default();
        let mut first_is_upper = 0;
        for _ in 0..2000 {
            if UPPER.contains(generate_chars(&p).unwrap().expose_secret().chars().next().unwrap()) {
                first_is_upper += 1;
            }
        }
        assert!(first_is_upper < 1000, "first character is upper too often: {first_is_upper}");
    }

    #[test]
    fn passphrase_uses_wordlist() {
        assert_eq!(wordlist().len(), 7776);
        let p = generate_passphrase(6, "-").unwrap();
        let words: Vec<&str> = p.expose_secret().split('-').collect();
        // Some EFF words contain '-', so count at least 6 parts.
        assert!(words.len() >= 6);
        assert!(generate_passphrase(2, "-").is_err());
        assert!(entropy_bits(&PasswordMode::Passphrase { words: 6, separator: "-".into() }) > 77.0);
    }
}

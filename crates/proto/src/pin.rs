//! PINs are exactly six characters from `0-9A-Z`, e.g. `A8SJ3X`.

pub const PIN_LEN: usize = 6;

/// Characters used when *generating* PINs. Visually ambiguous characters
/// (`0`/`O`, `1`/`I`) are left out so players can type the PIN reliably;
/// validation still accepts the full `0-9A-Z` alphabet.
pub const PIN_GEN_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

pub fn is_pin_char(c: u8) -> bool {
    c.is_ascii_digit() || c.is_ascii_uppercase()
}

/// True when `s` is a well-formed PIN (already normalized).
pub fn is_valid(s: &str) -> bool {
    s.len() == PIN_LEN && s.bytes().all(is_pin_char)
}

/// Trims, uppercases and validates user input. Returns `None` if the result
/// is not a well-formed PIN.
pub fn normalize(input: &str) -> Option<String> {
    let s: String = input
        .trim()
        .chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .collect::<String>()
        .to_ascii_uppercase();
    is_valid(&s).then_some(s)
}

/// Extracts a PIN from an agent file name such as `quirk-A8SJ3X.exe`,
/// `quirk-A8SJ3X (1).exe` or `quirk-a8sj3x.exe`.
pub fn from_file_name(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let idx = lower.find("quirk-")?;
    let rest = &name[idx + "quirk-".len()..];
    if rest.len() < PIN_LEN {
        return None;
    }
    let candidate = rest.get(..PIN_LEN)?;
    let pin = normalize(candidate)?;
    // The PIN must end at a word boundary (".exe", " (1)", end of string).
    match rest.as_bytes().get(PIN_LEN) {
        None => Some(pin),
        Some(c) if c.is_ascii_alphanumeric() => None,
        Some(_) => Some(pin),
    }
}

/// Builds a random PIN from `PIN_GEN_ALPHABET` using the provided random bytes
/// source. Rejection sampling keeps the distribution uniform.
pub fn generate(mut fill: impl FnMut(&mut [u8])) -> String {
    let n = PIN_GEN_ALPHABET.len() as u8; // 32
    let limit = u8::MAX - (u8::MAX % n);
    let mut out = String::with_capacity(PIN_LEN);
    let mut buf = [0u8; 16];
    while out.len() < PIN_LEN {
        fill(&mut buf);
        for &b in &buf {
            if b >= limit {
                continue;
            }
            out.push(PIN_GEN_ALPHABET[(b % n) as usize] as char);
            if out.len() == PIN_LEN {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation() {
        assert!(is_valid("A8SJ3X"));
        assert!(is_valid("000000"));
        assert!(!is_valid("a8sj3x"));
        assert!(!is_valid("A8SJ3"));
        assert!(!is_valid("A8SJ3XY"));
        assert!(!is_valid("A8SJ3!"));
        assert_eq!(normalize(" a8s-j3x "), Some("A8SJ3X".into()));
    }

    #[test]
    fn file_names() {
        assert_eq!(from_file_name("quirk-A8SJ3X.exe"), Some("A8SJ3X".into()));
        assert_eq!(from_file_name("quirk-A8SJ3X (1).exe"), Some("A8SJ3X".into()));
        assert_eq!(from_file_name("C:/x/Quirk-a8sj3x.exe"), Some("A8SJ3X".into()));
        assert_eq!(from_file_name("quirk.exe"), None);
        assert_eq!(from_file_name("quirk-A8SJ3XZ.exe"), None);
    }

    #[test]
    fn generation() {
        let mut ctr = 0u8;
        let pin = generate(|b| {
            for x in b.iter_mut() {
                *x = ctr;
                ctr = ctr.wrapping_add(37);
            }
        });
        assert!(is_valid(&pin));
        assert!(pin.bytes().all(|c| PIN_GEN_ALPHABET.contains(&c)));
    }
}

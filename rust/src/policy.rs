//! The floor for new passwords, and the passphrase generator. Shared by the
//! command-line tool and the website, which includes this file by path, so the
//! two apply the same rule. Not part of the library: the format accepts any
//! password of 1 to 128 bytes, and reading a file never applies this floor.

use zeroize::Zeroizing;

/// A new password must have at least this many characters.
pub const MIN_CHARS: usize = 12;
/// The format's limit (rule R-25): at most 128 bytes.
pub const MAX_BYTES: usize = 128;
/// A new password must need at least 10^12 guesses by zxcvbn's estimate.
pub const MIN_GUESSES_LOG10: f64 = 12.0;
pub const WORDS_DEFAULT: usize = 6;
pub const WORDS_MIN: usize = 5;
/// The longest word has 9 letters, so 12 words and 11 dashes fit in 128 bytes.
pub const WORDS_MAX: usize = 12;
/// Words that make a password easier to guess in this setting, given to zxcvbn
/// as known inputs: the tool's name, and the famous examples from xkcd 936,
/// which zxcvbn's lists lack but every cracking list has.
const CONTEXT: &[&str] = &["qle", "quantum", "limitless", "encryption", "encrypt", "password", "passphrase", "correcthorsebatterystaple", "correct horse battery staple", "correct-horse-battery-staple", "tr0ub4dor&3"];
/// The EFF large wordlist (CC BY 3.0 US, see NOTICE): dice digits, a tab, a word.
const WORDLIST: &str = include_str!("../data/eff_large_wordlist.txt");

/// Why `password` may not be set as a new password, or `None` if it may. The
/// reason is one clause, for the caller to complete with its own advice.
/// zxcvbn knows common passwords, words, names, dates, keyboard patterns and
/// common substitutions. It looks at the first 100 characters only, so a long
/// password whose start is weak is refused even if the rest is strong.
pub fn weakness(password: &str) -> Option<String> {
    if password.chars().count() < MIN_CHARS {
        return Some(format!("password must be at least {MIN_CHARS} characters"));
    }
    if password.len() > MAX_BYTES {
        return Some(format!("password must be at most {MAX_BYTES} bytes"));
    }
    if password.contains('\0') {
        return Some("password must not contain a zero byte".into());
    }
    let estimate = zxcvbn::zxcvbn(password, CONTEXT);
    if estimate.guesses_log10() < MIN_GUESSES_LOG10 {
        let warning = estimate.feedback().and_then(|f| f.warning()).map(|w| format!(" ({w})")).unwrap_or_default();
        return Some(format!(
            "password is too easy to guess{warning}: about 10^{:.0} guesses would find it, and at least 10^{MIN_GUESSES_LOG10:.0} are required",
            estimate.guesses_log10().floor()
        ));
    }
    None
}

pub fn wordlist() -> Vec<&'static str> {
    WORDLIST.lines().filter_map(|line| line.split('\t').nth(1)).collect()
}

/// A uniformly random index below `n` (1 to 65536), by rejection sampling.
pub fn uniform(n: usize) -> Result<usize, getrandom::Error> {
    assert!((1..=65536).contains(&n));
    let limit = (65536 / n) * n;
    loop {
        let mut bytes = [0u8; 2];
        getrandom::fill(&mut bytes)?;
        let r = u16::from_be_bytes(bytes) as usize;
        if r < limit {
            return Ok(r % n);
        }
    }
}

/// `count` words (`WORDS_MIN` to `WORDS_MAX`) chosen independently and
/// uniformly from the wordlist, joined by dashes.
pub fn passphrase(count: usize) -> Result<Zeroizing<String>, String> {
    if !(WORDS_MIN..=WORDS_MAX).contains(&count) {
        return Err(format!("a passphrase has {WORDS_MIN} to {WORDS_MAX} words"));
    }
    let words = wordlist();
    // Room for the longest result, so the string never moves and leaves a copy.
    let mut phrase = Zeroizing::new(String::with_capacity(MAX_BYTES));
    for i in 0..count {
        if i > 0 {
            phrase.push('-');
        }
        phrase.push_str(words[uniform(words.len()).map_err(|_| "random number generator failed")?]);
    }
    Ok(phrase)
}

/// The strength of a `count`-word passphrase, in bits.
pub fn passphrase_bits(count: usize) -> f64 {
    count as f64 * (wordlist().len() as f64).log2()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floor() {
        for weak in ["", "short", "password1234", "correcthorsebatterystaple", "qwertyuiopasdfgh", "aaaaaaaaaaaaaaaaaaaa", "Summer2026!Summer", "Correct-Horse-Battery-Staple", "quantumlimitlessencryption", "QLE-password-2026"] {
            assert!(weakness(weak).is_some(), "{weak:?} accepted");
        }
        for strong in ["v8#Lq2!xRt9@pWz", "orbit-sly-pumice-brittle-overcast", "Tq7%mZ!e2#Vb9wLs"] {
            assert_eq!(weakness(strong), None, "{strong:?} refused");
        }
        assert!(weakness(&"x7Q!".repeat(33)).is_some(), "over 128 bytes");
        assert!(weakness("v8#Lq2!xRt9@pWz\0").is_some(), "zero byte");
    }

    #[test]
    fn wordlist_and_generator() {
        let words = wordlist();
        assert_eq!(words.len(), 7776);
        let unique: std::collections::HashSet<_> = words.iter().collect();
        assert_eq!(unique.len(), 7776);
        assert!(words.iter().all(|w| (3..=9).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')));
        // Every index is reachable and the draw stays in range.
        let mut hits = vec![0u32; 6];
        for _ in 0..6000 {
            hits[uniform(6).unwrap()] += 1;
        }
        assert!(hits.iter().all(|&h| h > 700 && h < 1300), "{hits:?}");
        assert_eq!(uniform(1).unwrap(), 0);
        // Each length clears the floor and the longest fits the format's limit.
        for count in WORDS_MIN..=WORDS_MAX {
            let phrase = passphrase(count).unwrap();
            assert_eq!(phrase.split('-').count(), count);
            assert_eq!(weakness(&phrase), None, "{} refused", phrase.as_str());
        }
        let longest = words.iter().map(|w| w.len()).max().unwrap();
        assert!(WORDS_MAX * longest + WORDS_MAX - 1 <= MAX_BYTES);
        assert!(passphrase(WORDS_MIN - 1).is_err() && passphrase(WORDS_MAX + 1).is_err());
        assert!((passphrase_bits(6) - 77.55).abs() < 0.01);
    }
}

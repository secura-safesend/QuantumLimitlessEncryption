//! `qle` command-line tool. EXPERIMENTAL AND UNAUDITED.
#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Mutex, PoisonError};

use qle::{Error, Format, Lock, Opened, PasswordKdf, PublicKey, SecretKey, SigningPublicKey, Unlock};
use zeroize::Zeroizing;

mod policy;

const USAGE: &str = "\
qle - Quantum Limitless Encryption (experimental, unaudited)

usage:
  qle keygen KEYFILE                       create a secret key file, print its public key
  qle pub [--format 1|2] KEYFILE           print the public key of a secret key file
  qle sigpub [--format 1|2] KEYFILE        print the signing public key of a secret key file
  qle fingerprint KEY...                   print the fingerprint of each public or signing
                                           public key (the key itself, or a file of keys)
  qle encrypt [options] INPUT OUTPUT       encrypt a file
  qle decrypt [options] INPUT OUTPUT       decrypt a file (version 1 or 2)
  qle reencrypt [options] INPUT OUTPUT     decrypt a file and encrypt it again as version 2
  qle passphrase [--words N]               print a random passphrase (default 6 words)

encrypt options:
  -r, --recipient PUBLIC_KEY               encrypt to this public key (repeatable)
  -R, --recipients-file FILE               one public key per line; # starts a comment
  -p, --password                           encrypt with a password instead
      --memory MIB                         Argon2id memory, 256 to 2048 MiB (default 1024)
      --passes N                           Argon2id passes, 1 to 4 (default 3)
  -s, --sign KEYFILE                       sign the file with your secret key file
      --format 1|2                         format version to write (default 2). Version 1
                                           uses only NIST-approved algorithms
      --iterations N                       PBKDF2 iterations, --format 1 only (default 1000000)
decrypt options:
  -k, --key KEYFILE                        decrypt with this secret key file
  -p, --password                           decrypt with a password instead
  -f, --from SIGNING_KEY                   require a signature by this signing public key
                                           (the key itself, or a file containing it)
reencrypt options (INPUT is opened as with decrypt, OUTPUT is written as with encrypt):
  -k, -p, --password-file, --psk-file, -f  how to open INPUT
  -r, -R, -s, --memory, --passes           how to lock OUTPUT
      --new-password                       lock OUTPUT with a new password
      --new-password-file FILE             read the new password from the first line of FILE
      --new-psk-file FILE                  mix a pre-shared key into OUTPUT
common options:
      --psk-file FILE                      mix in a pre-shared key (exactly 32 raw bytes)
      --password-file FILE                 read the password from the first line of FILE
                                           instead of prompting (implies --password)
  --                                       treat everything after this as a file name
  -h, --help                               show this help
  -V, --version                            show the version

A signed file is always checked when decrypted. Without --from, the signer's
fingerprint is printed but nothing says the signer is who you expect.

Long options also accept --option=VALUE. A new password must be at least 12
characters and hard to guess; `qle passphrase` makes one. INPUT and OUTPUT are
file names; a lone - is not accepted. OUTPUT must not already exist, and is
written only if everything succeeds. A file name that starts with a dash must
come after -- or be written as ./-name.
";

type Res<T> = Result<T, String>;

fn main() -> ExitCode {
    no_core_dumps();
    // Before any other thread starts, so that every thread inherits the mask.
    #[cfg(unix)]
    watch_quit();
    install_cleanup_handler();
    match arguments().and_then(|args| run(&args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            note(&format!("qle: {message}"));
            ExitCode::FAILURE
        }
    }
}

/// The arguments, as text. One that is not UTF-8 is refused with a message
/// rather than a panic.
fn arguments() -> Res<Vec<String>> {
    std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().map_err(|_| "an argument is not valid UTF-8 text: give the file a UTF-8 name, or make a link to it that has one".to_string()))
        .collect()
}

/// Keep secrets out of core files: a crash or Ctrl-\ must not write a password,
/// a key or plaintext to disk. On Linux the process is also marked not
/// dumpable, which keeps other processes of the same user from attaching a
/// debugger to it. Best effort: nothing else depends on it.
fn no_core_dumps() {
    #[cfg(unix)]
    let _ = nix::sys::resource::setrlimit(nix::sys::resource::Resource::RLIMIT_CORE, 0, 0);
    #[cfg(target_os = "linux")]
    let _ = nix::sys::prctl::set_dumpable(false);
}

/// How to name a file in a message: control characters, which could act on the
/// terminal, are written as escapes.
fn shown(name: &str) -> String {
    name.chars().map(|c| if c.is_control() { c.escape_default().to_string() } else { c.to_string() }).collect()
}

/// Print a result. A closed or full standard output is an error, not a panic.
fn say(line: &str) -> Res<()> {
    writeln!(io::stdout(), "{line}").map_err(|e| format!("cannot write to standard output: {e}"))
}

/// Print a remark for the user. Never fails: the work is already done.
fn note(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

fn run(args: &[String]) -> Res<()> {
    let Some((command, rest)) = args.split_first() else {
        return Err("bad arguments; run `qle --help` for usage".into());
    };
    let options = rest.iter().take_while(|a| a.as_str() != "--");
    if matches!(command.as_str(), "-h" | "--help" | "help") || options.clone().any(|a| a == "-h" || a == "--help") {
        return say(USAGE.trim_end());
    }
    match command.as_str() {
        "-V" | "--version" => say(&format!("qle {} (reads format versions 1 and 2, writes version 2 unless asked)", env!("CARGO_PKG_VERSION"))),
        "keygen" => keygen(one_path(rest)?),
        "pub" | "sigpub" => print_public(command, rest),
        "fingerprint" => print_fingerprints(rest),
        "encrypt" => encrypt(rest),
        "decrypt" => decrypt(rest),
        "reencrypt" => reencrypt(rest),
        "passphrase" => passphrase(rest),
        _ => Err("bad arguments; run `qle --help` for usage".into()),
    }
}

/// The single KEYFILE argument of keygen.
fn one_path(rest: &[String]) -> Res<&str> {
    match rest {
        [path] if !path.starts_with('-') => Ok(path),
        [dashes, path] if dashes == "--" => Ok(path),
        _ => Err("expected exactly one KEYFILE; run `qle --help` for usage".into()),
    }
}

fn text(e: Error) -> String {
    e.to_string()
}

fn keygen(path: &str) -> Res<()> {
    let secret = SecretKey::generate().map_err(text)?;
    // Like every output: written in full, then named, so that a failure, such
    // as a full disk, leaves no empty or partial key file. Written to the file
    // itself, past the buffer, so that no copy of the key is left in it.
    with_output(path, |out| writeln!(out.get_mut(), "{}", secret.to_text().as_str()).map_err(Error::Io)).map_err(text)?;
    say(&secret.public_key().to_text())?;
    note(&format!("fingerprint: {}", secret.public_key().fingerprint()));
    Ok(())
}

/// `qle pub` and `qle sigpub`.
fn print_public(command: &str, rest: &[String]) -> Res<()> {
    let o = parse(rest, &["--format"])?;
    let [path] = &o.paths[..] else {
        return Err("expected exactly one KEYFILE; run `qle --help` for usage".into());
    };
    let secret = read_secret(path, "KEYFILE")?;
    let format = o.format.unwrap_or(Format::V2);
    let (key_text, fingerprint) = if command == "pub" {
        let key = secret.public_key_for(format);
        (key.to_text(), key.fingerprint())
    } else {
        let key = secret.signing_public_key_for(format);
        (key.to_text(), key.fingerprint())
    };
    say(&key_text)?;
    note(&format!("fingerprint: {fingerprint}"));
    Ok(())
}

/// `qle fingerprint`: the fingerprint of each key given, so that people can
/// compare a key they received with its owner's (section 3). Each argument is a
/// key's text form or a file of them, one per line, with # comments as in -R.
fn print_fingerprints(rest: &[String]) -> Res<()> {
    let o = parse(rest, &[])?;
    if o.paths.is_empty() {
        return Err("expected at least one KEY; run `qle --help` for usage".into());
    }
    for (position, given) in o.paths.iter().enumerate() {
        // A secret key is refused, and never repeated, however it is wrapped:
        // pasted with a quote or a no-break space, it is not a file name either.
        if given.to_ascii_uppercase().contains("QLE1SEC_") {
            return Err(SECRET_KEY_GIVEN.into());
        }
        let trimmed = given.trim_matches([' ', '\t', '\n', '\r']);
        if KEY_PREFIXES.iter().any(|prefix| trimmed.starts_with(prefix)) {
            say(&describe_key(trimmed).map_err(|e| format!("argument: {e}"))?)?;
            continue;
        }
        // Named by position if it cannot be read: it may be a key's bare seed.
        let content = Zeroizing::new(read_key_list(given, &format!("argument {} as a file of keys", position + 1))?);
        let mut found = false;
        for (number, line) in content.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim_matches([' ', '\t', '\n', '\r']);
            if !line.is_empty() {
                say(&describe_key(line).map_err(|e| format!("{}, line {}: {e}", shown(given), number + 1))?)?;
                found = true;
            }
        }
        if !found {
            return Err(format!("{}: no key found", shown(given)));
        }
    }
    Ok(())
}

const KEY_PREFIXES: [&str; 5] = ["QLE1PUB_", "QLE2PUB_", "QLE1SIG_", "QLE2SIG_", "QLE1SEC_"];
const SECRET_KEY_GIVEN: &str =
    "this is a secret key, which has no fingerprint of its own; `qle pub KEYFILE` and `qle sigpub KEYFILE` print the fingerprints of its public keys";

/// One output line of `qle fingerprint`. Never repeats the key's text, so that
/// a secret key given by mistake is not echoed.
fn describe_key(text: &str) -> Res<String> {
    if text.starts_with("QLE1SEC_") {
        return Err(SECRET_KEY_GIVEN.into());
    }
    if text.starts_with("QLE1SIG_") || text.starts_with("QLE2SIG_") {
        let key = SigningPublicKey::from_text(text).map_err(text_error)?;
        return Ok(format!("{}  signing public key, version {}", key.fingerprint(), key.format().number()));
    }
    if text.starts_with("QLE1PUB_") || text.starts_with("QLE2PUB_") {
        let key = PublicKey::from_text(text).map_err(text_error)?;
        return Ok(format!("{}  public key, version {}", key.fingerprint(), key.format().number()));
    }
    Err("not a QLE public key or signing public key".into())
}

fn text_error(e: Error) -> String {
    e.to_string()
}

/// Options for a file that must not exist yet and that only the owner may read.
fn private_new_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// The most a key file, password file or pre-shared key file may hold.
const PRIVATE_FILE_LIMIT: usize = 64 * 1024;
/// The most a file of public keys may hold: 1024 version 2 keys take about 32 MB.
const KEY_LIST_LIMIT: usize = 64 << 20;

/// Read a file that holds a secret: a key, a password or a pre-shared key. A
/// message about it names `what` (the option), never the argument: a key or a
/// password given by mistake in place of a file name must not be printed.
fn read_private(path: &str, what: &str) -> Res<Zeroizing<Vec<u8>>> {
    let file = File::open(path).map_err(|e| format!("cannot read {what}: {e}"))?;
    // Room for one byte more than allowed, so that the buffer never moves and
    // leaves a copy of the secret behind.
    let mut content = Zeroizing::new(Vec::with_capacity(PRIVATE_FILE_LIMIT + 1));
    file.take(PRIVATE_FILE_LIMIT as u64 + 1).read_to_end(&mut content).map_err(|e| format!("cannot read {what}: {e}"))?;
    if content.len() > PRIVATE_FILE_LIMIT {
        return Err(format!("{what} is too large: it should hold a key or a password ({} KiB at most)", PRIVATE_FILE_LIMIT / 1024));
    }
    Ok(content)
}

/// Read a file of public keys. As with `read_private`, an argument that cannot
/// be read is not repeated: it may be a secret key given by mistake.
fn read_key_list(path: &str, what: &str) -> Res<String> {
    let file = File::open(path).map_err(|e| format!("cannot read {what}: {e}"))?;
    let mut content = Vec::new();
    file.take(KEY_LIST_LIMIT as u64 + 1).read_to_end(&mut content).map_err(|e| format!("cannot read {what}: {e}"))?;
    if content.len() > KEY_LIST_LIMIT {
        return Err(format!("{what} is too large to be a list of keys ({} MiB at most)", KEY_LIST_LIMIT >> 20));
    }
    String::from_utf8(content).map_err(|_| format!("{what} is not text"))
}

fn read_secret(path: &str, what: &str) -> Res<SecretKey> {
    let content = read_private(path, what)?;
    let text = std::str::from_utf8(&content).map_err(|_| format!("{what} is not a QLE secret key"))?;
    SecretKey::from_text(text).map_err(|e| format!("{what}: {e}"))
}

/// Passwords are normalised to Unicode NFC so the same typed text always gives
/// the same bytes (section 5.2).
fn normalise(text: &str) -> Zeroizing<String> {
    use unicode_normalization::UnicodeNormalization;
    // Room for the largest possible growth, so no partial copy is left behind
    // by a reallocation.
    let mut out = Zeroizing::new(String::with_capacity(3 * text.len()));
    out.extend(text.nfc());
    out
}

/// The password exactly as given: the first line of the file given to
/// `option`, or what was typed.
fn raw_password(file: Option<&str>, option: &str, confirm: bool, what: &str) -> Res<Zeroizing<Vec<u8>>> {
    if let Some(path) = file {
        let content = read_private(path, &format!("the file given to {option}"))?;
        let line = content.split(|&b| b == b'\n').next().unwrap_or(&[]);
        return Ok(Zeroizing::new(line.strip_suffix(b"\r").unwrap_or(line).to_vec()));
    }
    let ask = |prompt: &str| {
        // The prompt turns echo off; an interrupt must not leave it off.
        save_terminal();
        let answer = rpassword::prompt_password(prompt);
        forget_terminal();
        match answer {
            Ok(text) => Ok(Zeroizing::new(text)),
            // Ctrl-C at the prompt: stop as for any other interrupt.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => clean_up_and_exit(130),
            Err(e) => Err(format!("cannot ask for a password ({e}); without a terminal, use a password file option")),
        }
    };
    let first = ask(&format!("{what}: "))?;
    if confirm {
        let second = ask(&format!("Repeat {}: ", what.to_lowercase()))?;
        if *first != *second {
            return Err("passwords do not match".into());
        }
    }
    Ok(Zeroizing::new(first.as_bytes().to_vec()))
}

/// A password for a new file: text, normalised, long enough and hard to guess.
fn new_password(file: Option<&str>, option: &str, what: &str) -> Res<Zeroizing<String>> {
    let raw = raw_password(file, option, true, what)?;
    let password = normalise(std::str::from_utf8(&raw).map_err(|_| "password must be text (UTF-8)")?);
    check_strength(&password)?;
    Ok(password)
}

/// The floor for new passwords (see `policy`).
fn check_strength(candidate: &str) -> Res<()> {
    match policy::weakness(candidate) {
        Some(reason) => Err(format!("{reason}; `qle passphrase` makes a strong one")),
        None => Ok(()),
    }
}

/// Passwords to try on an existing file: the normalised text first, then the
/// exact bytes if they differ. The format allows any bytes, so a file made by
/// other software may use a password that is not normalised.
fn old_passwords(file: Option<&str>) -> Res<Vec<Zeroizing<Vec<u8>>>> {
    let raw = raw_password(file, "--password-file", false, "Password")?;
    let mut candidates = Vec::new();
    if let Ok(text) = std::str::from_utf8(&raw) {
        candidates.push(Zeroizing::new(normalise(text).as_bytes().to_vec()));
    }
    if candidates.first().is_none_or(|normal| **normal != *raw) {
        candidates.push(raw);
    }
    Ok(candidates)
}

#[derive(Default)]
struct Options {
    recipients: Vec<PublicKey>,
    key: Option<String>,
    sign: Option<String>,
    from: Option<SigningPublicKey>,
    password: bool,
    password_file: Option<String>,
    new_password: bool,
    new_password_file: Option<String>,
    iterations: Option<u32>,
    memory: Option<u32>,
    passes: Option<u32>,
    format: Option<Format>,
    psk: Option<Zeroizing<Vec<u8>>>,
    new_psk: Option<Zeroizing<Vec<u8>>>,
    words: Option<usize>,
    paths: Vec<String>,
}

/// Every long option, by its canonical name.
const KNOWN: &[&str] = &[
    "--recipient",
    "--recipients-file",
    "--key",
    "--sign",
    "--from",
    "--password",
    "--password-file",
    "--new-password",
    "--new-password-file",
    "--iterations",
    "--memory",
    "--passes",
    "--format",
    "--psk-file",
    "--new-psk-file",
    "--words",
];

/// Store an option that may be given only once.
fn once<T>(slot: &mut Option<T>, value: T, name: &str) -> Res<()> {
    if slot.replace(value).is_some() {
        return Err(format!("{name} given more than once"));
    }
    Ok(())
}

fn number<T: std::str::FromStr>(value: &str, name: &str) -> Res<T> {
    value.parse().map_err(|_| format!("{name} needs a whole number, not {value}"))
}

fn read_psk(path: &str, option: &str) -> Res<Zeroizing<Vec<u8>>> {
    let what = format!("the file given to {option}");
    let psk = read_private(path, &what)?;
    if psk.len() != qle::PSK_LEN {
        return Err(format!("{what} must hold exactly {} bytes, but has {}", qle::PSK_LEN, psk.len()));
    }
    if psk.iter().all(|&b| b == 0) {
        return Err(format!("{what}: a pre-shared key must be random, but this one is all zero bytes"));
    }
    Ok(psk)
}

/// Parse options and file names. Only the options in `allowed` (canonical
/// names) are accepted.
fn parse(args: &[String], allowed: &[&str]) -> Res<Options> {
    let mut o = Options::default();
    let mut it = args.iter();
    let mut only_paths = false;
    while let Some(arg) = it.next() {
        if only_paths || !arg.starts_with('-') {
            o.paths.push(arg.clone());
            continue;
        }
        if arg == "-" {
            return Err("a lone - is not accepted: name a file (for a file called -, write ./-)".into());
        }
        if arg == "--" {
            only_paths = true;
            continue;
        }
        // --option=VALUE is the same as --option VALUE.
        let (name, mut inline) = match arg.split_once('=') {
            Some((name, value)) if arg.starts_with("--") => (name, Some(value.to_string())),
            _ => (arg.as_str(), None),
        };
        let canonical = match name {
            "-r" => "--recipient",
            "-R" => "--recipients-file",
            "-k" => "--key",
            "-s" => "--sign",
            "-f" => "--from",
            "-p" => "--password",
            other => other,
        };
        if !allowed.contains(&canonical) {
            return Err(if KNOWN.contains(&canonical) {
                format!("{name} does not apply here; run `qle --help` for usage")
            } else if !name.starts_with("--") && name.chars().count() > 2 {
                // Such as -pSecret: only the option is repeated, not what follows.
                let option: String = name.chars().take(2).collect();
                format!("unknown option {option}...: give each option as a separate argument, and its value, if it takes one, as the next")
            } else {
                format!("unknown option {}", shown(name))
            });
        }
        let mut value = || -> Res<String> {
            if let Some(value) = inline.take() {
                return Ok(value);
            }
            match it.next() {
                Some(next) if !next.starts_with('-') => Ok(next.clone()),
                Some(_) => Err(format!("{name} needs a value, but the next argument starts with -")),
                None => Err(format!("{name} needs a value")),
            }
        };
        match canonical {
            "--recipient" => {
                let given = value()?;
                let key = PublicKey::from_text(&given).map_err(|e| {
                    let hint = if Path::new(&given).is_file() { "; to read public keys from a file, use -R" } else { "" };
                    format!("{name}: {e}{hint}")
                })?;
                o.recipients.push(key);
            }
            "--recipients-file" => {
                let path = value()?;
                for line in read_key_list(&path, &format!("the file given to {name}"))?.lines() {
                    // Anything from # to the end of the line is a comment.
                    let line = line.split('#').next().unwrap_or("").trim_matches([' ', '\t', '\n', '\r']);
                    if !line.is_empty() {
                        o.recipients.push(PublicKey::from_text(line).map_err(|e| format!("{}: {e}", shown(&path)))?);
                    }
                }
            }
            "--key" => once(&mut o.key, value()?, name)?,
            "--sign" => once(&mut o.sign, value()?, name)?,
            "--from" => {
                let given = value()?;
                let content = if given.starts_with("QLE1SIG_") || given.starts_with("QLE2SIG_") {
                    given
                } else {
                    read_key_list(&given, &format!("the file given to {name}"))?
                };
                once(&mut o.from, SigningPublicKey::from_text(&content).map_err(|e| format!("{name}: {e}"))?, name)?;
            }
            "--password" => o.password = true,
            "--password-file" => {
                once(&mut o.password_file, value()?, name)?;
                o.password = true;
            }
            "--new-password" => o.new_password = true,
            "--new-password-file" => {
                once(&mut o.new_password_file, value()?, name)?;
                o.new_password = true;
            }
            "--iterations" => once(&mut o.iterations, number(&value()?, name)?, name)?,
            "--memory" => once(&mut o.memory, number(&value()?, name)?, name)?,
            "--passes" => once(&mut o.passes, number(&value()?, name)?, name)?,
            "--words" => once(&mut o.words, number(&value()?, name)?, name)?,
            "--format" => {
                let format = match value()?.as_str() {
                    "1" => Format::V1,
                    "2" => Format::V2,
                    other => return Err(format!("--format must be 1 or 2, not {other}")),
                };
                once(&mut o.format, format, name)?;
            }
            "--psk-file" => once(&mut o.psk, read_psk(&value()?, name)?, name)?,
            "--new-psk-file" => once(&mut o.new_psk, read_psk(&value()?, name)?, name)?,
            _ => return Err(format!("unknown option {}", shown(name))),
        }
        if inline.is_some() {
            return Err(format!("{name} does not take a value"));
        }
    }
    Ok(o)
}

/// Parse a command that takes INPUT and OUTPUT.
fn parse_files(args: &[String], allowed: &[&str]) -> Res<Options> {
    let o = parse(args, allowed)?;
    if o.paths.len() != 2 {
        return Err("expected INPUT and OUTPUT".into());
    }
    // Checked now, before any password prompt or long computation.
    if Path::new(&o.paths[1]).symlink_metadata().is_ok() {
        return Err(format!("{}: already exists", shown(&o.paths[1])));
    }
    Ok(o)
}

/// Every recipient must have a key of the version being written. `reencrypt`
/// always writes version 2, so it does not suggest --format 1.
fn check_recipient_versions(recipients: &[PublicKey], format: Format, can_choose: bool) -> Res<()> {
    match recipients.iter().find(|r| r.format() != format) {
        None => Ok(()),
        Some(other) if format == Format::V2 => Err(format!(
            "public key {} is a version 1 key; ask its owner for their version 2 key (`qle pub KEYFILE`){}",
            other.fingerprint(),
            if can_choose { ", or write a version 1 file with --format 1" } else { "; reencrypt writes only version 2 files" }
        )),
        Some(other) => Err(format!(
            "public key {} is a version 2 key, but --format 1 needs version 1 keys (`qle pub --format 1 KEYFILE`)",
            other.fingerprint()
        )),
    }
}

/// The password stretching for a new file of `format`, from --memory and
/// --passes (version 2) or --iterations (version 1).
fn password_kdf(o: &Options, format: Format, with_password: bool) -> Res<PasswordKdf> {
    if !with_password {
        let given = [("--memory", o.memory.is_some()), ("--passes", o.passes.is_some()), ("--iterations", o.iterations.is_some())];
        if let Some((name, _)) = given.iter().find(|(_, set)| *set) {
            return Err(format!("{name} applies only when OUTPUT is locked with a password"));
        }
    }
    match format {
        Format::V2 => {
            if o.iterations.is_some() {
                return Err("--iterations is for version 1 files (--format 1); version 2 uses --memory and --passes".into());
            }
            let memory_mib = o.memory.unwrap_or(qle::ARGON2_MEMORY_DEFAULT_MIB);
            let passes = o.passes.unwrap_or(qle::ARGON2_PASSES_DEFAULT);
            if !(qle::ARGON2_MEMORY_MIN_MIB..=qle::ARGON2_MEMORY_MAX_MIB).contains(&memory_mib) {
                return Err(format!("--memory must be between {} and {} (MiB)", qle::ARGON2_MEMORY_MIN_MIB, qle::ARGON2_MEMORY_MAX_MIB));
            }
            if !(qle::ARGON2_PASSES_MIN..=qle::ARGON2_PASSES_MAX).contains(&passes) {
                return Err(format!("--passes must be between {} and {}", qle::ARGON2_PASSES_MIN, qle::ARGON2_PASSES_MAX));
            }
            Ok(PasswordKdf::Argon2id { memory_mib, passes })
        }
        Format::V1 => {
            if o.memory.is_some() || o.passes.is_some() {
                return Err("--memory and --passes are for version 2 files; version 1 uses --iterations".into());
            }
            let iterations = o.iterations.unwrap_or(qle::PBKDF2_DEFAULT);
            if !(qle::PBKDF2_MIN..=qle::PBKDF2_MAX).contains(&iterations) {
                return Err(format!("--iterations must be between {} and {}", qle::PBKDF2_MIN, qle::PBKDF2_MAX));
            }
            Ok(PasswordKdf::Pbkdf2 { iterations })
        }
    }
}

// ---- Output: written in full, then named ---------------------------------------

/// The temporary file currently being written, removed if the process is
/// interrupted. Unused when the file has no name (Linux, below).
static TEMP_FILE: Mutex<Option<PathBuf>> = Mutex::new(None);
/// The name claimed for the output where there are no hard links (see `place`),
/// removed too if the process is interrupted before the file is moved onto it.
static CLAIMED_NAME: Mutex<Option<PathBuf>> = Mutex::new(None);

fn remember(slot: &Mutex<Option<PathBuf>>, path: Option<PathBuf>) {
    if let Ok(mut slot) = slot.lock() {
        *slot = path;
    }
}

/// Create the new private file `path` and record it in `slot`, as one step
/// under the slot's lock. An interrupt is handled on another thread while this
/// one runs on, and the handler holds the lock from the moment it looks until
/// the process ends, so the file either is created and recorded before the
/// handler looks, and is removed, or is never created.
fn create_remembered(slot: &Mutex<Option<PathBuf>>, path: &Path) -> io::Result<File> {
    let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
    let file = private_new_file().open(path)?;
    *slot = Some(path.to_path_buf());
    Ok(file)
}

/// The terminal's settings from before a password prompt, put back if the run
/// is interrupted while the prompt has echo turned off.
#[cfg(unix)]
static PROMPT_TERMINAL: Mutex<Option<(File, nix::sys::termios::Termios)>> = Mutex::new(None);

fn save_terminal() {
    #[cfg(unix)]
    if let Ok(tty) = OpenOptions::new().read(true).write(true).open("/dev/tty") {
        if let (Ok(settings), Ok(mut slot)) = (nix::sys::termios::tcgetattr(&tty), PROMPT_TERMINAL.lock()) {
            *slot = Some((tty, settings));
        }
    }
}

fn forget_terminal() {
    #[cfg(unix)]
    if let Ok(mut slot) = PROMPT_TERMINAL.lock() {
        *slot = None;
    }
}

/// Stop after an interrupt: remove the unfinished output, put the terminal back
/// as it was, and exit with `code`. Runs on its own thread while the others run
/// on, so both slots stay locked until the process ends: no other thread can
/// then create a temporary file or claim a name once they have been looked at
/// (see `create_remembered`).
fn clean_up_and_exit(code: i32) -> ! {
    let temp_file = TEMP_FILE.lock().unwrap_or_else(PoisonError::into_inner);
    let claimed_name = CLAIMED_NAME.lock().unwrap_or_else(PoisonError::into_inner);
    for path in [temp_file.as_ref(), claimed_name.as_ref()].into_iter().flatten() {
        let _ = fs::remove_file(path);
    }
    #[cfg(unix)]
    if let Ok(slot) = PROMPT_TERMINAL.lock() {
        if let Some((tty, settings)) = slot.as_ref() {
            let _ = nix::sys::termios::tcsetattr(tty, nix::sys::termios::SetArg::TCSANOW, settings);
        }
    }
    std::process::exit(code);
}

fn install_cleanup_handler() {
    // Best effort: if the handler cannot be installed the tool still works,
    // but the signals may already be caught with nothing left to act on them.
    if ctrlc::set_handler(|| clean_up_and_exit(130)).is_err() {
        note("qle: note: could not watch for interrupts, so Ctrl-C may not stop this run");
    }
}

/// Ctrl-\ (SIGQUIT) stops the run like Ctrl-C, instead of the default, which
/// would leave a temporary file behind. The signal is blocked before any other
/// thread starts, so that every thread inherits that, and one thread waits for it.
#[cfg(unix)]
fn watch_quit() {
    use nix::sys::signal::{SigSet, Signal};
    let mut quit = SigSet::empty();
    quit.add(Signal::SIGQUIT);
    if quit.thread_block().is_err() {
        return;
    }
    let waiting = std::thread::Builder::new().spawn(move || {
        if quit.wait().is_ok() {
            clean_up_and_exit(131);
        }
    });
    if waiting.is_err() {
        let _ = quit.thread_unblock();
    }
}

/// Removes the temporary file when dropped: on success, on any error, and if
/// the program panics.
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        remember(&TEMP_FILE, None);
    }
}

fn in_context(what: &Path, e: io::Error) -> Error {
    Error::Io(io::Error::new(e.kind(), format!("{}: {e}", shown(&what.display().to_string()))))
}

/// Give the finished temporary file its final name without ever replacing an
/// existing file. `link` is `fs::hard_link`, which fails if the name is taken.
fn place(link: impl Fn(&Path, &Path) -> io::Result<()>, tmp: &Path, target: &Path) -> io::Result<()> {
    match link(tmp, target) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
        Err(_) => {
            // No hard links here (FAT and exFAT drives, some phone and network
            // storage). Linux can rename without ever replacing a file.
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            {
                let renamed = unnamed::rename_noreplace(tmp, target);
                if !matches!(&renamed, Err(e) if e.kind() != io::ErrorKind::AlreadyExists) {
                    return renamed;
                }
            }
            // Otherwise claim the name with a new empty file, which fails if
            // anything is already there, then move the finished file onto it.
            // Until it is moved, an interrupt removes the claimed name too.
            create_remembered(&CLAIMED_NAME, target)?;
            let moved = fs::rename(tmp, target).inspect_err(|_| {
                let _ = fs::remove_file(target);
            });
            remember(&CLAIMED_NAME, None);
            moved
        }
    }
}

/// Make a new name durable: sync the directory that holds it. Best effort.
fn sync_directory(target: &Path) {
    let dir = match target.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    if let Ok(dir) = File::open(dir) {
        let _ = dir.sync_all();
    }
}

/// Linux: write to a file that has no name (O_TMPFILE) and give it the final
/// name only once it is complete. If the process is killed, even with SIGKILL,
/// the kernel discards the file: nothing is left behind.
#[cfg(target_os = "linux")]
mod unnamed {
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::path::Path;

    use nix::fcntl::{open, AtFlags, OFlag, AT_FDCWD};
    use nix::sys::stat::Mode;
    use nix::unistd::linkat;

    /// A new unnamed file in the directory of `target`, readable by the owner
    /// only, or `None` where the kernel or filesystem cannot make one.
    pub(super) fn create(target: &Path) -> Option<File> {
        let dir = match target.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        let flags = OFlag::O_TMPFILE | OFlag::O_RDWR | OFlag::O_CLOEXEC;
        open(dir, flags, Mode::from_bits_truncate(0o600)).ok().map(File::from)
    }

    /// Give the file its name. Like a hard link, this never replaces an
    /// existing file: it fails with `AlreadyExists` instead.
    pub(super) fn link(file: &File, target: &Path) -> io::Result<()> {
        let path = format!("/proc/self/fd/{}", file.as_raw_fd());
        linkat(AT_FDCWD, path.as_str(), AT_FDCWD, target, AtFlags::AT_SYMLINK_FOLLOW).map_err(io::Error::from)
    }

    /// Rename `from` to `to`, failing with `AlreadyExists` rather than
    /// replacing a file. Other errors mean the filesystem cannot do this.
    #[cfg(target_env = "gnu")]
    pub(super) fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
        use nix::fcntl::{renameat2, RenameFlags};
        renameat2(AT_FDCWD, from, AT_FDCWD, to, RenameFlags::RENAME_NOREPLACE).map_err(io::Error::from)
    }
}

/// Write the output through a file that becomes visible under its final name
/// only on success, so a failed or interrupted run leaves no partial output
/// (R-30). The file is readable by the owner only and never replaces an
/// existing file.
fn with_output(output: &str, work: impl FnOnce(&mut BufWriter<File>) -> Result<(), Error>) -> Result<(), Error> {
    let target = Path::new(output);
    let exists = || in_context(target, io::Error::new(io::ErrorKind::AlreadyExists, "already exists"));
    if target.symlink_metadata().is_ok() {
        return Err(exists());
    }
    if target.file_name().is_none() {
        return Err(Error::InvalidInput("bad output path"));
    }
    #[cfg(target_os = "linux")]
    if let Some(file) = unnamed::create(target) {
        let mut writer = BufWriter::new(file);
        work(&mut writer)?;
        let mut file = writer.into_inner().map_err(|e| in_context(target, e.into_error()))?;
        file.sync_all().map_err(|e| in_context(target, e))?;
        return match unnamed::link(&file, target) {
            Ok(()) => {
                sync_directory(target);
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(exists()),
            // No /proc, or no hard links on this filesystem: copy the finished
            // file to a named one instead.
            Err(_) => {
                io::Seek::rewind(&mut file).map_err(|e| in_context(target, e))?;
                // File to file, past the buffer: the kernel can copy it.
                with_named_output(target, |out| io::copy(&mut file, out.get_mut()).map(|_| ()).map_err(Error::Io))
            }
        };
    }
    with_named_output(target, work)
}

/// The portable way: a private temporary file with an unpredictable name in the
/// same directory, moved into place on success and removed otherwise.
fn with_named_output(target: &Path, work: impl FnOnce(&mut BufWriter<File>) -> Result<(), Error>) -> Result<(), Error> {
    let exists = || in_context(target, io::Error::new(io::ErrorKind::AlreadyExists, "already exists"));
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|_| Error::Random)?;
    let name: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = target.with_file_name(format!(".qle-tmp-{name}"));
    let file = create_remembered(&TEMP_FILE, &tmp).map_err(|e| in_context(target, e))?;
    let guard = TempFile(tmp);
    let mut writer = BufWriter::new(file);
    work(&mut writer)?;
    let file = writer.into_inner().map_err(|e| in_context(&guard.0, e.into_error()))?;
    file.sync_all().map_err(|e| in_context(&guard.0, e))?;
    place(|from, to| fs::hard_link(from, to), &guard.0, target).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => exists(),
        _ => in_context(target, e),
    })?;
    sync_directory(target);
    Ok(())
}

fn open_input(path: &str) -> Res<BufReader<File>> {
    Ok(BufReader::new(File::open(path).map_err(|e| format!("{}: {e}", shown(path)))?))
}

/// How much of the input is remembered for a second attempt. A wrong password
/// is detected within the header of a password file, which is far smaller.
const REPLAY_LIMIT: usize = 4096;

/// Input that is opened and read only once, so that a pipe works, yet lets a
/// second password be tried: what the first attempt read is handed out again.
struct Replay<R> {
    inner: R,
    seen: Vec<u8>,
    next: usize,
    past_limit: bool,
    /// The first four bytes, which name the format version, kept for messages.
    magic: Vec<u8>,
}

impl<R: Read> Replay<R> {
    fn new(inner: R) -> Self {
        Replay { inner, seen: Vec::new(), next: 0, past_limit: false, magic: Vec::new() }
    }

    /// Start again from the first byte. False once more than `REPLAY_LIMIT`
    /// bytes have been read: by then the header was accepted, so no other
    /// password could open the file.
    fn rewind(&mut self) -> bool {
        self.next = 0;
        !self.past_limit
    }

    /// The format version named by the file's first bytes, if any.
    fn version(&self) -> Option<Format> {
        match &self.magic[..] {
            b"QLE1" => Some(Format::V1),
            b"QLE2" => Some(Format::V2),
            _ => None,
        }
    }
}

impl<R: Read> Read for Replay<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.next < self.seen.len() {
            let n = buf.len().min(self.seen.len() - self.next);
            buf[..n].copy_from_slice(&self.seen[self.next..self.next + n]);
            self.next += n;
            return Ok(n);
        }
        let n = self.inner.read(buf)?;
        let missing = 4usize.saturating_sub(self.magic.len()).min(n);
        self.magic.extend_from_slice(&buf[..missing]);
        if !self.past_limit {
            if self.seen.len() + n <= REPLAY_LIMIT {
                self.seen.extend_from_slice(&buf[..n]);
                self.next = self.seen.len();
            } else {
                self.past_limit = true;
                self.seen = Vec::new();
                self.next = 0;
            }
        }
        Ok(n)
    }
}

const KEY_FILE: &str = "the key file given to --key";
const SIGNING_KEY_FILE: &str = "the key file given to --sign";

fn seal(input: &mut impl Read, out: &mut impl Write, lock: &Lock, psk: Option<&[u8]>, signer: Option<&SecretKey>) -> Result<(), Error> {
    match signer {
        Some(signer) => qle::encrypt_signed(input, out, lock, psk, signer),
        None => qle::encrypt(input, out, lock, psk),
    }
}

fn encrypt(args: &[String]) -> Res<()> {
    let o = parse_files(
        args,
        &["--recipient", "--recipients-file", "--password", "--password-file", "--memory", "--passes", "--sign", "--format", "--iterations", "--psk-file"],
    )?;
    if o.password == !o.recipients.is_empty() {
        return Err("give either recipients or --password".into());
    }
    let format = o.format.unwrap_or(Format::V2);
    check_recipient_versions(&o.recipients, format, true)?;
    let kdf = password_kdf(&o, format, o.password)?;
    let mut input = open_input(&o.paths[0])?;
    let signer = o.sign.as_deref().map(|path| read_secret(path, SIGNING_KEY_FILE)).transpose()?;
    let psk = o.psk.as_ref().map(|p| p.as_slice());
    let password;
    let lock = if o.password {
        password = new_password(o.password_file.as_deref(), "--password-file", "Password")?;
        Lock::Password { password: password.as_bytes(), kdf }
    } else {
        Lock::Recipients(&o.recipients)
    };
    with_output(&o.paths[1], |out| seal(&mut input, out, &lock, psk, signer.as_ref())).map_err(text)
}

/// How to open an existing file: the secret key, or each password to try.
struct Credentials {
    secret: Option<SecretKey>,
    passwords: Vec<Zeroizing<Vec<u8>>>,
}

impl Credentials {
    fn from_options(o: &Options) -> Res<Self> {
        if o.password == o.key.is_some() {
            return Err("give either --key or --password".into());
        }
        let secret = o.key.as_deref().map(|path| read_secret(path, KEY_FILE)).transpose()?;
        let passwords = if secret.is_some() { Vec::new() } else { old_passwords(o.password_file.as_deref())? };
        Ok(Credentials { secret, passwords })
    }

    fn unlocks(&self) -> Vec<Unlock<'_>> {
        match &self.secret {
            Some(secret) => vec![Unlock::SecretKey(secret)],
            None => self.passwords.iter().map(|p| Unlock::Password(p)).collect(),
        }
    }
}

/// Run `attempt` with each credential in turn, until one opens the file or
/// something other than a wrong credential stops it.
fn try_each<R: Read>(input: &mut Replay<R>, unlocks: &[Unlock], mut attempt: impl FnMut(&mut Replay<R>, &Unlock) -> Result<Opened, Error>) -> Result<Opened, Error> {
    let mut result = Err(Error::DecryptionFailed);
    for unlock in unlocks {
        result = attempt(input, unlock);
        if !matches!(result, Err(Error::DecryptionFailed)) || !input.rewind() {
            break;
        }
    }
    result
}

/// Explain a failure without saying anything about the file's contents (R-06):
/// only what anyone can see from its first bytes.
fn failure_message<R: Read>(e: Error, input: &Replay<R>, from: Option<&SigningPublicKey>) -> String {
    let message = text(e);
    match (input.version(), from) {
        (Some(version), Some(from)) if from.format() != version => format!(
            "{message} (the file is format version {}, but --from names a version {} signing key; ask the sender for `qle sigpub --format {}`)",
            version.number(),
            from.format().number(),
            version.number()
        ),
        _ => message,
    }
}

fn report(opened: &Opened, from_given: bool) {
    match (&opened.signer, from_given) {
        (Some(_), true) => note("qle: signature verified: signed by the key given with --from"),
        (Some(key), false) => note(&format!("qle: signed by a key with fingerprint {}; use --from to require a known sender", key.fingerprint())),
        (None, _) => note("qle: not signed: nothing proves who sent this file"),
    }
}

fn decrypt(args: &[String]) -> Res<()> {
    let o = parse_files(args, &["--key", "--password", "--password-file", "--from", "--psk-file"])?;
    // The input is opened once, before any prompt, and read once.
    let mut input = Replay::new(open_input(&o.paths[0])?);
    let credentials = Credentials::from_options(&o)?;
    let psk = o.psk.as_ref().map(|p| p.as_slice());
    let result = try_each(&mut input, &credentials.unlocks(), |input, unlock| {
        let mut opened = None;
        with_output(&o.paths[1], |out| {
            opened = Some(qle::decrypt_streaming(input, out, unlock, psk, o.from.as_ref())?);
            Ok(())
        })?;
        Ok(opened.expect("set when the output was written"))
    });
    let opened = result.map_err(|e| failure_message(e, &input, o.from.as_ref()))?;
    report(&opened, o.from.is_some());
    Ok(())
}

// ---- reencrypt: decrypt and encrypt in one pass ---------------------------------

/// Plaintext passed from the decrypting thread to the encrypting one. `End`
/// says whether the whole input decrypted and verified.
enum Piece {
    Data(Zeroizing<Vec<u8>>),
    End(bool),
}

struct PipeWriter(SyncSender<Piece>);

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.0
            .send(Piece::Data(Zeroizing::new(buf.to_vec())))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "the new file could not be written"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reads what the decrypting thread sends. The end of the input is reported
/// only once that thread says everything verified; any other end is an error,
/// so the new file cannot be completed from input that failed to verify.
struct PipeReader {
    from: Receiver<Piece>,
    current: Zeroizing<Vec<u8>>,
    at: usize,
    finished: bool,
}

impl Read for PipeReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.at == self.current.len() {
            if self.finished {
                return Ok(0);
            }
            match self.from.recv() {
                Ok(Piece::Data(data)) => {
                    self.current = data;
                    self.at = 0;
                }
                Ok(Piece::End(true)) => self.finished = true,
                Ok(Piece::End(false)) | Err(_) => return Err(io::Error::other("the input file could not be decrypted")),
            }
        }
        let n = out.len().min(self.current.len() - self.at);
        out[..n].copy_from_slice(&self.current[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// What a new file is locked with.
struct NewLock<'a> {
    lock: Lock<'a>,
    psk: Option<&'a [u8]>,
    signer: Option<&'a SecretKey>,
}

/// Decrypt `input` on one thread and encrypt the plaintext to `out` on this
/// one. Succeeds only if both do; a decryption failure is reported as such.
fn reencrypt_once(input: &mut (impl Read + Send), unlock: &Unlock, psk: Option<&[u8]>, from: Option<&SigningPublicKey>, out: &mut impl Write, new: &NewLock) -> Result<Opened, Error> {
    let (sender, receiver) = sync_channel(2);
    std::thread::scope(|scope| {
        let opener = std::thread::Builder::new()
            .spawn_scoped(scope, move || {
                let mut pipe = PipeWriter(sender.clone());
                let result = qle::decrypt_streaming(input, &mut pipe, unlock, psk, from);
                let _ = sender.send(Piece::End(result.is_ok()));
                result
            })
            .map_err(Error::Io)?;
        let mut pipe = PipeReader { from: receiver, current: Zeroizing::new(Vec::new()), at: 0, finished: false };
        let sealed = seal(&mut pipe, out, &new.lock, new.psk, new.signer);
        // Lets the other thread stop if encryption ended early.
        drop(pipe);
        match opener.join().map_err(|_| Error::Internal("the decrypting thread stopped"))? {
            // Whatever else went wrong, a failed decryption is reported as such.
            Err(Error::DecryptionFailed) => Err(Error::DecryptionFailed),
            // Decryption stopped because encryption did, for a reason of its
            // own, such as a full disk: that reason is the one to report.
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe => Err(sealed.err().unwrap_or(Error::Io(e))),
            Err(e) => Err(e),
            Ok(opened) => sealed.map(|()| opened),
        }
    })
}

fn reencrypt(args: &[String]) -> Res<()> {
    let o = parse_files(
        args,
        &[
            "--key",
            "--password",
            "--password-file",
            "--from",
            "--psk-file",
            "--recipient",
            "--recipients-file",
            "--new-password",
            "--new-password-file",
            "--new-psk-file",
            "--sign",
            "--memory",
            "--passes",
        ],
    )?;
    if o.new_password == !o.recipients.is_empty() {
        return Err("give either new recipients (-r, -R) or --new-password for OUTPUT".into());
    }
    check_recipient_versions(&o.recipients, Format::V2, false)?;
    let kdf = password_kdf(&o, Format::V2, o.new_password)?;
    let mut input = Replay::new(open_input(&o.paths[0])?);
    let credentials = Credentials::from_options(&o)?;
    let signer = o.sign.as_deref().map(|path| read_secret(path, SIGNING_KEY_FILE)).transpose()?;
    let new_password = if o.new_password { Some(new_password(o.new_password_file.as_deref(), "--new-password-file", "New password")?) } else { None };
    let lock = match &new_password {
        Some(password) => Lock::Password { password: password.as_bytes(), kdf },
        None => Lock::Recipients(&o.recipients),
    };
    let new = NewLock { lock, psk: o.new_psk.as_ref().map(|p| p.as_slice()), signer: signer.as_ref() };
    let psk = o.psk.as_ref().map(|p| p.as_slice());
    let result = try_each(&mut input, &credentials.unlocks(), |input, unlock| {
        let mut opened = None;
        with_output(&o.paths[1], |out| {
            opened = Some(reencrypt_once(input, unlock, psk, o.from.as_ref(), out, &new)?);
            Ok(())
        })?;
        Ok(opened.expect("set when the output was written"))
    });
    let opened = result.map_err(|e| failure_message(e, &input, o.from.as_ref()))?;
    // First what was learned about the input, then what the output is.
    match (&opened.signer, o.from.is_some()) {
        (Some(_), true) => note("qle: the input's signature verified: it was signed by the key given with --from"),
        (Some(key), false) => note(&format!("qle: the input was signed by a key with fingerprint {}; use --from to require a known sender", key.fingerprint())),
        (None, _) => note("qle: the input was not signed: nothing proves who sent it"),
    }
    note(&format!("qle: read a version {} file; wrote a version 2 file", opened.format.number()));
    match (&opened.signer, &signer) {
        (Some(_), None) => note("qle: a signature cannot be carried over to a new file: the output is not signed (use --sign to sign it yourself)"),
        (Some(original), Some(own)) => note(&format!(
            "qle: the input's signature, by {}, cannot be carried over; the output is signed by your key instead ({})",
            original.fingerprint(),
            own.signing_public_key_for(Format::V2).fingerprint()
        )),
        (None, Some(own)) => note(&format!("qle: the output is signed by your key ({})", own.signing_public_key_for(Format::V2).fingerprint())),
        (None, None) => {}
    }
    if psk.is_some() && new.psk.is_none() {
        note("qle: the input used a pre-shared key and the output does not (use --new-psk-file to keep one)");
    }
    Ok(())
}

// ---- passphrase -----------------------------------------------------------------

fn passphrase(args: &[String]) -> Res<()> {
    let o = parse(args, &["--words"])?;
    if !o.paths.is_empty() {
        return Err("passphrase takes no file names; run `qle --help` for usage".into());
    }
    let count = o.words.unwrap_or(policy::WORDS_DEFAULT);
    if !(policy::WORDS_MIN..=policy::WORDS_MAX).contains(&count) {
        return Err(format!("--words must be between {} and {}", policy::WORDS_MIN, policy::WORDS_MAX));
    }
    let phrase = policy::passphrase(count)?;
    say(&phrase)?;
    note(&format!(
        "qle: {count} words chosen at random from the {} of the EFF Large Wordlist (CC BY 3.0 US): {:.1} bits",
        policy::wordlist().len(),
        policy::passphrase_bits(count)
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let mut id = [0u8; 8];
        getrandom::fill(&mut id).unwrap();
        let dir = std::env::temp_dir().join(format!("qle-test-{name}-{}", u64::from_le_bytes(id)));
        fs::create_dir(&dir).unwrap();
        dir
    }

    /// On a filesystem without hard links the output is still written, and
    /// still never over an existing file.
    #[test]
    fn output_without_hard_links() {
        let dir = scratch("nolink");
        let (tmp, target) = (dir.join("tmp"), dir.join("out"));
        let no_links = |_: &Path, _: &Path| Err(io::Error::from(io::ErrorKind::PermissionDenied));
        fs::write(&tmp, b"finished").unwrap();
        place(no_links, &tmp, &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"finished");
        assert!(!tmp.exists());
        fs::write(&tmp, b"second").unwrap();
        assert_eq!(place(no_links, &tmp, &target).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"finished");
        // With hard links, an existing target is refused the same way.
        assert_eq!(place(|a, b| fs::hard_link(a, b), &tmp, &target).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        fs::remove_dir_all(dir).unwrap();
    }

    /// The output appears only on success, never over an existing file, and a
    /// failure leaves nothing in the directory.
    #[test]
    fn output_appears_only_on_success() {
        let dir = scratch("output");
        let target = dir.join("out");
        let name = target.to_str().unwrap();
        assert!(with_output(name, |w| w.write_all(b"partial").map_err(Error::Io).and(Err(Error::DecryptionFailed))).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "a failed run left a file behind");
        with_output(name, |w| w.write_all(b"done").map_err(Error::Io)).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"done");
        assert!(matches!(with_output(name, |w| w.write_all(b"again").map_err(Error::Io)), Err(Error::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists));
        assert_eq!(fs::read(&target).unwrap(), b"done");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        // The portable path behaves the same.
        let second = dir.join("second");
        assert!(with_named_output(&second, |_| Err(Error::DecryptionFailed)).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        with_named_output(&second, |w| w.write_all(b"named").map_err(Error::Io)).unwrap();
        assert_eq!(fs::read(&second).unwrap(), b"named");
        fs::remove_dir_all(dir).unwrap();
    }

    /// Reads `source` in small pieces, as a pipe may deliver it.
    struct Trickle<'a>(&'a [u8]);

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.0.len()).min(700);
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    /// A second attempt sees the same bytes without the source being read
    /// again, until more has been read than is kept.
    #[test]
    fn replay_reads_the_source_once() {
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let mut input = Replay::new(Trickle(&data));
        let mut first = vec![0u8; 3000];
        input.read_exact(&mut first).unwrap();
        assert!(input.rewind());
        let mut again = vec![0u8; 1000];
        input.read_exact(&mut again).unwrap();
        assert_eq!(first[..1000], again[..]);
        // Rewinding part way through a replay starts from the first byte again.
        assert!(input.rewind());
        let mut all = Vec::new();
        input.read_to_end(&mut all).unwrap();
        assert_eq!(all, data);
        assert!(!input.rewind());
        assert!(input.seen.is_empty());
        assert_eq!(input.magic, data[..4]);
    }

    #[test]
    fn option_parsing() {
        let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let dir = scratch("parse");
        let file = |name: &str, content: &[u8]| {
            let path = dir.join(name);
            fs::write(&path, content).unwrap();
            path.to_str().unwrap().to_string()
        };
        let all = KNOWN;
        let (key, psk, short) = (file("k", b"x"), file("psk", &[1u8; 32]), file("short", &[1u8; 33]));
        assert_eq!(parse_files(&args(&["-k", &key, "--", "-in", "-out"]), all).unwrap().paths, ["-in", "-out"]);
        assert!(parse_files(&args(&[&format!("--key={key}"), "in", "missing-out"]), all).unwrap().key.is_some());
        assert!(parse_files(&args(&["-k", "-p", "in", "missing-out"]), all).err().unwrap().contains("needs a value"));
        assert!(parse_files(&args(&["-k", &key, "-k", &key, "in", "missing-out"]), all).err().unwrap().contains("more than once"));
        assert!(parse_files(&args(&["--password=yes", "in", "missing-out"]), all).err().unwrap().contains("does not take a value"));
        assert!(parse_files(&args(&["--psk-file", &short, "in", "missing-out"]), all).err().unwrap().contains("exactly 32 bytes"));
        assert!(parse_files(&args(&["--psk-file", &psk, "in", "missing-out"]), all).unwrap().psk.is_some());
        assert!(parse_files(&args(&["-p", "in", &key]), all).err().unwrap().contains("already exists"));
        assert!(parse_files(&args(&["--nonsense", "in", "missing-out"]), all).err().unwrap().contains("unknown option"));
        assert!(parse_files(&args(&["-k", &key, "in", "-"]), all).err().unwrap().contains("lone -"));
        assert_eq!(parse_files(&args(&["-k", &key, "in", "--", "-"]), all).unwrap().paths, ["in", "-"]);
        assert!(parse_files(&args(&["-r", &key, "in", "missing-out"]), all).err().unwrap().contains("use -R"));
        assert!(parse_files(&args(&["--format", "3", "in", "missing-out"]), all).err().unwrap().contains("1 or 2"));
        assert!(parse_files(&args(&["--memory", "lots", "in", "missing-out"]), all).err().unwrap().contains("whole number"));
        assert_eq!(parse_files(&args(&["--format=1", "in", "missing-out"]), all).unwrap().format, Some(Format::V1));
        // An option that exists but belongs to another command.
        assert!(parse_files(&args(&["--sign", &key, "in", "missing-out"]), &["--key"]).err().unwrap().contains("does not apply"));
        assert!(one_path(&args(&["--help"])).is_err());
        assert_eq!(one_path(&args(&["--", "-odd"])).unwrap(), "-odd");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn password_stretching_options() {
        let o = |memory: Option<u32>, passes: Option<u32>, iterations: Option<u32>| Options { memory, passes, iterations, ..Options::default() };
        assert_eq!(password_kdf(&o(None, None, None), Format::V2, true).unwrap(), PasswordKdf::default());
        assert_eq!(password_kdf(&o(Some(256), Some(1), None), Format::V2, true).unwrap(), PasswordKdf::Argon2id { memory_mib: 256, passes: 1 });
        assert!(password_kdf(&o(Some(255), None, None), Format::V2, true).is_err());
        assert!(password_kdf(&o(Some(2049), None, None), Format::V2, true).is_err());
        assert!(password_kdf(&o(None, Some(5), None), Format::V2, true).is_err());
        assert!(password_kdf(&o(None, None, Some(600_000)), Format::V2, true).is_err());
        assert_eq!(password_kdf(&o(None, None, Some(600_000)), Format::V1, true).unwrap(), PasswordKdf::Pbkdf2 { iterations: 600_000 });
        assert!(password_kdf(&o(Some(256), None, None), Format::V1, true).is_err());
        assert!(password_kdf(&o(Some(256), None, None), Format::V2, false).is_err());
    }

    #[test]
    fn new_password_floor() {
        let refused = check_strength("password1234").unwrap_err();
        assert!(refused.contains("too easy to guess") && refused.ends_with("`qle passphrase` makes a strong one"), "{refused}");
        assert!(check_strength("short").unwrap_err().contains("at least 12 characters"));
        assert!(check_strength("cobalt-unwind-stood-galley-reach-prism").is_ok());
    }

    fn sealed(secret: &SecretKey, signer: Option<&SecretKey>, message: &[u8]) -> Vec<u8> {
        let mut file = Vec::new();
        let recipients = [secret.public_key()];
        seal(&mut &message[..], &mut file, &Lock::Recipients(&recipients), None, signer).unwrap();
        file
    }

    #[test]
    fn reencrypt_passes_everything_through_or_nothing() {
        let (a, b, c) = (SecretKey::from_seed(&[1; 32]), SecretKey::from_seed(&[2; 32]), SecretKey::from_seed(&[3; 32]));
        let message: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let source = sealed(&a, Some(&c), &message);
        let recipients = [b.public_key()];
        let new = NewLock { lock: Lock::Recipients(&recipients), psk: None, signer: Some(&b) };
        // Success: b can open the new file, which b signed.
        let mut out = Vec::new();
        let opened = reencrypt_once(&mut &source[..], &Unlock::SecretKey(&a), None, Some(&c.signing_public_key()), &mut out, &new).unwrap();
        assert_eq!(opened.signer, Some(c.signing_public_key()));
        let reopened = qle::decrypt(&mut &out[..], &Unlock::SecretKey(&b), None, Some(&b.signing_public_key())).unwrap();
        assert_eq!(&reopened.plaintext[..], &message[..]);
        // The wrong key, a wrong expected sender, or a damaged input: the
        // decryption error is reported, and the output is never completed.
        let mut damaged = source.clone();
        let at = damaged.len() - 100;
        damaged[at] ^= 1;
        for (input, key, from) in [(&source, &b, None), (&source, &a, Some(b.signing_public_key())), (&damaged, &a, None)] {
            let mut out = Vec::new();
            let result = reencrypt_once(&mut &input[..], &Unlock::SecretKey(key), None, from.as_ref(), &mut out, &new);
            assert!(matches!(result, Err(Error::DecryptionFailed)));
            assert!(qle::decrypt(&mut &out[..], &Unlock::SecretKey(&b), None, None).is_err());
        }
    }
}

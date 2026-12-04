//! `qle` command-line tool. EXPERIMENTAL AND UNAUDITED.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;

use qle::{Error, Lock, PublicKey, SecretKey, SigningPublicKey, Unlock};
use zeroize::Zeroizing;

const USAGE: &str = "\
qle - Quantum Limitless Encryption v1 (experimental, unaudited)

usage:
  qle keygen KEYFILE                       create a secret key file, print its public key
  qle pub KEYFILE                          print the public key of a secret key file
  qle sigpub KEYFILE                       print the signing public key of a secret key file
  qle encrypt [options] INPUT OUTPUT       encrypt a file
  qle decrypt [options] INPUT OUTPUT       decrypt a file

encrypt options:
  -r, --recipient PUBLIC_KEY               encrypt to this public key (repeatable)
  -R, --recipients-file FILE               one public key per line; # starts a comment
  -p, --password                           encrypt with a password instead
      --iterations N                       PBKDF2 iterations (default 1000000)
  -s, --sign KEYFILE                       sign the file with your secret key file
decrypt options:
  -f, --from SIGNING_KEY                   require a signature by this signing public key
                                           (the key itself, or a file containing it)
  -k, --key KEYFILE                        decrypt with this secret key file
  -p, --password                           decrypt with a password instead
common options:
      --psk-file FILE                      mix in a pre-shared key (exactly 32 raw bytes)
      --password-file FILE                 read the password from the first line of FILE
                                           instead of prompting (implies --password)
  --                                       treat everything after this as a file name
  -h, --help                               show this help
  -V, --version                            show the version

A signed file is always checked when decrypted. Without --from, the signer's
fingerprint is printed but nothing says the signer is who you expect.

Long options also accept --option=VALUE. New passwords must be at least 12
characters. INPUT and OUTPUT are file names; a lone - is not accepted. OUTPUT
must not already exist. A file name that starts with a dash must come after --
or be written as ./-name.
";

const MIN_NEW_PASSWORD_CHARS: usize = 12;

type Res<T> = Result<T, String>;

fn main() -> ExitCode {
    install_cleanup_handler();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            note(&format!("qle: {message}"));
            ExitCode::FAILURE
        }
    }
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
        "-V" | "--version" => say(&format!("qle {} (format QLE1)", env!("CARGO_PKG_VERSION"))),
        "keygen" => keygen(one_path(rest)?),
        "pub" => {
            let key = read_secret(one_path(rest)?)?.public_key();
            say(&key.to_text())?;
            note(&format!("fingerprint: {}", key.fingerprint()));
            Ok(())
        }
        "sigpub" => {
            let key = read_secret(one_path(rest)?)?.signing_public_key();
            say(&key.to_text())?;
            note(&format!("fingerprint: {}", key.fingerprint()));
            Ok(())
        }
        "encrypt" => encrypt(rest),
        "decrypt" => decrypt(rest),
        _ => Err("bad arguments; run `qle --help` for usage".into()),
    }
}

/// The single KEYFILE argument of keygen, pub and sigpub.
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
    let mut file = private_new_file().open(path).map_err(|e| format!("{path}: {e}"))?;
    writeln!(file, "{}", secret.to_text().as_str()).map_err(|e| format!("{path}: {e}"))?;
    say(&secret.public_key().to_text())?;
    note(&format!("fingerprint: {}", secret.public_key().fingerprint()));
    Ok(())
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

fn read_secret(path: &str) -> Res<SecretKey> {
    let content = Zeroizing::new(fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?);
    SecretKey::from_text(&content).map_err(|e| format!("{path}: {e}"))
}

/// Passwords are normalised to Unicode NFC so the same typed text always gives
/// the same bytes (SPEC section 5.2).
fn normalise(text: &str) -> Zeroizing<String> {
    use unicode_normalization::UnicodeNormalization;
    // Room for the largest possible growth, so no partial copy is left behind
    // by a reallocation.
    let mut out = Zeroizing::new(String::with_capacity(3 * text.len()));
    out.extend(text.nfc());
    out
}

/// The password exactly as given: the first line of FILE, or what was typed.
fn raw_password(file: Option<&str>, confirm: bool) -> Res<Zeroizing<Vec<u8>>> {
    if let Some(path) = file {
        let content = Zeroizing::new(fs::read(path).map_err(|e| format!("{path}: {e}"))?);
        let line = content.split(|&b| b == b'\n').next().unwrap_or(&[]);
        return Ok(Zeroizing::new(line.strip_suffix(b"\r").unwrap_or(line).to_vec()));
    }
    let ask = |prompt: &str| {
        rpassword::prompt_password(prompt)
            .map(Zeroizing::new)
            .map_err(|e| format!("cannot ask for a password ({e}); without a terminal, use --password-file"))
    };
    let first = ask("Password: ")?;
    if confirm {
        let second = ask("Repeat password: ")?;
        if *first != *second {
            return Err("passwords do not match".into());
        }
    }
    Ok(Zeroizing::new(first.as_bytes().to_vec()))
}

/// A password for a new file: text, normalised, and long enough.
fn new_password(file: Option<&str>) -> Res<Zeroizing<String>> {
    let raw = raw_password(file, true)?;
    let password = normalise(std::str::from_utf8(&raw).map_err(|_| "password must be text (UTF-8)")?);
    if password.chars().count() < MIN_NEW_PASSWORD_CHARS {
        return Err(format!("password must be at least {MIN_NEW_PASSWORD_CHARS} characters"));
    }
    Ok(password)
}

/// Passwords to try on an existing file: the normalised text first, then the
/// exact bytes if they differ. The format allows any bytes, so a file made by
/// other software may use a password that is not normalised.
fn old_passwords(file: Option<&str>) -> Res<Vec<Zeroizing<Vec<u8>>>> {
    let raw = raw_password(file, false)?;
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
    iterations: Option<u32>,
    psk: Option<Zeroizing<Vec<u8>>>,
    paths: Vec<String>,
}

/// Store an option that may be given only once.
fn once<T>(slot: &mut Option<T>, value: T, name: &str) -> Res<()> {
    if slot.replace(value).is_some() {
        return Err(format!("{name} given more than once"));
    }
    Ok(())
}

fn parse(args: &[String]) -> Res<Options> {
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
        let mut value = || -> Res<String> {
            if let Some(value) = inline.take() {
                return Ok(value);
            }
            match it.next() {
                Some(next) if !next.starts_with('-') => Ok(next.clone()),
                Some(next) => Err(format!("{name} needs a value, but is followed by {next}")),
                None => Err(format!("{name} needs a value")),
            }
        };
        match name {
            "-r" | "--recipient" => {
                let given = value()?;
                let key = PublicKey::from_text(&given).map_err(|e| {
                    let hint = if Path::new(&given).is_file() { "; to read public keys from a file, use -R" } else { "" };
                    format!("{name}: {e}{hint}")
                })?;
                o.recipients.push(key);
            }
            "-R" | "--recipients-file" => {
                let path = value()?;
                for line in fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?.lines() {
                    // Anything from # to the end of the line is a comment.
                    let line = line.split('#').next().unwrap_or("").trim_matches([' ', '\t', '\n', '\r']);
                    if !line.is_empty() {
                        o.recipients.push(PublicKey::from_text(line).map_err(|e| format!("{path}: {e}"))?);
                    }
                }
            }
            "-k" | "--key" => once(&mut o.key, value()?, name)?,
            "-s" | "--sign" => once(&mut o.sign, value()?, name)?,
            "-f" | "--from" => {
                let given = value()?;
                let content = if given.starts_with("QLE1SIG_") { given } else { fs::read_to_string(&given).map_err(|e| format!("{given}: {e}"))? };
                once(&mut o.from, SigningPublicKey::from_text(&content).map_err(|e| format!("{name}: {e}"))?, name)?;
            }
            "-p" | "--password" => o.password = true,
            "--password-file" => {
                once(&mut o.password_file, value()?, name)?;
                o.password = true;
            }
            "--iterations" => once(&mut o.iterations, value()?.parse().map_err(|_| "bad iteration count")?, name)?,
            "--psk-file" => {
                let path = value()?;
                let psk = Zeroizing::new(fs::read(&path).map_err(|e| format!("{path}: {e}"))?);
                if psk.len() != qle::PSK_LEN {
                    return Err(format!("{path}: a pre-shared key file must hold exactly {} bytes, but has {}", qle::PSK_LEN, psk.len()));
                }
                if psk.iter().all(|&b| b == 0) {
                    return Err(format!("{path}: a pre-shared key must be random, but this one is all zero bytes"));
                }
                once(&mut o.psk, psk, name)?;
            }
            _ => return Err(format!("unknown option {name}")),
        }
        if inline.is_some() {
            return Err(format!("{name} does not take a value"));
        }
    }
    if o.paths.len() != 2 {
        return Err("expected INPUT and OUTPUT".into());
    }
    // Checked now, before any password prompt or long computation.
    if Path::new(&o.paths[1]).symlink_metadata().is_ok() {
        return Err(format!("{}: already exists", o.paths[1]));
    }
    Ok(o)
}

/// The temporary file currently being written, removed if the process is
/// interrupted.
static TEMP_FILE: Mutex<Option<PathBuf>> = Mutex::new(None);

fn set_temp(path: Option<PathBuf>) {
    if let Ok(mut slot) = TEMP_FILE.lock() {
        *slot = path;
    }
}

fn install_cleanup_handler() {
    // Best effort: if the handler cannot be installed the tool still works,
    // but the signals may already be caught with nothing left to act on them.
    let installed = ctrlc::set_handler(|| {
        if let Ok(slot) = TEMP_FILE.lock() {
            if let Some(path) = slot.as_ref() {
                let _ = fs::remove_file(path);
            }
        }
        std::process::exit(130);
    });
    if installed.is_err() {
        note("qle: note: could not watch for interrupts, so Ctrl-C may not stop this run");
    }
}

/// Removes the temporary file when dropped: on success, on any error, and if
/// the program panics.
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        set_temp(None);
    }
}

fn in_context(what: &Path, e: io::Error) -> Error {
    Error::Io(io::Error::new(e.kind(), format!("{}: {e}", what.display())))
}

/// Give the finished temporary file its final name without ever replacing an
/// existing file. `link` is `fs::hard_link`, which fails if the name is taken.
fn place(link: impl Fn(&Path, &Path) -> io::Result<()>, tmp: &Path, target: &Path) -> io::Result<()> {
    match link(tmp, target) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
        Err(_) => {
            // No hard links here (FAT and exFAT drives, some phone and network
            // storage). Claim the name with a new empty file, which fails if
            // anything is already there, then move the finished file onto it.
            private_new_file().open(target)?;
            fs::rename(tmp, target).inspect_err(|_| {
                let _ = fs::remove_file(target);
            })
        }
    }
}

/// Write through a private temporary file in the same directory and move it
/// into place only on success, so a failed or interrupted run leaves no partial
/// output (R-30). The temporary file is readable by the owner only, has an
/// unpredictable name, and is never moved over an existing file.
fn with_output(output: &str, work: impl FnOnce(&mut BufWriter<File>) -> Result<(), Error>) -> Result<(), Error> {
    let target = Path::new(output);
    let exists = || in_context(target, io::Error::new(io::ErrorKind::AlreadyExists, "already exists"));
    if target.symlink_metadata().is_ok() {
        return Err(exists());
    }
    if target.file_name().is_none() {
        return Err(Error::InvalidInput("bad output path"));
    }
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|_| Error::Random)?;
    let name: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = target.with_file_name(format!(".qle-tmp-{name}"));
    let file = private_new_file().open(&tmp).map_err(|e| in_context(target, e))?;
    set_temp(Some(tmp.clone()));
    let guard = TempFile(tmp);
    let mut writer = BufWriter::new(file);
    work(&mut writer)?;
    let file = writer.into_inner().map_err(|e| in_context(&guard.0, e.into_error()))?;
    file.sync_all().map_err(|e| in_context(&guard.0, e))?;
    place(|from, to| fs::hard_link(from, to), &guard.0, target).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => exists(),
        _ => in_context(target, e),
    })
}

fn open_input(path: &str) -> Res<BufReader<File>> {
    Ok(BufReader::new(File::open(path).map_err(|e| format!("{path}: {e}"))?))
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
}

impl<R: Read> Replay<R> {
    fn new(inner: R) -> Self {
        Replay { inner, seen: Vec::new(), next: 0, past_limit: false }
    }

    /// Start again from the first byte. False once more than `REPLAY_LIMIT`
    /// bytes have been read: by then the header was accepted, so no other
    /// password could open the file.
    fn rewind(&mut self) -> bool {
        self.next = 0;
        !self.past_limit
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

fn encrypt(args: &[String]) -> Res<()> {
    let o = parse(args)?;
    if o.key.is_some() || o.from.is_some() {
        return Err("--key and --from are for decrypt".into());
    }
    if o.password == !o.recipients.is_empty() {
        return Err("give either recipients or --password".into());
    }
    if o.iterations.is_some() && !o.password {
        return Err("--iterations only applies with --password".into());
    }
    let iterations = o.iterations.unwrap_or(qle::PBKDF2_DEFAULT);
    if !(qle::PBKDF2_MIN..=qle::PBKDF2_MAX).contains(&iterations) {
        return Err(format!("--iterations must be between {} and {}", qle::PBKDF2_MIN, qle::PBKDF2_MAX));
    }
    let mut input = open_input(&o.paths[0])?;
    let signer = o.sign.as_deref().map(read_secret).transpose()?;
    let psk = o.psk.as_ref().map(|p| p.as_slice());
    let password;
    let lock = if o.password {
        password = new_password(o.password_file.as_deref())?;
        Lock::Password { password: password.as_bytes(), iterations }
    } else {
        Lock::Recipients(&o.recipients)
    };
    with_output(&o.paths[1], |out| match &signer {
        Some(signer) => qle::encrypt_signed(&mut input, out, &lock, psk, signer),
        None => qle::encrypt(&mut input, out, &lock, psk),
    })
    .map_err(text)
}

fn decrypt(args: &[String]) -> Res<()> {
    let o = parse(args)?;
    if !o.recipients.is_empty() || o.iterations.is_some() || o.sign.is_some() {
        return Err("recipient, iteration and --sign options are for encrypt".into());
    }
    if o.password == o.key.is_some() {
        return Err("give either --key or --password".into());
    }
    // The input is opened once, before any prompt, and read once.
    let mut input = Replay::new(open_input(&o.paths[0])?);
    let psk = o.psk.as_ref().map(|p| p.as_slice());
    let secret = o.key.as_deref().map(read_secret).transpose()?;
    let passwords = if secret.is_some() { Vec::new() } else { old_passwords(o.password_file.as_deref())? };
    let unlocks: Vec<Unlock> = match &secret {
        Some(secret) => vec![Unlock::SecretKey(secret)],
        None => passwords.iter().map(|p| Unlock::Password(p)).collect(),
    };
    let mut signer = None;
    let mut result = Err(Error::DecryptionFailed);
    for unlock in &unlocks {
        result = with_output(&o.paths[1], |out| {
            signer = qle::decrypt_verified(&mut input, out, unlock, psk, o.from.as_ref())?;
            Ok(())
        });
        if !matches!(result, Err(Error::DecryptionFailed)) || !input.rewind() {
            break;
        }
    }
    result.map_err(text)?;
    match (signer, &o.from) {
        (Some(_), Some(_)) => note("qle: signature verified: signed by the key given with --from"),
        (Some(key), None) => note(&format!("qle: signed by a key with fingerprint {}; use --from to require a known sender", key.fingerprint())),
        (None, _) => note("qle: not signed: nothing proves who sent this file"),
    }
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
        let (key, psk, short) = (file("k", b"x"), file("psk", &[1u8; 32]), file("short", &[1u8; 33]));
        assert_eq!(parse(&args(&["-k", &key, "--", "-in", "-out"])).unwrap().paths, ["-in", "-out"]);
        assert!(parse(&args(&[&format!("--key={key}"), "in", "missing-out"])).unwrap().key.is_some());
        assert!(parse(&args(&["-k", "-p", "in", "missing-out"])).err().unwrap().contains("needs a value"));
        assert!(parse(&args(&["-k", &key, "-k", &key, "in", "missing-out"])).err().unwrap().contains("more than once"));
        assert!(parse(&args(&["--password=yes", "in", "missing-out"])).err().unwrap().contains("does not take a value"));
        assert!(parse(&args(&["--psk-file", &short, "in", "missing-out"])).err().unwrap().contains("exactly 32 bytes"));
        assert!(parse(&args(&["--psk-file", &psk, "in", "missing-out"])).unwrap().psk.is_some());
        assert!(parse(&args(&["-p", "in", &key])).err().unwrap().contains("already exists"));
        assert!(parse(&args(&["--nonsense", "in", "missing-out"])).err().unwrap().contains("unknown option"));
        assert!(parse(&args(&["-k", &key, "in", "-"])).err().unwrap().contains("lone -"));
        assert_eq!(parse(&args(&["-k", &key, "in", "--", "-"])).unwrap().paths, ["in", "-"]);
        assert!(parse(&args(&["-r", &key, "in", "missing-out"])).err().unwrap().contains("use -R"));
        assert!(one_path(&args(&["--help"])).is_err());
        assert_eq!(one_path(&args(&["--", "-odd"])).unwrap(), "-odd");
        fs::remove_dir_all(dir).unwrap();
    }
}

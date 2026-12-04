//! `qle` command-line tool. EXPERIMENTAL AND UNAUDITED.

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Write};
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
  -h, --help                               show this help
  -V, --version                            show the version

A signed file is always checked when decrypted. Without --from, the signer's
fingerprint is printed but nothing says the signer is who you expect.

New passwords must be at least 12 characters. OUTPUT must not already exist.
";

const MIN_NEW_PASSWORD_CHARS: usize = 12;

type Res<T> = Result<T, String>;

fn main() -> ExitCode {
    install_cleanup_handler();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("qle: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Res<()> {
    match args.first().map(String::as_str) {
        Some("keygen") if args.len() == 2 => keygen(&args[1]),
        Some("pub") if args.len() == 2 => {
            println!("{}", read_secret(&args[1])?.public_key().to_text());
            Ok(())
        }
        Some("sigpub") if args.len() == 2 => {
            let key = read_secret(&args[1])?.signing_public_key();
            println!("{}", key.to_text());
            eprintln!("fingerprint: {}", key.fingerprint());
            Ok(())
        }
        Some("-h" | "--help" | "help") => {
            print!("{USAGE}");
            Ok(())
        }
        Some("-V" | "--version") => {
            println!("qle {} (format QLE1)", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("encrypt") => encrypt(&args[1..]),
        Some("decrypt") => decrypt(&args[1..]),
        _ => Err("bad arguments; run `qle --help` for usage".into()),
    }
}

fn text(e: Error) -> String {
    e.to_string()
}

fn keygen(path: &str) -> Res<()> {
    let secret = SecretKey::generate().map_err(text)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| format!("{path}: {e}"))?;
    writeln!(file, "{}", secret.to_text().as_str()).map_err(|e| format!("{path}: {e}"))?;
    println!("{}", secret.public_key().to_text());
    Ok(())
}

fn read_secret(path: &str) -> Res<SecretKey> {
    let content = Zeroizing::new(fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?);
    SecretKey::from_text(&content).map_err(text)
}

/// Passwords are normalised to Unicode NFC so the same typed text always gives
/// the same bytes (SPEC section 5.2).
fn normalise(text: &str) -> Zeroizing<String> {
    use unicode_normalization::UnicodeNormalization;
    Zeroizing::new(text.nfc().collect())
}

fn read_password(file: Option<&str>, new: bool) -> Res<Zeroizing<String>> {
    let password = if let Some(path) = file {
        let content = Zeroizing::new(fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?);
        normalise(content.lines().next().unwrap_or(""))
    } else {
        let first = Zeroizing::new(rpassword::prompt_password("Password: ").map_err(|e| e.to_string())?);
        if new {
            let second = Zeroizing::new(rpassword::prompt_password("Repeat password: ").map_err(|e| e.to_string())?);
            if *first != *second {
                return Err("passwords do not match".into());
            }
        }
        normalise(&first)
    };
    if new && password.chars().count() < MIN_NEW_PASSWORD_CHARS {
        return Err(format!("password must be at least {MIN_NEW_PASSWORD_CHARS} characters"));
    }
    Ok(password)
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

fn parse(args: &[String]) -> Res<Options> {
    let mut o = Options::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().cloned().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "-r" | "--recipient" => o.recipients.push(PublicKey::from_text(&value()?).map_err(text)?),
            "-R" | "--recipients-file" => {
                let path = value()?;
                for line in fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?.lines() {
                    let line = line.trim();
                    if !line.is_empty() && !line.starts_with('#') {
                        o.recipients.push(PublicKey::from_text(line).map_err(text)?);
                    }
                }
            }
            "-k" | "--key" => o.key = Some(value()?),
            "-s" | "--sign" => o.sign = Some(value()?),
            "-f" | "--from" => {
                let given = value()?;
                let content = if given.starts_with("QLE1SIG_") { given } else { fs::read_to_string(&given).map_err(|e| format!("{given}: {e}"))? };
                o.from = Some(SigningPublicKey::from_text(&content).map_err(text)?);
            }
            "-p" | "--password" => o.password = true,
            "--password-file" => {
                o.password_file = Some(value()?);
                o.password = true;
            }
            "--iterations" => o.iterations = Some(value()?.parse().map_err(|_| "bad iteration count")?),
            "--psk-file" => {
                let path = value()?;
                o.psk = Some(Zeroizing::new(fs::read(&path).map_err(|e| format!("{path}: {e}"))?));
            }
            s if s.starts_with('-') && s.len() > 1 => return Err(format!("unknown option {s}")),
            _ => o.paths.push(arg.clone()),
        }
    }
    if o.paths.len() != 2 {
        return Err("expected INPUT and OUTPUT".into());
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
    // Best effort: if the handler cannot be installed the tool still works.
    let _ = ctrlc::set_handler(|| {
        if let Ok(slot) = TEMP_FILE.lock() {
            if let Some(path) = slot.as_ref() {
                let _ = fs::remove_file(path);
            }
        }
        std::process::exit(130);
    });
}

/// Write through a private temporary file in the same directory and move it
/// into place only on success, so a failed or interrupted run leaves no partial
/// output (R-30). The temporary file is readable by the owner only, has an
/// unpredictable name, and is never moved over an existing file.
fn with_output(output: &str, work: impl FnOnce(&mut BufWriter<File>) -> Result<(), Error>) -> Res<()> {
    let target = Path::new(output);
    if target.symlink_metadata().is_ok() {
        return Err(format!("{output}: already exists"));
    }
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|_| "random number generator failed".to_string())?;
    let mut name = target.file_name().ok_or("bad output path")?.to_os_string();
    name.push(format!(".qle-tmp-{}", suffix.iter().map(|b| format!("{b:02x}")).collect::<String>()));
    let tmp: PathBuf = target.with_file_name(name);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    set_temp(Some(tmp.clone()));
    let mut writer = BufWriter::new(file);
    let result = work(&mut writer)
        .and_then(|()| writer.into_inner().map_err(|e| Error::Io(e.into_error())))
        .and_then(|file| file.sync_all().map_err(Error::Io))
        .map_err(text)
        // hard_link fails if the target exists, so nothing is ever overwritten.
        .and_then(|()| fs::hard_link(&tmp, target).map_err(|e| format!("{output}: {e}")));
    let _ = fs::remove_file(&tmp);
    set_temp(None);
    result
}

fn open_input(path: &str) -> Res<BufReader<File>> {
    Ok(BufReader::new(File::open(path).map_err(|e| format!("{path}: {e}"))?))
}

fn encrypt(args: &[String]) -> Res<()> {
    let o = parse(args)?;
    if o.key.is_some() || o.from.is_some() {
        return Err("--key and --from are for decrypt".into());
    }
    if o.password == !o.recipients.is_empty() {
        return Err("give either recipients or --password".into());
    }
    let mut input = open_input(&o.paths[0])?;
    let psk = o.psk.as_ref().map(|p| p.as_slice());
    let password;
    let lock = if o.password {
        password = read_password(o.password_file.as_deref(), true)?;
        Lock::Password { password: password.as_bytes(), iterations: o.iterations.unwrap_or(qle::PBKDF2_DEFAULT) }
    } else {
        Lock::Recipients(&o.recipients)
    };
    let signer = o.sign.as_deref().map(read_secret).transpose()?;
    with_output(&o.paths[1], |out| match &signer {
        Some(signer) => qle::encrypt_signed(&mut input, out, &lock, psk, signer),
        None => qle::encrypt(&mut input, out, &lock, psk),
    })
}

fn decrypt(args: &[String]) -> Res<()> {
    let o = parse(args)?;
    if !o.recipients.is_empty() || o.iterations.is_some() || o.sign.is_some() {
        return Err("recipient, iteration and --sign options are for encrypt".into());
    }
    if o.password == o.key.is_some() {
        return Err("give either --key or --password".into());
    }
    let mut input = open_input(&o.paths[0])?;
    let psk = o.psk.as_ref().map(|p| p.as_slice());
    let (secret, password);
    let unlock = if let Some(path) = &o.key {
        secret = read_secret(path)?;
        Unlock::SecretKey(&secret)
    } else {
        password = read_password(o.password_file.as_deref(), false)?;
        Unlock::Password(password.as_bytes())
    };
    let mut signer = None;
    with_output(&o.paths[1], |out| {
        signer = qle::decrypt_verified(&mut input, out, &unlock, psk, o.from.as_ref())?;
        Ok(())
    })?;
    match (signer, &o.from) {
        (Some(_), Some(_)) => eprintln!("qle: signature verified: signed by the key given with --from"),
        (Some(key), None) => eprintln!("qle: signed by a key with fingerprint {}; use --from to require a known sender", key.fingerprint()),
        (None, _) => eprintln!("qle: not signed: nothing proves who sent this file"),
    }
    Ok(())
}

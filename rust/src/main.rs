//! `qle` command-line tool. EXPERIMENTAL AND UNAUDITED.

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use qle::{Error, Lock, PublicKey, SecretKey, Unlock};
use zeroize::Zeroizing;

const USAGE: &str = "\
qle - Quantum Limitless Encryption v1 (experimental, unaudited)

usage:
  qle keygen KEYFILE                       create a secret key file, print its public key
  qle pub KEYFILE                          print the public key of a secret key file
  qle encrypt [options] INPUT OUTPUT       encrypt a file
  qle decrypt [options] INPUT OUTPUT       decrypt a file

encrypt options:
  -r, --recipient PUBLIC_KEY               encrypt to this public key (repeatable)
  -R, --recipients-file FILE               one public key per line; # starts a comment
  -p, --password                           encrypt with a password instead
      --iterations N                       PBKDF2 iterations (default 1000000)
decrypt options:
  -k, --key KEYFILE                        decrypt with this secret key file
  -p, --password                           decrypt with a password instead
common options:
      --psk-file FILE                      mix in a pre-shared key (32 to 64 raw bytes)

The password is read from the QLE_PASSWORD environment variable if set,
otherwise typed at a prompt. OUTPUT must not already exist.
";

type Res<T> = Result<T, String>;

fn main() -> ExitCode {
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
        Some("encrypt") => encrypt(&args[1..]),
        Some("decrypt") => decrypt(&args[1..]),
        _ => Err(format!("bad arguments\n\n{USAGE}")),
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

fn read_password(confirm: bool) -> Res<Zeroizing<String>> {
    if let Ok(p) = std::env::var("QLE_PASSWORD") {
        return Ok(Zeroizing::new(p));
    }
    let first = Zeroizing::new(rpassword::prompt_password("Password: ").map_err(|e| e.to_string())?);
    if confirm {
        let second = Zeroizing::new(rpassword::prompt_password("Repeat password: ").map_err(|e| e.to_string())?);
        if *first != *second {
            return Err("passwords do not match".into());
        }
    }
    Ok(first)
}

#[derive(Default)]
struct Options {
    recipients: Vec<PublicKey>,
    key: Option<String>,
    password: bool,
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
            "-p" | "--password" => o.password = true,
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

/// Write through a temporary file in the same directory and rename it into
/// place only on success, so a failed run never leaves partial output (R-30).
fn with_output(output: &str, work: impl FnOnce(&mut BufWriter<File>) -> Result<(), Error>) -> Res<()> {
    let target = Path::new(output);
    if target.exists() {
        return Err(format!("{output}: already exists"));
    }
    let mut name = target.file_name().ok_or("bad output path")?.to_os_string();
    name.push(format!(".qle-tmp-{}", std::process::id()));
    let tmp: PathBuf = target.with_file_name(name);
    let file = OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let mut writer = BufWriter::new(file);
    let result = work(&mut writer)
        .and_then(|()| writer.into_inner().map_err(|e| Error::Io(e.into_error())))
        .and_then(|file| file.sync_all().map_err(Error::Io));
    match result {
        Ok(()) => fs::rename(&tmp, target).map_err(|e| format!("{output}: {e}")),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(text(e))
        }
    }
}

fn open_input(path: &str) -> Res<BufReader<File>> {
    Ok(BufReader::new(File::open(path).map_err(|e| format!("{path}: {e}"))?))
}

fn encrypt(args: &[String]) -> Res<()> {
    let o = parse(args)?;
    if o.key.is_some() {
        return Err("--key is for decrypt".into());
    }
    if o.password == !o.recipients.is_empty() {
        return Err("give either recipients or --password".into());
    }
    let mut input = open_input(&o.paths[0])?;
    let psk = o.psk.as_ref().map(|p| p.as_slice());
    let password;
    let lock = if o.password {
        password = read_password(true)?;
        Lock::Password { password: password.as_bytes(), iterations: o.iterations.unwrap_or(qle::PBKDF2_DEFAULT) }
    } else {
        Lock::Recipients(&o.recipients)
    };
    with_output(&o.paths[1], |out| qle::encrypt(&mut input, out, &lock, psk))
}

fn decrypt(args: &[String]) -> Res<()> {
    let o = parse(args)?;
    if !o.recipients.is_empty() || o.iterations.is_some() {
        return Err("recipient and iteration options are for encrypt".into());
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
        password = read_password(false)?;
        Unlock::Password(password.as_bytes())
    };
    with_output(&o.paths[1], |out| qle::decrypt(&mut input, out, &unlock, psk))
}

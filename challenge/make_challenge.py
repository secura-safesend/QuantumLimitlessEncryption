#!/usr/bin/env python3
"""Build the public QLE challenge files.

usage: make_challenge.py OUTPUT_DIR SECRETS_FILE

OUTPUT_DIR receives the public files (the site uses site/challenge).
SECRETS_FILE receives every answer and the level 3 secret key. It must be a new
file outside this repository; keep it offline and never commit it. Nothing
secret is printed.

Needs the packages "cryptography" and "Pillow". Run it on a machine you control:
whoever runs it has seen the level 3 secret key.
"""
import hashlib
import io
import json
import os
import pathlib
import secrets
import sys

from PIL import Image, ImageDraw, ImageFont

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "reference" / "python"))
import qle  # noqa: E402

if not __debug__:  # the checks of the files written below are asserts, which python -O removes
    sys.exit("make_challenge.py: run it without -O (or PYTHONOPTIMIZE)")
if len(sys.argv) != 3:
    sys.exit(__doc__)
out = pathlib.Path(sys.argv[1])
secrets_path = pathlib.Path(sys.argv[2])
# Checked before anything is written, so a refusal leaves no partial output.
if REPO in secrets_path.resolve().parents:
    sys.exit("refusing: SECRETS_FILE is inside the repository, where it could be committed")
if secrets_path.exists():
    sys.exit(f"refusing: {secrets_path} already exists")
out.mkdir(parents=True, exist_ok=True)
words = (pathlib.Path(__file__).parent / "wordlist.txt").read_text().split()


def flag():
    # 256 random bits. The hash of each flag is published, so a flag must be
    # no easier to guess than the encryption is to break.
    return "QLE{" + secrets.token_hex(32) + "}"


answers = {}
public = {"format": "QLE1", "levels": []}


def sha(path):
    return hashlib.sha256((out / path).read_bytes()).hexdigest()


# ---- Level 1: a weak password ------------------------------------------------
password = secrets.choice(words)
f1 = flag()
(out / "level1.qle").write_bytes(qle.encrypt(
    f"Level 1 solved. Weak passwords lose, whatever the cipher.\nFlag: {f1}\n".encode(),
    password=password.encode(), iterations=qle.PBKDF2_MIN))
answers["level1"] = {"password": password, "flag": f1}
public["levels"].append({"level": 1, "files": {"level1.qle": sha("level1.qle")},
                         "flag_sha256": hashlib.sha256(f1.encode()).hexdigest()})

# ---- Level 2: a broken random generator ----------------------------------------
# Simulates an implementation whose random generator repeats itself (a violation
# of rule R-11): two files end up with the same salt and the same file key, so the
# same payload key and nonces. This is NOT something a correct QLE writer can do.
f2 = flag()
known = (b"This file was encrypted by a QLE writer with a broken random generator. "
         b"It produced the same file key and salt twice. Compare the two ciphertexts.\n")
secret = f"Level 2 solved. Never reuse a key and nonce. Flag: {f2}\n".encode()
assert len(secret) <= len(known)
strong_password = secrets.token_urlsafe(24).encode()
file_key, salt = os.urandom(32), os.urandom(16)
wrap_key = qle.password_wrap_key(strong_password, salt, qle.PBKDF2_MIN)
body = (qle.MAGIC + bytes([qle.MODE_PASSWORD, 0]) + salt
        + qle.PBKDF2_MIN.to_bytes(4, "big") + qle.wrap_file_key(wrap_key, file_key))
mac, payload_key = qle.file_keys(file_key, None, body)
(out / "level2-known.txt").write_bytes(known)
(out / "level2-known.qle").write_bytes(body + mac + qle.seal_payload(payload_key, known))
(out / "level2-secret.qle").write_bytes(body + mac + qle.seal_payload(payload_key, secret))
answers["level2"] = {"flag": f2, "password": strong_password.decode()}
public["levels"].append({"level": 2, "files": {n: sha(n) for n in
                         ("level2-known.txt", "level2-known.qle", "level2-secret.qle")},
                         "flag_sha256": hashlib.sha256(f2.encode()).hexdigest()})

# ---- Level 3: full strength ------------------------------------------------------
seed = os.urandom(32)
pub = qle.public_key(seed)
f3_message, f3_image = flag(), flag()
flag_font = ImageFont.load_default(size=30)
width = int(ImageDraw.Draw(Image.new("RGB", (1, 1))).textlength(f3_image, font=flag_font)) + 120
img = Image.new("RGB", (width, 420), (12, 18, 32))
draw = ImageDraw.Draw(img)
draw.rectangle((16, 16, width - 16, 404), outline=(94, 234, 212), width=3)
draw.text((width // 2, 110), "You decrypted the QLE level 3 image.", anchor="mm",
          fill=(226, 232, 240), font=ImageFont.load_default(size=36))
draw.text((width // 2, 215), f3_image, anchor="mm", fill=(94, 234, 212), font=flag_font)
draw.text((width // 2, 320), "Please report how, privately: see SECURITY.md", anchor="mm",
          fill=(148, 163, 184), font=ImageFont.load_default(size=24))
png = io.BytesIO()
img.save(png, format="PNG")
(out / "level3-message.qle").write_bytes(qle.encrypt(
    f"Level 3 solved. You have broken QLE itself. Flag: {f3_message}\n"
    "Please report how, privately: see SECURITY.md\n".encode(), recipients=[pub]))
(out / "level3-image.qle").write_bytes(qle.encrypt(png.getvalue(), recipients=[pub]))
(out / "level3-public-key.txt").write_text(qle.encode_public(pub) + "\n")
secret_text = qle.encode_secret(seed)
answers["level3"] = {"secret_key": secret_text, "message_flag": f3_message, "image_flag": f3_image}
public["levels"].append({
    "level": 3,
    "files": {n: sha(n) for n in ("level3-message.qle", "level3-image.qle", "level3-public-key.txt")},
    "secret_key_sha256": hashlib.sha256(secret_text.encode()).hexdigest(),
    "message_flag_sha256": hashlib.sha256(f3_message.encode()).hexdigest(),
    "image_flag_sha256": hashlib.sha256(f3_image.encode()).hexdigest(),
})

(out / "challenge.json").write_text(json.dumps(public, indent=1) + "\n")
fd = os.open(secrets_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as f:
    f.write("QLE CHALLENGE SECRETS -- KEEP OFFLINE, NEVER COMMIT OR SHARE\n\n")
    f.write(json.dumps(answers, indent=1) + "\n")

# Self-check without printing anything secret.
assert qle.decrypt((out / "level1.qle").read_bytes(), password=password.encode())
assert qle.decrypt((out / "level3-image.qle").read_bytes(), seed=seed) == png.getvalue()
a = (out / "level2-known.qle").read_bytes()[122:]
b = (out / "level2-secret.qle").read_bytes()[122:]
n = len(secret)
assert bytes(x ^ y ^ z for x, y, z in zip(a[:n], b[:n], known[:n])) == secret
print(f"wrote public challenge files to {out}; secrets to {secrets_path}")

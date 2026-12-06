const worker = new Worker("./worker.js", { type: "module" });
const pending = new Map();
let nextId = 1;
worker.onmessage = ({ data }) => {
  const { resolve, reject } = pending.get(data.id);
  pending.delete(data.id);
  if (data.error) reject(new Error(data.error));
  else resolve(data.result);
};
worker.onerror = () => {
  for (const { reject } of pending.values()) reject(new Error("could not load the QLE module"));
  pending.clear();
};
const call = (op, args) =>
  new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    worker.postMessage({ id, op, args });
  });

const $ = (id) => document.getElementById(id);
// Around key text the format allows only space, tab and line ends (SPEC section 3).
const keyText = (text) => text.replace(/^[ \t\n\r]+|[ \t\n\r]+$/g, "");
const status = (id, text, kind = "") => {
  $(id).textContent = (kind === "good" ? "✓ " : "") + text;
  $(id).className = "status " + kind;
};
const bytesLabel = (n) =>
  n < 1024 ? `${n} bytes` : n < 1048576 ? `${(n / 1024).toFixed(1)} KiB` : `${(n / 1048576).toFixed(1)} MiB`;
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

async function busy(button, statusId, message, work) {
  button.disabled = true;
  status(statusId, message);
  try {
    await work();
  } catch (error) {
    const hint =
      error.message === "decryption failed"
        ? "Decryption failed. Check the key or password, the file, and that the right mode is selected above."
        : error.message;
    status(statusId, "Error: " + hint, "bad");
  } finally {
    button.disabled = false;
  }
}

function offerDownload(linkId, bytes, name, type = "application/octet-stream") {
  const link = $(linkId);
  if (link.href.startsWith("blob:")) URL.revokeObjectURL(link.href);
  link.href = URL.createObjectURL(new Blob([bytes], { type }));
  link.download = name;
  link.hidden = false;
}

// Withdraw a download offered earlier, so that a failed attempt leaves nothing stale.
function forgetDownload(linkId) {
  const link = $(linkId);
  if (link.href.startsWith("blob:")) URL.revokeObjectURL(link.href);
  link.removeAttribute("href");
  link.hidden = true;
}

// ---- Mode switch -------------------------------------------------------------
let mode = "key";
for (const tab of document.querySelectorAll("[data-mode]")) {
  tab.addEventListener("click", () => {
    mode = tab.dataset.mode;
    for (const t of document.querySelectorAll("[data-mode]")) t.setAttribute("aria-pressed", t === tab);
    $("key-fields").hidden = mode !== "key";
    $("password-fields").hidden = mode !== "password";
    // Start fetching the password checker now, so it is ready when needed.
    if (mode === "password") call("loadPolicy").catch(() => {});
  });
}

// ---- Keys ----------------------------------------------------------------------
$("generate").addEventListener("click", () =>
  busy($("generate"), "key-status", "Generating…", async () => {
    const [secret, publicKey] = await call("keygen");
    $("secret-key").value = secret;
    $("public-key").value = publicKey;
    status("key-status", "New key pair generated in this browser tab.", "good");
  }),
);
$("reveal").addEventListener("click", () => {
  const field = $("secret-key");
  field.type = field.type === "password" ? "text" : "password";
  const hidden = field.type === "password";
  $("reveal").textContent = hidden ? "Show" : "Hide";
  $("reveal").setAttribute("aria-label", hidden ? "Show secret key" : "Hide secret key");
});

// ---- Passphrase ----------------------------------------------------------------
$("suggest").addEventListener("click", () =>
  busy($("suggest"), "password-status", "Choosing words…", async () => {
    const { phrase, bits } = await call("passphrase", { words: 6 });
    const field = $("password");
    field.value = phrase;
    field.type = "text";
    status(
      "password-status",
      `Six words chosen at random in this tab (${bits.toFixed(0)} bits). Write it down: nobody can recover a forgotten password.`,
      "good",
    );
  }),
);

// ---- Encrypt -------------------------------------------------------------------
let sealed = null;
let signedNote = "";
async function plaintextInput() {
  const file = $("file-input").files[0];
  if (file) {
    if (file.size > 256 * 1048576) throw new Error("This demo is limited to 256 MiB. Use the command-line tool for larger files.");
    return { data: new Uint8Array(await file.arrayBuffer()), name: file.name };
  }
  return { data: new TextEncoder().encode($("message").value), name: "message.txt" };
}

$("encrypt").addEventListener("click", () =>
  busy($("encrypt"), "encrypt-status", "Encrypting…", async () => {
    // Forget the previous result first, so a failed attempt leaves nothing stale.
    sealed = null;
    $("cipher-box").hidden = true;
    forgetDownload("download-sealed");
    signedNote = "";
    const { data, name } = await plaintextInput();
    const started = performance.now();
    if (mode === "key") {
      const publicKey = keyText($("public-key").value);
      if (!publicKey) throw new Error("Generate a key pair or paste a public key first.");
      let signer = null;
      if ($("sign").checked) {
        signer = keyText($("secret-key").value);
        if (!signer) throw new Error("Signing needs your secret key. Generate a key pair or paste one, or untick the box.");
      }
      sealed = await call("encryptRecipient", { data, publicKey, signer });
      signedNote = signer ? " Signed with your key." : "";
    } else {
      const password = $("password").value.normalize("NFC");
      if (!password) throw new Error("Enter a password first.");
      // The worker refuses a password below the command-line tool's floor.
      status("encrypt-status", "Stretching the password (Argon2id, 256 MiB)…");
      sealed = await call("encryptPassword", { data, password });
    }
    const ms = performance.now() - started;
    $("cipher-preview").textContent = hex(sealed.subarray(0, 96)) + "…";
    $("cipher-box").hidden = false;
    offerDownload("download-sealed", sealed, name + ".qle");
    status(
      "encrypt-status",
      `Encrypted ${bytesLabel(data.length)} into ${bytesLabel(sealed.length)} in ${ms.toFixed(0)} ms.${signedNote} No data was sent anywhere.`,
      "good",
    );
  }),
);

$("clear-file").addEventListener("click", () => {
  $("file-input").value = "";
});

// ---- Decrypt -------------------------------------------------------------------
function showPlaintext(bytes) {
  const image = $("plain-image");
  const textBox = $("plain-text");
  image.hidden = true;
  textBox.hidden = true;
  const isPng = bytes[0] === 0x89 && bytes[1] === 0x50;
  const isJpeg = bytes[0] === 0xff && bytes[1] === 0xd8;
  if (isPng || isJpeg) {
    if (image.src.startsWith("blob:")) URL.revokeObjectURL(image.src);
    image.src = URL.createObjectURL(new Blob([bytes], { type: isPng ? "image/png" : "image/jpeg" }));
    image.hidden = false;
  } else {
    try {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, 20000));
      textBox.textContent = text + (bytes.length > 20000 ? "\n…" : "");
      textBox.hidden = false;
    } catch {
      textBox.textContent = "(binary data: use the download link)";
      textBox.hidden = false;
    }
  }
  offerDownload("download-plain", bytes, "decrypted.bin");
  $("plain-box").hidden = false;
}

$("decrypt").addEventListener("click", () =>
  busy($("decrypt"), "decrypt-status", "Decrypting…", async () => {
    // Forget the previous result first, so a failed attempt leaves nothing stale.
    $("plain-box").hidden = true;
    forgetDownload("download-plain");
    const image = $("plain-image");
    if (image.src.startsWith("blob:")) URL.revokeObjectURL(image.src);
    image.removeAttribute("src");
    $("plain-text").textContent = "";
    const file = $("sealed-input").files[0];
    const data = file ? new Uint8Array(await file.arrayBuffer()) : sealed;
    if (!data) throw new Error("Encrypt something above, or choose a .qle file.");
    let result;
    let mine = null;
    if (mode === "key") {
      const secret = keyText($("secret-key").value);
      if (!secret) throw new Error("A secret key is needed to decrypt.");
      result = await call("decryptSecret", { data, secret });
      mine = await call("signingFingerprints", { secret });
    } else {
      result = await call("decryptPassword", { data, password: $("password").value.normalize("NFC") });
    }
    showPlaintext(result.data);
    const who = !result.signer
      ? "Not signed: nothing proves who sent it."
      : mine && result.signer === mine[result.version - 1]
        ? "Signature valid: signed by the secret key above."
        : `Signature valid: signed by a key with fingerprint ${result.signer}. Check that fingerprint with the sender.`;
    status("decrypt-status", `Decrypted and verified ${bytesLabel(result.data.length)} (format version ${result.version}). ${who}`, "good");
  }),
);

// ---- Benchmark -----------------------------------------------------------------
$("benchmark").addEventListener("click", () =>
  busy($("benchmark"), "benchmark-status", "Running: encrypting and decrypting 32 MiB…", async () => {
    const megabytes = 32;
    const { encryptMs, decryptMs, ok } = await call("benchmark", { megabytes });
    if (!ok) throw new Error("benchmark round trip failed");
    const rate = (ms) => ((megabytes / ms) * 1000).toFixed(0);
    status(
      "benchmark-status",
      `Encrypt: ${rate(encryptMs)} MiB/s. Decrypt: ${rate(decryptMs)} MiB/s. Measured in this browser, on one thread.`,
      "good",
    );
  }),
);

// ---- Challenge -----------------------------------------------------------------
// What has been solved is public. If level 3 has been, say so at the top of the page.
const PART_NAMES = {
  level1: "Level 1",
  level2: "Level 2",
  "level3-message": "the level 3 message",
  "level3-image": "the level 3 image",
};
const day = (iso) => new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" });
function showSolves(state) {
  const solved = Object.keys(PART_NAMES).filter((key) => state.solved[key]);
  const list = solved.map((key) => `${PART_NAMES[key]} on ${day(state.solved[key].solved_at)}`).join("; ");
  let note = "";
  if (state.closed) note = " The challenge is closed: new solves are no longer recorded.";
  else if (!state.recording) note = " This copy of the site shows the record but does not add to it.";
  $("solve-record").textContent = (solved.length ? `First solved: ${list}.` : "Nobody has solved a level yet.") + note;
  if (state.broken) {
    $("broken-date").textContent = day(state.broken_at) + " (UTC)";
    $("broken-parts").textContent = solved.filter((key) => key.startsWith("level3")).map((key) => PART_NAMES[key]).join(" and ");
    $("broken").hidden = false;
  }
}
// The record lives on the server. If it cannot be read, say so: silence must
// never be mistaken for "nothing has been solved".
async function challengeRecord(flag) {
  const response = await fetch("/api/challenge", flag
    ? { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ flag }) }
    : undefined);
  if (!response.ok) {
    // A refusal will not change on a second try; a server fault might.
    throw Object.assign(new Error("record unavailable"), { final: response.status < 500 });
  }
  const state = await response.json();
  if (typeof state.solved !== "object" || state.solved === null) throw new Error("record unavailable");
  return state;
}
challengeRecord()
  .then(showSolves)
  .catch(() => {
    $("solve-record").textContent = "The public record of solves could not be loaded just now, so this page cannot say whether any level has been solved.";
  });

const manifest = fetch("./challenge/challenge.json").then((r) => r.json());
manifest
  .then((m) => {
    const level3 = m.levels.find((l) => l.level === 3);
    $("commitment").textContent = level3.secret_key_sha256;
    const rows = m.levels.flatMap((l) => Object.entries(l.files));
    $("file-hashes").textContent = rows.map(([name, digest]) => `${digest}  ${name}`).join("\n");
  })
  .catch(() => {
    $("commitment").textContent = "(could not load challenge.json)";
  });

async function recordSolve(flag) {
  for (let attempt = 1; ; attempt++) {
    try {
      return await challengeRecord(flag);
    } catch (error) {
      if (error.final || attempt === 3) return null;
      await new Promise((resolve) => setTimeout(resolve, 1500 * attempt));
    }
  }
}

$("check-flag").addEventListener("click", () =>
  busy($("check-flag"), "flag-status", "Checking…", async () => {
    const flag = $("flag").value.trim();
    if (!flag) throw new Error("Paste a flag first.");
    const digest = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(flag))));
    const m = await manifest;
    const names = { flag_sha256: "", message_flag_sha256: " (message)", image_flag_sha256: " (image)" };
    let found = null;
    for (const level of m.levels) {
      for (const [field, label] of Object.entries(names)) {
        if (level[field] === digest) found = { level: level.level, label };
      }
    }
    if (!found) {
      status("flag-status", "That is not one of the flags.", "bad");
      return;
    }
    // Only a correct flag is ever sent. Say it is public only once the server confirms.
    const correct = `Correct: that is the level ${found.level} flag${found.label}.`;
    status("flag-status", `${correct} Recording the solve…`);
    const state = await recordSolve(flag);
    const report = found.level === 3 ? " Please tell us how you did it, privately (see SECURITY.md)." : "";
    if (!state) {
      status("flag-status", `${correct} But the solve could NOT be recorded: the server did not answer. Please try again later, or report it to us directly (see SECURITY.md).`, "bad");
      return;
    }
    showSolves(state);
    const earlier = state.solved[state.part];
    if (state.recorded) {
      // Only the request that put the solve on record is told this.
      const extra = found.level === 3 ? " You have broken QLE itself, and this site now says so publicly." : " The solve is on the public record.";
      status("flag-status", correct + extra + report, "good");
    } else if (earlier) {
      status("flag-status", `${correct} It was first solved on ${day(earlier.solved_at)}, and the record keeps the first solve.`, "good");
    } else {
      const why = state.closed ? "the challenge is closed" : "this copy of the site does not keep the record";
      status("flag-status", `${correct} It was not recorded, because ${why}.${report}`, "good");
    }
  }),
);

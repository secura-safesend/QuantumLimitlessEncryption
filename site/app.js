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

// ---- Mode switch -------------------------------------------------------------
let mode = "key";
for (const tab of document.querySelectorAll("[data-mode]")) {
  tab.addEventListener("click", () => {
    mode = tab.dataset.mode;
    for (const t of document.querySelectorAll("[data-mode]")) t.setAttribute("aria-pressed", t === tab);
    $("key-fields").hidden = mode !== "key";
    $("password-fields").hidden = mode !== "password";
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

// ---- Encrypt -------------------------------------------------------------------
let sealed = null;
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
    $("download-sealed").hidden = true;
    const { data, name } = await plaintextInput();
    const started = performance.now();
    if (mode === "key") {
      const publicKey = $("public-key").value.trim();
      if (!publicKey) throw new Error("Generate a key pair or paste a public key first.");
      sealed = await call("encryptRecipient", { data, publicKey });
    } else {
      const password = $("password").value.normalize("NFC");
      if (!password) throw new Error("Enter a password first.");
      sealed = await call("encryptPassword", { data, password });
    }
    const ms = performance.now() - started;
    $("cipher-preview").textContent = hex(sealed.subarray(0, 96)) + "…";
    $("cipher-box").hidden = false;
    offerDownload("download-sealed", sealed, name + ".qle");
    status(
      "encrypt-status",
      `Encrypted ${bytesLabel(data.length)} into ${bytesLabel(sealed.length)} in ${ms.toFixed(0)} ms. No data was sent anywhere.`,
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
    $("plain-box").hidden = true;
    const file = $("sealed-input").files[0];
    const data = file ? new Uint8Array(await file.arrayBuffer()) : sealed;
    if (!data) throw new Error("Encrypt something above, or choose a .qle file.");
    let plain;
    if (mode === "key") {
      const secret = $("secret-key").value.trim();
      if (!secret) throw new Error("A secret key is needed to decrypt.");
      plain = await call("decryptSecret", { data, secret });
    } else {
      plain = await call("decryptPassword", { data, password: $("password").value.normalize("NFC") });
    }
    showPlaintext(plain);
    status("decrypt-status", `Decrypted and verified ${bytesLabel(plain.length)}.`, "good");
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

$("check-flag").addEventListener("click", () =>
  busy($("check-flag"), "flag-status", "Checking…", async () => {
    const flag = $("flag").value.trim();
    if (!flag) throw new Error("Paste a flag first.");
    const digest = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(flag))));
    const m = await manifest;
    const names = { flag_sha256: "", message_flag_sha256: " (message)", image_flag_sha256: " (image)" };
    for (const level of m.levels) {
      for (const [field, label] of Object.entries(names)) {
        if (level[field] === digest) {
          const extra = level.level === 3 ? " You have broken QLE itself: please report it privately (see SECURITY.md)." : "";
          status("flag-status", `Correct: that is the level ${level.level} flag${label}.${extra}`, "good");
          return;
        }
      }
    }
    status("flag-status", "That is not one of the flags.", "bad");
  }),
);

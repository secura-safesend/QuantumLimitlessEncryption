// Runs all QLE operations off the main thread so the page stays responsive.
import init, * as qle from "./pkg/qle_wasm.js";

const ready = init();

// The password floor and passphrase generator hold zxcvbn's dictionaries, about
// five times the size of everything else, so they load only when needed.
let policyModule = null;
function policy() {
  policyModule ??= import("./pkg/qle_policy_wasm.js")
    .then(async (module) => {
      await module.default();
      return module;
    })
    .catch((error) => {
      policyModule = null; // allow a later retry
      throw new Error("could not load the password checker: " + (error && error.message ? error.message : error));
    });
  return policyModule;
}

// Copy a decrypted result out of WebAssembly memory. `signer` is the
// fingerprint of the key that signed the file, or undefined if it is unsigned.
function opened(result) {
  const plain = { data: result.data, signer: result.signer, version: result.version };
  result.free();
  return plain;
}

const ops = {
  keygen: () => qle.generate_keypair(),
  publicFromSecret: ({ secret }) => qle.public_from_secret(secret),
  signingFingerprints: ({ secret }) => qle.signing_fingerprints_from_secret(secret),
  // Like the command-line tool without --format 1, the demo writes only version 2.
  encryptRecipient: ({ data, publicKey, signer }) => {
    if (publicKey.startsWith("QLE1PUB_")) {
      throw new Error("This is a version 1 public key, whose files have no FrodoKEM. The demo writes only version 2 files: ask the recipient for their version 2 key (qle pub).");
    }
    return qle.encrypt_to_recipient(data, publicKey, signer || undefined);
  },
  // The same floor for new passwords as the command-line tool, checked here,
  // before any encryption, whatever the page sends.
  encryptPassword: async ({ data, password }) => {
    const weakness = (await policy()).password_weakness(password);
    if (weakness) throw new Error(`${weakness}. “Suggest a passphrase” makes a strong one.`);
    return qle.encrypt_with_password(data, password);
  },
  loadPolicy: async () => {
    await policy();
    return true;
  },
  passphrase: async ({ words }) => {
    const module = await policy();
    return { phrase: module.generate_passphrase(words), bits: module.passphrase_bits(words) };
  },
  decryptSecret: ({ data, secret }) => opened(qle.decrypt_with_secret(data, secret)),
  decryptPassword: ({ data, password }) => opened(qle.decrypt_with_password(data, password)),
  benchmark: ({ megabytes }) => {
    const [secret, publicKey] = qle.generate_keypair();
    const data = new Uint8Array(megabytes * 1024 * 1024);
    for (let i = 0; i < data.length; i += 65536) {
      crypto.getRandomValues(data.subarray(i, Math.min(i + 65536, data.length)));
    }
    let t = performance.now();
    const sealed = qle.encrypt_to_recipient(data, publicKey);
    const encryptMs = performance.now() - t;
    t = performance.now();
    const plain = opened(qle.decrypt_with_secret(sealed, secret));
    const decryptMs = performance.now() - t;
    return { encryptMs, decryptMs, ok: plain.data.length === data.length };
  },
};

self.onmessage = async (event) => {
  const { id, op, args } = event.data;
  try {
    await ready;
    if (!Object.hasOwn(ops, op)) throw new Error("unknown operation");
    self.postMessage({ id, result: await ops[op](args || {}) });
  } catch (error) {
    self.postMessage({ id, error: String(error && error.message ? error.message : error) });
  }
};

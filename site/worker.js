// Runs all QLE operations off the main thread so the page stays responsive.
import init, * as qle from "./pkg/qle_wasm.js";

const ready = init();

// Copy a decrypted result out of WebAssembly memory. `signer` is the
// fingerprint of the key that signed the file, or undefined if it is unsigned.
function opened(result) {
  const plain = { data: result.data, signer: result.signer };
  result.free();
  return plain;
}

const ops = {
  keygen: () => qle.generate_keypair(),
  publicFromSecret: ({ secret }) => qle.public_from_secret(secret),
  signingFingerprint: ({ secret }) => qle.signing_public_from_secret(secret)[1],
  encryptRecipient: ({ data, publicKey, signer }) => qle.encrypt_to_recipient(data, publicKey, signer || undefined),
  encryptPassword: ({ data, password }) => qle.encrypt_with_password(data, password, qle.min_iterations()),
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
    self.postMessage({ id, result: ops[op](args || {}) });
  } catch (error) {
    self.postMessage({ id, error: String(error && error.message ? error.message : error) });
  }
};

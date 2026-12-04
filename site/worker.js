// Runs all QLE operations off the main thread so the page stays responsive.
import init, * as qle from "./pkg/qle_wasm.js";

const ready = init();

const ops = {
  keygen: () => qle.generate_keypair(),
  publicFromSecret: ({ secret }) => qle.public_from_secret(secret),
  encryptRecipient: ({ data, publicKey }) => qle.encrypt_to_recipient(data, publicKey),
  encryptPassword: ({ data, password }) => qle.encrypt_with_password(data, password, qle.min_iterations()),
  decryptSecret: ({ data, secret }) => qle.decrypt_with_secret(data, secret),
  decryptPassword: ({ data, password }) => qle.decrypt_with_password(data, password),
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
    const opened = qle.decrypt_with_secret(sealed, secret);
    const decryptMs = performance.now() - t;
    return { encryptMs, decryptMs, ok: opened.length === data.length };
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

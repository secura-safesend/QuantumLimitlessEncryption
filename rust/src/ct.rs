//! Values computed from a secret that are public by design.
//!
//! The constant-time harness in `rust/ct` runs the library under Valgrind with
//! every secret marked as undefined, so that a branch or a memory address that
//! depends on a secret is reported. A few secret-derived values are public by
//! design: whether a MAC matched, whether a password or pre-shared key is
//! acceptable, whether the file keys in the stanzas agree, and a public key or
//! header MAC that goes into the file. Three more are not public but are
//! handled in variable time, which is accepted: the signer's public key, the
//! signature and the content root, while a signature is checked (they are
//! encrypted in the file only to hide who signed; see `rust/ct/README.md`).
//! The library passes each of
//! them through [`public_bool`] or [`public_bytes`] at the point where it becomes
//! public, the way BoringSSL's `CONSTTIME_DECLASSIFY` does, so the harness stops
//! tracking it there and any other report stands out.
//!
//! Without the `ct-hooks` feature (the default) these functions do nothing and
//! compile away. With it, they call the hook the harness installs, if any.

#[cfg(feature = "ct-hooks")]
static HOOK: std::sync::OnceLock<fn(&mut [u8])> = std::sync::OnceLock::new();

/// Install the hook that [`public_bytes`] calls (feature `ct-hooks`; for the
/// constant-time harness only). Only the first call has an effect.
#[cfg(feature = "ct-hooks")]
pub fn set_public_hook(hook: fn(&mut [u8])) {
    let _ = HOOK.set(hook);
}

/// From here on, `bytes` hold a public value.
#[inline]
pub(crate) fn public_bytes(bytes: &mut [u8]) {
    #[cfg(feature = "ct-hooks")]
    if let Some(hook) = HOOK.get() {
        hook(bytes);
    }
    #[cfg(not(feature = "ct-hooks"))]
    let _ = bytes;
}

/// A truth value computed from a secret that is public by design. It goes
/// through memory so that the branch reads what the hook marked.
#[inline]
pub(crate) fn public_bool(value: bool) -> bool {
    let mut byte = [u8::from(value)];
    public_bytes(&mut byte);
    byte[0] != 0
}

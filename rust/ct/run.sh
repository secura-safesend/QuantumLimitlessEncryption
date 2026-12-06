#!/bin/sh
# Every constant-time check under Valgrind Memcheck (README.md explains them).
#
#   sh rust/ct/run.sh             the library's default build (AWS-LC AES-GCM)
#   sh rust/ct/run.sh --pure      the pure-Rust build the website uses, with the
#                                 software AES and POLYVAL backends forced
#   sh rust/ct/run.sh --baseline  nothing marked secret and no suppressions: any
#                                 report is a real read of uninitialised memory
#
# Logs are written next to the binary. Exits non-zero if any check fails.
set -eu
cd "$(dirname "$0")"

mode=${1:-}
# Route getrandom to the harness, which marks every random byte secret.
random='--cfg getrandom_backend="custom"'
case $mode in
--pure)
    target=target/pure
    RUSTFLAGS="$random"' --cfg aes_backend="soft" --cfg polyval_backend="soft"' \
        cargo build --release --locked --no-default-features --target-dir "$target"
    ;;
"" | --baseline)
    target=target
    RUSTFLAGS="$random" cargo build --release --locked
    ;;
*)
    echo "usage: sh rust/ct/run.sh [--pure | --baseline]" >&2
    exit 2
    ;;
esac
bin=$target/release/qle-ct
failed=0

memcheck() {
    valgrind --error-exitcode=1 --num-callers=40 --error-limit=no --gen-suppressions=all -q "$@"
}

run() { # name, then the command
    name=$1
    shift
    if "$@" > "$target/$name.log" 2>&1; then
        echo "pass  $name"
    else
        echo "FAIL  $name (rust/ct/$target/$name.log):"
        grep -A8 -E "Conditional jump|uninitialised value of size|Invalid (read|write)" "$target/$name.log" | head -40 || true
        failed=1
    fi
}

for check in $("$bin" list); do
    if [ "$mode" = --baseline ]; then
        run "$check" memcheck "$bin" --baseline "$check"
    elif [ "$check" = argon2i ]; then
        # The control for argon2id: the same code with data-independent
        # addressing must pass with no suppressions at all.
        run "$check" memcheck "$bin" "$check"
    else
        run "$check" memcheck --suppressions=ct.supp "$bin" "$check"
    fi
done

if [ "$mode" != --baseline ]; then
    # The canary branches on a secret and reads at a secret address. Both must
    # be reported, through the suppressions, or the method is not working.
    memcheck --suppressions=ct.supp "$bin" canary > "$target/canary.log" 2>&1 || true
    if grep -q "Conditional jump" "$target/canary.log" && grep -q "uninitialised value of size" "$target/canary.log"; then
        echo "pass  canary (reported, as it must be)"
    else
        echo "FAIL  canary was not reported: the method is not working"
        failed=1
    fi
fi
exit $failed

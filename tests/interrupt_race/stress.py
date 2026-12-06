#!/usr/bin/env python3
"""Interrupt `qle decrypt` at random moments around the creation of its output and
count the temporary files left behind (register R-30). Linux only.

usage: stress.py PATH_TO_QLE PATH_TO_SHIM_SO [RUNS]

The shim (shim.c, built as its header says) makes the tool write through a named
temporary file, as it does on macOS; QLE_SLOW_OPEN_TMP and QLE_SLOW_EXIT, passed
through from the environment, widen the two race windows. Signals rotate through
SIGQUIT, SIGINT, SIGTERM and SIGHUP, each sent 0 to 50 ms after the start. Exits
non-zero if any temporary file or partial output remains.
"""
import hashlib
import os
import pathlib
import random
import signal
import subprocess
import sys
import tempfile
import time

if len(sys.argv) not in (3, 4):
    sys.exit(__doc__)
BIN, SHIM = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
RUNS = int(sys.argv[3]) if len(sys.argv) == 4 else 200
ENV = dict(os.environ, LD_PRELOAD=SHIM, QLE_NO_TMPFILE="1")
SIGNALS = [signal.SIGQUIT, signal.SIGINT, signal.SIGTERM, signal.SIGHUP]
rng = random.Random(1)  # the same moments on every run of the script

with tempfile.TemporaryDirectory() as d:
    d = pathlib.Path(d)
    subprocess.run([BIN, "keygen", d / "k"], check=True, capture_output=True)
    pub = subprocess.run([BIN, "pub", d / "k"], check=True, capture_output=True, text=True).stdout.strip()
    with open(d / "in", "wb") as f:
        f.truncate(64 << 20)
    want = hashlib.sha256((d / "in").read_bytes()).hexdigest()
    subprocess.run([BIN, "encrypt", "-r", pub, d / "in", d / "f.qle"], check=True, capture_output=True)
    left = partial = 0
    for i in range(RUNS):
        out = d / "out"
        p = subprocess.Popen([BIN, "decrypt", "-k", d / "k", d / "f.qle", out], env=ENV,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(rng.uniform(0.0, 0.05))
        p.send_signal(SIGNALS[i % len(SIGNALS)])
        p.wait()
        for tmp in d.glob(".qle-tmp-*"):
            left += 1
            tmp.unlink()
        if out.exists():
            if hashlib.sha256(out.read_bytes()).hexdigest() != want:
                partial += 1
            out.unlink()
    print(f"{RUNS} interrupted runs: {left} temporary files left, {partial} partial outputs")
    sys.exit(1 if left or partial else 0)

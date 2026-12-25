from __future__ import annotations

import os
import subprocess
import sys
import time

from xpars import cli, pulse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

HANG = """
import sys, time
sys.path.insert(0, %(root)r)
from xpars import cli, pulse, runlog
runlog.start(%(runs)r, ["x"], "t")
pulse.BACKSTOP_EXTRA = 60.0
pulse.start(1.0, cli._stall_exit_fn(None), %(dump)r, poll=0.2)
for i in range(5):
    time.sleep(0.3)
    pulse.beat()
print("vurus bitti", flush=True)
time.sleep(600)
"""

GIL = """
import re, sys, time
sys.path.insert(0, %(root)r)
from xpars import pulse
pulse.BACKSTOP_EXTRA = 1.5
pulse.start(1.0, lambda l: time.sleep(600), %(dump)r, poll=0.2)
re.match(r"(a+)+$", "a" * 40 + "b")
"""


def _run(code, tmp_path, timeout=90):
    runs = str(tmp_path / "runs")
    dump = str(tmp_path / "dump.txt")
    os.makedirs(runs, exist_ok=True)
    src = code % {"root": ROOT, "runs": runs, "dump": dump}
    t0 = time.monotonic()
    p = subprocess.run([sys.executable, "-c", src], capture_output=True, text=True,
                       timeout=timeout)
    return p, time.monotonic() - t0, runs, dump


def test_beat_keeps_watch_quiet_then_silence_fires():
    hit = []
    assert pulse.start(0.6, hit.append, None, poll=0.1)
    try:
        for _ in range(8):
            time.sleep(0.2)
            pulse.beat()
        assert hit == []
        time.sleep(1.3)
        assert len(hit) == 1 and hit[0].startswith("genel:")
    finally:
        pulse.stop()
    assert not pulse.active()


def test_zero_limit_disables():
    assert pulse.start(0, lambda l: None, None) is False
    assert not pulse.active()


def test_hung_process_exits_75_with_stack(tmp_path):
    p, took, runs, _ = _run(HANG, tmp_path)
    assert p.returncode == cli.STALL_EXIT_CODE, (p.returncode, p.stderr[-400:])
    assert "vurus bitti" in p.stdout
    assert took < 60
    found = []
    for d, _, files in os.walk(runs):
        for f in files:
            if f == "takilma-yigini.txt":
                found.append(os.path.join(d, f))
    assert found
    text = open(found[0], encoding="utf-8", errors="replace").read()
    assert "genel:" in text
    assert "time.sleep" in text or "line" in text
    assert "Thread" in text or "thread" in text


def test_backstop_fires_when_gil_is_held(tmp_path):
    p, took, _, dump = _run(GIL, tmp_path)
    assert p.returncode != 0
    assert took < 60
    text = open(dump, encoding="utf-8", errors="replace").read()
    assert "Timeout" in text
    assert "re" in text


def test_cli_has_global_stall_flag():
    args = cli.build_parser().parse_args(["-u", "http://x/", "--stall-global", "120"])
    assert args.stall_global == 120.0
    assert cli.build_parser().parse_args(["-u", "http://x/"]).stall_global == pulse.LIMIT

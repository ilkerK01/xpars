from __future__ import annotations

import ctypes
import sys
import time

from . import runlog

LIMIT = 0.90
RESUME = 0.85
POLL = 15.0
NOTE_EVERY = 600.0


class _PerfInfo(ctypes.Structure):
    _fields_ = [("cb", ctypes.c_uint32), ("CommitTotal", ctypes.c_size_t),
                ("CommitLimit", ctypes.c_size_t), ("CommitPeak", ctypes.c_size_t),
                ("PhysicalTotal", ctypes.c_size_t), ("PhysicalAvailable", ctypes.c_size_t),
                ("SystemCache", ctypes.c_size_t), ("KernelTotal", ctypes.c_size_t),
                ("KernelPaged", ctypes.c_size_t), ("KernelNonpaged", ctypes.c_size_t),
                ("PageSize", ctypes.c_size_t), ("HandleCount", ctypes.c_uint32),
                ("ProcessCount", ctypes.c_uint32), ("ThreadCount", ctypes.c_uint32)]


def _win_usage():
    p = _PerfInfo()
    p.cb = ctypes.sizeof(_PerfInfo)
    if not ctypes.windll.psapi.GetPerformanceInfo(ctypes.byref(p), p.cb):
        return None
    if not p.CommitLimit:
        return None
    return p.CommitTotal / p.CommitLimit


def _proc_usage():
    vals = {}
    with open("/proc/meminfo", encoding="ascii", errors="replace") as fh:
        for line in fh:
            k, _, rest = line.partition(":")
            try:
                vals[k] = int(rest.split()[0])
            except Exception:
                continue
    total = vals.get("MemTotal", 0) + vals.get("SwapTotal", 0)
    free = vals.get("MemAvailable", 0) + vals.get("SwapFree", 0)
    if not total:
        return None
    return 1.0 - free / total


def usage():
    try:
        if sys.platform == "win32":
            return _win_usage()
        return _proc_usage()
    except Exception:
        return None


def wait_room(label=None, sleep=time.sleep):
    limit = LIMIT
    if not limit:
        return 0.0
    u = usage()
    if u is None or u < limit:
        return 0.0
    t0 = time.monotonic()
    note = t0
    runlog.get().event("bellek-dolu", oran=round(u, 3), sinir=limit, yer=label)
    sys.stderr.write("[bellek] sistem bellegi %%%d dolu (sinir %%%d); %%%d altina inene kadar "
                     "yeni sayfa acilmiyor\n" % (u * 100, limit * 100, RESUME * 100))
    sys.stderr.flush()
    while True:
        sleep(POLL)
        u = usage()
        if u is None or u < min(RESUME, limit):
            break
        now = time.monotonic()
        if now - note >= NOTE_EVERY:
            note = now
            sys.stderr.write("[bellek] hala %%%d dolu, %d dk bekleniyor\n"
                             % (u * 100, (now - t0) // 60))
            sys.stderr.flush()
    waited = time.monotonic() - t0
    runlog.get().event("bellek-acildi", bekleme=round(waited, 1),
                       oran=None if u is None else round(u, 3), yer=label)
    sys.stderr.write("[bellek] bellek acildi, %d sn beklendi\n" % waited)
    sys.stderr.flush()
    return waited

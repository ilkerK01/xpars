import faulthandler
import threading
import time

LIMIT = 1800.0
BACKSTOP_EXTRA = 300.0
POLL = 5.0

_last = [time.monotonic()]
_run = {"stop": None, "fh": None}


def beat():
    _last[0] = time.monotonic()


def idle():
    return time.monotonic() - _last[0]


def active():
    return _run["stop"] is not None


def _arm(limit, fh):
    if fh is None:
        return
    try:
        faulthandler.dump_traceback_later(max(1.0, limit - idle()) + BACKSTOP_EXTRA,
                                          repeat=False, file=fh, exit=True)
    except Exception:
        pass


def start(limit, on_stall, dump_path=None, poll=POLL):
    stop()
    if not limit or limit <= 0:
        return False
    beat()
    fh = None
    if dump_path:
        try:
            fh = open(dump_path, "ab", buffering=0)
        except Exception:
            fh = None
    ev = threading.Event()
    _run["stop"] = ev
    _run["fh"] = fh
    _arm(limit, fh)

    def watch():
        while not ev.wait(poll):
            gone = idle()
            if gone > limit:
                try:
                    on_stall("genel: %d sn ilerleme yok" % int(gone))
                except Exception:
                    pass
                return
            _arm(limit, fh)

    threading.Thread(target=watch, daemon=True, name="xpars-pulse").start()
    return True


def stop():
    ev = _run["stop"]
    _run["stop"] = None
    if ev is not None:
        ev.set()
    try:
        faulthandler.cancel_dump_traceback_later()
    except Exception:
        pass
    fh = _run["fh"]
    _run["fh"] = None
    if fh is not None:
        try:
            fh.close()
        except Exception:
            pass

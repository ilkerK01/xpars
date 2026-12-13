from __future__ import annotations

import json
import os
import threading


def job_key(kind, item):
    if kind == "GET":
        return "GET " + str(item)
    if kind == "GQL":
        return "GQL " + str(item.get("url")) + " " + str(item.get("query"))[:200]
    if kind == "JSONT":
        return "JSONT " + str(item.get("action")) + " " + json.dumps(
            item.get("template"), sort_keys=True, default=str)[:400]
    fields = ",".join(sorted(str(f) for f in item.get("fields") or []))
    return "%s %s %s" % (kind, item.get("action"), fields)


class State:

    def __init__(self, path, resume=False):
        self.path = path
        self.done = set()
        self.findings = []
        self.confirmed = {}
        self.tainted = {}
        self.lock = threading.Lock()
        if resume and os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    if rec.get("t") == "job":
                        self.done.add(rec.get("k"))
                    elif rec.get("t") == "finding" and isinstance(rec.get("f"), dict):
                        self.findings.append(rec["f"])
                    elif rec.get("t") == "confirm" and isinstance(rec.get("f"), dict):
                        self.confirmed[rec.get("k")] = rec["f"]
                    elif rec.get("t") == "taint" and isinstance(rec.get("l"), list):
                        self.tainted[rec.get("k")] = rec["l"]
        mode = "a" if resume else "w"
        self.fh = open(path, mode, encoding="utf-8")

    def mark(self, key, finds):
        with self.lock:
            for f in finds or []:
                self.fh.write(json.dumps({"t": "finding", "f": f}, default=str) + "\n")
            self.fh.write(json.dumps({"t": "job", "k": key}) + "\n")
            self.fh.flush()
            try:
                os.fsync(self.fh.fileno())
            except Exception:
                pass
            self.done.add(key)

    def _write(self, obj):
        with self.lock:
            self.fh.write(json.dumps(obj, default=str) + "\n")
            self.fh.flush()
            try:
                os.fsync(self.fh.fileno())
            except Exception:
                pass

    def mark_confirm(self, key, fields):
        self.confirmed[key] = fields
        self._write({"t": "confirm", "k": key, "f": fields})

    def mark_taint(self, key, leads):
        self.tainted[key] = leads
        self._write({"t": "taint", "k": key, "l": leads})

    def close(self):
        try:
            self.fh.close()
        except Exception:
            pass

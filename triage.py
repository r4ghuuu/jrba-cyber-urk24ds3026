# tested by me.
# JRBA Section 2 - Task 1: Log Analysis and Incident Triage

import csv
import ipaddress
import os
import re
import sys
from collections import Counter
from datetime import datetime

try:
    import sec_utils
except ImportError:
    sec_utils = None


# -------------------- LOG PATTERNS --------------------

HEADER_RE = re.compile(
    r"^(\w{3}\s+\d{1,2} \d\d:\d\d:\d\d) (\S+) ([\w-]+)(?:\[(\d+)\])?: (.*)$"
)
FAILED_RE = re.compile(
    r"^Failed password for (invalid user )?(\S+) from (\S+) port (\d+) ssh2"
)
ACCEPTED_RE = re.compile(
    r"^Accepted (publickey|password) for (\S+) from (\S+) port (\d+)"
)
SUDO_RE = re.compile(r"^\s*(\S+)\s+:.*?COMMAND=(.*)$")
USERADD_RE = re.compile(r"^new user: name=([^,\s]+)")
ACCESS_RE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$'
)

OFFICE_NET = ipaddress.ip_network("10.20.0.0/16")


def _is_office(ip):
    try:
        return ipaddress.ip_address(ip) in OFFICE_NET
    except ValueError:
        return False


# -------------------- TIMESTAMP --------------------

def _syslog_ts(text, year):
    if sec_utils is not None:
        try:
            return sec_utils.parse_syslog_ts(text, year)
        except Exception:
            pass
    return datetime.strptime(
        f"{year} " + " ".join(text.split()), "%Y %b %d %H:%M:%S"
    )


# -------------------- AUTH LOG PARSING --------------------

def parse_auth_line(line, year=2026):
    line = line.rstrip("\r\n")
    m = HEADER_RE.match(line)
    if not m:
        return None

    ts_text, host, process, _pid, msg = m.groups()

    rec = {
        "ts": _syslog_ts(ts_text, year),
        "host": host,
        "process": process,
        "event": None,
        "user": None,
        "ip": None,
        "port": None,
        "method": None,
        "invalid_user": False,
        "command": None,
    }

    if process == "sshd":
        f = FAILED_RE.match(msg)
        if f:
            rec.update(
                event="failed",
                user=f.group(2),
                ip=f.group(3),
                port=int(f.group(4)),
                method="password",
                invalid_user=bool(f.group(1)),
            )
            return rec

        a = ACCEPTED_RE.match(msg)
        if a:
            rec.update(
                event="accepted",
                method=a.group(1),
                user=a.group(2),
                ip=a.group(3),
                port=int(a.group(4)),
            )
            return rec
        return None

    if process == "sudo":
        s = SUDO_RE.match(msg)
        if s:
            rec.update(event="sudo", user=s.group(1), command=s.group(2).strip())
            return rec
        return None

    if process == "useradd":
        u = USERADD_RE.match(msg)
        if u:
            rec.update(event="new_user", user=u.group(1))
            return rec
        return None

    return None


def load_auth(path="data/auth.log", year=2026):
    events = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            ev = parse_auth_line(line, year)
            if ev is not None:
                events.append(ev)
    return events


# -------------------- WEB LOG PARSING --------------------

def parse_access_line(line):
    m = ACCESS_RE.match(line.rstrip("\r\n"))
    if not m:
        return None

    ip, ts_text, method, path, status, size, referrer, agent = m.groups()
    ts = datetime.strptime(ts_text.split()[0], "%d/%b/%Y:%H:%M:%S")

    return {
        "ts": ts,
        "ip": ip,
        "method": method,
        "path": path,
        "status": int(status),
        "size": 0 if size == "-" else int(size),
        "referrer": referrer,
        "agent": agent,
    }


def load_access(path="data/access.log"):
    reqs = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            r = parse_access_line(line)
            if r is not None:
                reqs.append(r)
    return reqs


# -------------------- AUTH LOG ANALYSIS --------------------

def _top(counter, n):
    return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:n]


def auth_summary(events):
    failed = [e for e in events if e["event"] == "failed"]
    accepted = [e for e in events if e["event"] == "accepted"]
    ip_counts = Counter(e["ip"] for e in failed)

    return {
        "failed": len(failed),
        "accepted": len(accepted),
        "invalid_user": sum(1 for e in failed if e["invalid_user"]),
        "failed_ips": len(ip_counts),
        "top_failed_ips": _top(ip_counts, 5),
    }


def compromised_logins(events, min_failures=5):
    result = []
    failures = Counter()

    for e in sorted(events, key=lambda x: x["ts"]):
        ip = e["ip"]
        if not ip:
            continue
        if _is_office(ip):
            continue

        if e["event"] == "failed":
            failures[ip] += 1
        elif e["event"] == "accepted" and e["method"] == "password":
            if failures[ip] >= min_failures:
                result.append({
                    "ts": e["ts"],
                    "ip": ip,
                    "user": e["user"],
                    "failures_before": failures[ip],
                })

    return result


# -------------------- WEB LOG ANALYSIS --------------------

def web_summary(requests):
    status = Counter(r["status"] for r in requests)
    n404 = Counter(r["ip"] for r in requests if r["status"] == 404)

    return {
        "requests": len(requests),
        "unique_ips": len({r["ip"] for r in requests}),
        "status_counts": dict(sorted(status.items())),
        "client_errors": sum(c for s, c in status.items() if 400 <= s <= 499),
        "server_errors": sum(c for s, c in status.items() if s >= 500),
        "top_404_ips": _top(n404, 3),
    }


# -------------------- INCIDENT TIMELINE --------------------

def incident_timeline(auth_events, web_requests, ips):
    ips = set(ips)
    items = []

    for e in auth_events:
        if e["ip"] in ips or e["event"] in ("sudo", "new_user"):
            detail = e["command"] if e["event"] == "sudo" else e["user"]
            items.append((
                e["ts"],
                0,
                {
                    "time": e["ts"],
                    "source": "auth",
                    "ip": e["ip"] or "-",
                    "activity": e["event"],
                    "detail": detail,
                },
            ))

    for r in web_requests:
        if r["ip"] in ips:
            items.append((
                r["ts"],
                1,
                {
                    "time": r["ts"],
                    "source": "web",
                    "ip": r["ip"],
                    "activity": f'{r["method"]} {r["status"]}',
                    "detail": r["path"],
                },
            ))

    items.sort(key=lambda t: (t[0], t[1]))

    rows = []
    for _, _, it in items:
        if rows and (rows[-1]["source"], rows[-1]["ip"], rows[-1]["activity"]) == (
            it["source"], it["ip"], it["activity"]
        ):
            rows[-1]["last"] = it["time"]
            rows[-1]["count"] += 1
        else:
            rows.append({
                "first": it["time"],
                "last": it["time"],
                "source": it["source"],
                "ip": it["ip"],
                "activity": it["activity"],
                "count": 1,
                "detail": it["detail"],
            })

    return rows


def write_timeline(rows, path="out/timeline.csv"):
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)

    fmt = "%Y-%m-%d %H:%M:%S"

    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["first", "last", "source", "ip", "activity", "count", "detail"])
        for r in rows:
            w.writerow([
                r["first"].strftime(fmt),
                r["last"].strftime(fmt),
                r["source"],
                r["ip"],
                r["activity"],
                r["count"],
                r["detail"],
            ])

    return path


# -------------------- MAIN PROGRAM --------------------

def main(argv=None):
    auth = load_auth()
    web = load_access()

    a = auth_summary(auth)
    print(
        f"Auth events: {len(auth)} "
        f"(failed {a['failed']}, accepted {a['accepted']}, "
        f"invalid-user tries {a['invalid_user']})"
    )

    top = ", ".join(f"{ip} ({n})" for ip, n in a["top_failed_ips"][:3])
    print(f"Top failed IPs: {top}")

    for c in compromised_logins(auth):
        print(
            f"Compromised: {c['user']} from {c['ip']} at "
            f"{c['ts'].strftime('%Y-%m-%d %H:%M:%S')} "
            f"(after {c['failures_before']} failures)"
        )

    w = web_summary(web)
    print(
        f"Web requests: {w['requests']} from {w['unique_ips']} IPs; "
        f"4xx {w['client_errors']}, 5xx {w['server_errors']}"
    )

    if w["top_404_ips"]:
        ip, n = w["top_404_ips"][0]
        print(f"Top 404 IP: {ip} ({n})")

    rows = incident_timeline(auth, web, ["203.0.113.45", "203.0.113.77"])
    path = write_timeline(rows)
    print(f"Timeline: {len(rows)} rows saved to {path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
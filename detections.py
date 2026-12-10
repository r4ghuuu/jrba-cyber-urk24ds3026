
# Task 2 - Threat Detection and MITRE ATT&CK Mapping
# AI-assisted (ChatGPT), reviewed and tested by me.

import csv
import os
import sys
from collections import defaultdict
from datetime import datetime
from urllib.parse import unquote

import triage


RULES = {
    "SSH_BRUTE_FORCE": ("T1110.001", "high"),
    "SSH_PASSWORD_SPRAY": ("T1110.003", "medium"),
    "LOGIN_AFTER_BRUTE_FORCE": ("T1078", "critical"),
    "NEW_LOCAL_ACCOUNT": ("T1136.001", "high"),
    "WEB_CREDENTIAL_STUFFING": ("T1110.004", "high"),
    "WEB_ATTACK_PATTERN": ("T1190", "high"),
}

WEB_PATTERNS = [
    "../",
    "/etc/passwd",
    "' or '1'='1",
    "union select",
    "<script",
    "/.env",
    "/.git/",
    "/wp-admin",
    "/wp-login",
    "/backup/",
]


def max_in_window(times, minutes):
    """Return the maximum number of timestamps inside any time window."""
    if not times:
        return 0

    ordered = sorted(times)
    left = 0
    maximum = 0

    for right in range(len(ordered)):
        while (ordered[right] - ordered[left]).total_seconds() > minutes * 60:
            left += 1

        maximum = max(maximum, right - left + 1)

    return maximum


def _alert(rule, ip, user, first, last, count):
    technique, severity = RULES[rule]

    return {
        "rule": rule,
        "technique": technique,
        "severity": severity,
        "ip": ip,
        "user": user,
        "first": first,
        "last": last,
        "count": count,
    }


def detect_bruteforce(events, threshold=10, minutes=5):
    grouped = defaultdict(list)

    for event in events:
        if event.get("event") == "failed" and event.get("ip"):
            grouped[event["ip"]].append(event)

    alerts = []

    for ip in sorted(grouped):
        records = sorted(grouped[ip], key=lambda x: x["ts"])
        times = [record["ts"] for record in records]

        if max_in_window(times, minutes) >= threshold:
            alerts.append(
                _alert(
                    "SSH_BRUTE_FORCE",
                    ip,
                    None,
                    times[0],
                    times[-1],
                    len(records),
                )
            )

    return alerts


def detect_password_spray(events, min_users=10, minutes=60):
    grouped = defaultdict(list)

    for event in events:
        if event.get("event") == "failed" and event.get("ip"):
            grouped[event["ip"]].append(event)

    alerts = []

    for ip in sorted(grouped):
        records = sorted(grouped[ip], key=lambda x: x["ts"])
        qualifying_window = None

        for start in range(len(records)):
            window = [
                record for record in records[start:]
                if (record["ts"] - records[start]["ts"]).total_seconds()
                <= minutes * 60
            ]

            users = {
                record.get("user")
                for record in window
                if record.get("user") is not None
            }

            if len(users) >= min_users:
                qualifying_window = window
                break

        if qualifying_window:
            all_users = {
                record.get("user")
                for record in records
                if record.get("user") is not None
            }

            alerts.append(
                _alert(
                    "SSH_PASSWORD_SPRAY",
                    ip,
                    None,
                    qualifying_window[0]["ts"],
                    qualifying_window[-1]["ts"],
                    len(all_users),
                )
            )

    return alerts


def detect_login_after_bruteforce(events, min_failures=5):
    results = triage.compromised_logins(events, min_failures)
    alerts = []

    for result in results:
        alerts.append(
            _alert(
                "LOGIN_AFTER_BRUTE_FORCE",
                result["ip"],
                result["user"],
                result["ts"],
                result["ts"],
                result["failures_before"],
            )
        )

    return alerts


def detect_new_account(events):
    alerts = []

    for event in events:
        if event.get("event") == "new_user":
            alerts.append(
                _alert(
                    "NEW_LOCAL_ACCOUNT",
                    None,
                    event.get("user"),
                    event["ts"],
                    event["ts"],
                    1,
                )
            )

    return alerts


def detect_credential_stuffing(requests, threshold=10, minutes=10):
    grouped = defaultdict(list)

    for request in requests:
        if (
            request.get("ip")
            and request.get("method") == "POST"
            and request.get("path") == "/api/login"
            and request.get("status") == 401
        ):
            grouped[request["ip"]].append(request)

    alerts = []

    for ip in sorted(grouped):
        records = sorted(grouped[ip], key=lambda x: x["ts"])
        times = [record["ts"] for record in records]

        if max_in_window(times, minutes) >= threshold:
            alerts.append(
                _alert(
                    "WEB_CREDENTIAL_STUFFING",
                    ip,
                    None,
                    times[0],
                    times[-1],
                    len(records),
                )
            )

    return alerts


def stuffing_successes(requests, ips):
    ips = set(ips)
    successes = []

    for request in requests:
        if (
            request.get("ip") in ips
            and request.get("method") == "POST"
            and request.get("path") == "/api/login"
            and request.get("status") == 200
        ):
            successes.append((request["ts"], request["ip"]))

    return sorted(successes)


def is_attack_path(path):
    decoded = unquote(path).lower()
    return any(pattern in decoded for pattern in WEB_PATTERNS)


def detect_web_attacks(requests):
    grouped = defaultdict(list)

    for request in requests:
        if is_attack_path(request.get("path", "")) and request.get("ip"):
            grouped[request["ip"]].append(request)

    alerts = []

    for ip in sorted(grouped):
        records = sorted(grouped[ip], key=lambda x: x["ts"])

        alerts.append(
            _alert(
                "WEB_ATTACK_PATTERN",
                ip,
                None,
                records[0]["ts"],
                records[-1]["ts"],
                len(records),
            )
        )

    return alerts


def run_all(auth_events, web_requests):
    alerts = []

    alerts.extend(detect_bruteforce(auth_events))
    alerts.extend(detect_password_spray(auth_events))
    alerts.extend(detect_login_after_bruteforce(auth_events))
    alerts.extend(detect_new_account(auth_events))
    alerts.extend(detect_credential_stuffing(web_requests))
    alerts.extend(detect_web_attacks(web_requests))

    return sorted(
        alerts,
        key=lambda alert: (alert["first"], alert["rule"])
    )


def load_truth(path="data/ground_truth.csv"):
    truth = defaultdict(set)

    with open(path, "r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        for row in reader:
            truth[row["activity"]].add(row["ip"])

    return dict(truth)


def evaluate(alert_ips, truth_ips):
    alert_ips = set(alert_ips)
    truth_ips = set(truth_ips)

    tp = len(alert_ips & truth_ips)
    fp = len(alert_ips - truth_ips)
    fn = len(truth_ips - alert_ips)

    precision = round(tp / (tp + fp), 2) if tp + fp else 0.0
    recall = round(tp / (tp + fn), 2) if tp + fn else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
    }


def threshold_table(events, truth_ips, thresholds=(3, 5, 10, 20)):
    results = []

    for threshold in thresholds:
        alerts = detect_bruteforce(events, threshold=threshold)
        alert_ips = [alert["ip"] for alert in alerts]

        results.append({
            "threshold": threshold,
            **evaluate(alert_ips, truth_ips),
        })

    return results


def write_alerts(alerts, path="out/alerts.csv"):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    columns = [
        "first",
        "last",
        "rule",
        "technique",
        "severity",
        "ip",
        "user",
        "count",
    ]

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()

        for alert in alerts:
            row = dict(alert)
            row["first"] = row["first"].strftime("%Y-%m-%d %H:%M:%S")
            row["last"] = row["last"].strftime("%Y-%m-%d %H:%M:%S")

            if row["count"] is None:
                row["count"] = "-"

            writer.writerow({key: row.get(key) for key in columns})

    return path


def main(argv=None):
    auth_events = triage.load_auth()
    web_requests = triage.load_access()

    alerts = run_all(auth_events, web_requests)

    print(f"Alerts: {len(alerts)}")

    rule_order = [
        "SSH_BRUTE_FORCE",
        "SSH_PASSWORD_SPRAY",
        "LOGIN_AFTER_BRUTE_FORCE",
        "NEW_LOCAL_ACCOUNT",
        "WEB_CREDENTIAL_STUFFING",
        "WEB_ATTACK_PATTERN",
    ]

    for rule in rule_order:
        selected = [alert for alert in alerts if alert["rule"] == rule]

        if not selected:
            continue

        technique = RULES[rule][0]

        if rule in ("LOGIN_AFTER_BRUTE_FORCE", "NEW_LOCAL_ACCOUNT"):
            values = [alert["user"] for alert in selected]
        elif rule == "WEB_CREDENTIAL_STUFFING" and len(selected) > 2:
            values = None
        else:
            values = [alert["ip"] for alert in selected]

        line = f" {rule} ({technique}): {len(selected)}"

        if values is not None and len(selected) in (1, 2):
            line += " - " + ", ".join(str(value) for value in values)

        print(line)

    truth = load_truth()

    print("Brute-force threshold (5 min): TP FP FN precision recall")

    for result in threshold_table(
        auth_events,
        truth.get("brute_force", set()),
    ):
        print(
            f" {result['threshold']}: "
            f"{result['tp']} {result['fp']} {result['fn']} "
            f"{result['precision']:.2f} {result['recall']:.2f}"
        )

    stuffing_alerts = [
        alert for alert in alerts
        if alert["rule"] == "WEB_CREDENTIAL_STUFFING"
    ]

    stuffing_ips = {alert["ip"] for alert in stuffing_alerts}

    stuffing_result = evaluate(
        stuffing_ips,
        truth.get("credential_stuffing", set()),
    )

    successes = stuffing_successes(web_requests, stuffing_ips)
    success_ips = sorted({ip for ts, ip in successes})

    print(
        f"Credential stuffing: {len(stuffing_ips)} IPs "
        f"(precision {stuffing_result['precision']:.2f}, "
        f"recall {stuffing_result['recall']:.2f}), "
        f"{len(successes)} logins succeeded: "
        f"{', '.join(success_ips)}"
    )

    path = write_alerts(alerts)
    print(f"Saved {path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())

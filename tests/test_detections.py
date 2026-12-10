import csv
from datetime import datetime, timedelta

import detections


def make_auth(ip="203.0.113.10", user="admin", event="failed", count=10):
    start = datetime(2026, 11, 18, 10, 0, 0)
    return [
        {
            "ts": start + timedelta(seconds=i * 20),
            "ip": ip,
            "user": user,
            "event": event,
        }
        for i in range(count)
    ]


def make_web(ip="203.0.113.20", method="POST",
             path="/api/login", status=401, count=10):
    start = datetime(2026, 11, 18, 10, 0, 0)
    return [
        {
            "ts": start + timedelta(seconds=i * 20),
            "ip": ip,
            "method": method,
            "path": path,
            "status": status,
        }
        for i in range(count)
    ]


def test_max_in_window_empty():
    assert detections.max_in_window([], 5) == 0


def test_max_in_window_counts_events():
    times = [
        datetime(2026, 11, 18, 10, 0, 0),
        datetime(2026, 11, 18, 10, 1, 0),
        datetime(2026, 11, 18, 10, 2, 0),
    ]
    assert detections.max_in_window(times, 5) == 3


def test_bruteforce_detected():
    alerts = detections.detect_bruteforce(make_auth(count=10))
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "SSH_BRUTE_FORCE"


def test_bruteforce_below_threshold():
    alerts = detections.detect_bruteforce(make_auth(count=9))
    assert alerts == []


def test_password_spray_detected():
    events = []
    start = datetime(2026, 11, 18, 10, 0, 0)

    for i in range(10):
        events.append({
            "ts": start + timedelta(minutes=i),
            "ip": "203.0.113.30",
            "user": f"user{i}",
            "event": "failed",
        })

    alerts = detections.detect_password_spray(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "SSH_PASSWORD_SPRAY"


def test_password_spray_duplicate_users_not_enough():
    events = make_auth(user="sameuser", count=15)
    assert detections.detect_password_spray(events) == []


def test_login_after_bruteforce(monkeypatch):
    monkeypatch.setattr(
        detections.triage,
        "compromised_logins",
        lambda events, min_failures: [{
            "ip": "203.0.113.40",
            "user": "admin",
            "ts": datetime(2026, 11, 18, 10, 5, 0),
            "failures_before": 8,
        }],
    )

    alerts = detections.detect_login_after_bruteforce([])
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "LOGIN_AFTER_BRUTE_FORCE"


def test_new_account_detected():
    events = [{
        "ts": datetime(2026, 11, 18, 10, 0, 0),
        "ip": "203.0.113.50",
        "user": "newuser",
        "event": "new_user",
    }]

    alerts = detections.detect_new_account(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "NEW_LOCAL_ACCOUNT"


def test_credential_stuffing_detected():
    alerts = detections.detect_credential_stuffing(make_web())
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "WEB_CREDENTIAL_STUFFING"


def test_credential_stuffing_ignores_other_status():
    requests = make_web(status=200)
    assert detections.detect_credential_stuffing(requests) == []


def test_stuffing_successes():
    requests = make_web(ip="203.0.113.60", status=200, count=2)
    results = detections.stuffing_successes(
        requests, {"203.0.113.60"}
    )
    assert len(results) == 2
    assert all(ip == "203.0.113.60" for _, ip in results)


def test_attack_path_detection():
    assert detections.is_attack_path("/.env") is True
    assert detections.is_attack_path("/.git/config") is True
    assert detections.is_attack_path("/normal-page") is False


def test_encoded_attack_path_detection():
    assert detections.is_attack_path("%2e%2e%2fetc%2fpasswd") is True


def test_web_attack_detection():
    requests = [{
        "ts": datetime(2026, 11, 18, 10, 0, 0),
        "ip": "203.0.113.70",
        "method": "GET",
        "path": "/.env",
        "status": 404,
    }]

    alerts = detections.detect_web_attacks(requests)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "WEB_ATTACK_PATTERN"


def test_evaluate_metrics():
    result = detections.evaluate(
        {"a", "b"},
        {"b", "c"},
    )

    assert result["tp"] == 1
    assert result["fp"] == 1
    assert result["fn"] == 1
    assert result["precision"] == 0.5
    assert result["recall"] == 0.5


def test_evaluate_empty_inputs():
    result = detections.evaluate(set(), set())
    assert result["tp"] == 0
    assert result["fp"] == 0
    assert result["fn"] == 0


def test_load_truth(tmp_path):
    truth_file = tmp_path / "truth.csv"
    truth_file.write_text(
        "activity,ip\nbrute_force,203.0.113.1\n",
        encoding="utf-8",
    )

    result = detections.load_truth(str(truth_file))
    assert "203.0.113.1" in result["brute_force"]


def test_write_alerts(tmp_path):
    alert_time = datetime(2026, 11, 18, 10, 0, 0)
    alerts = [{
        "first": alert_time,
        "last": alert_time,
        "rule": "SSH_BRUTE_FORCE",
        "technique": "T1110.001",
        "severity": "high",
        "ip": "203.0.113.10",
        "user": "",
        "count": 10,
    }]

    output_file = tmp_path / "alerts.csv"
    detections.write_alerts(alerts, str(output_file))

    with output_file.open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["rule"] == "SSH_BRUTE_FORCE"
    assert rows[0]["ip"] == "203.0.113.10"

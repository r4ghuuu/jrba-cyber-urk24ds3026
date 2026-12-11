import csv
import sys
from pathlib import Path

from sec_utils import roundup, cvss_severity

METRICS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U", "C"},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
}

REQUIRED_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def parse_vector(vector):
    parts = vector.strip().split("/")

    if not parts or parts[0] != "CVSS:3.1":
        raise ValueError("Vector must start with CVSS:3.1")

    parsed = {}

    for item in parts[1:]:
        if ":" not in item:
            raise ValueError(f"Invalid metric: {item}")

        key, value = item.split(":", 1)

        if key not in METRICS:
            raise ValueError(f"Unknown metric: {key}")

        if key in parsed:
            raise ValueError(f"Duplicate metric: {key}")

        if key == "S":
            valid = value in METRICS["S"]
        else:
            valid = value in METRICS[key]

        if not valid:
            raise ValueError(f"Invalid value for {key}: {value}")

        parsed[key] = value

    missing = [key for key in REQUIRED_METRICS if key not in parsed]
    if missing:
        raise ValueError("Missing metrics: " + ", ".join(missing))

    return parsed


def cvss31_base_score(vector):
    m = parse_vector(vector)

    av = METRICS["AV"][m["AV"]]
    ac = METRICS["AC"][m["AC"]]
    ui = METRICS["UI"][m["UI"]]

    if m["S"] == "C":
        pr_values = {"N": 0.85, "L": 0.68, "H": 0.50}
    else:
        pr_values = METRICS["PR"]

    pr = pr_values[m["PR"]]

    c = METRICS["C"][m["C"]]
    i = METRICS["I"][m["I"]]
    a = METRICS["A"][m["A"]]

    iss = 1 - (1 - c) * (1 - i) * (1 - a)

    if m["S"] == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0

    if m["S"] == "U":
        base_score = min(impact + exploitability, 10)
    else:
        base_score = min(1.08 * (impact + exploitability), 10)

    return roundup(base_score)


def parse_sshd_config(text):
    settings = {}

    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()

        if not line:
            continue

        parts = line.split(None, 1)
        if len(parts) != 2:
            continue

        keyword, value = parts[0].lower(), parts[1].strip()

        # OpenSSH uses the first obtained value for a keyword.
        if keyword not in settings:
            settings[keyword] = value

    return settings


def nginx_directives(text):
    directives = []

    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()

        if not line or not line.endswith(";"):
            continue

        content = line[:-1].strip()
        parts = content.split(None, 1)

        if len(parts) == 2:
            directives.append((parts[0].lower(), parts[1].strip()))

    return directives


def _finding(identifier, asset, setting, found, recommended, vector):
    score = cvss31_base_score("CVSS:3.1/" + vector)

    return {
        "id": identifier,
        "asset": asset,
        "setting": setting,
        "found": found,
        "recommended": recommended,
        "vector": "CVSS:3.1/" + vector,
        "score": score,
        "severity": cvss_severity(score),
    }


def audit_sshd(text):
    config = parse_sshd_config(text)
    findings = []

    checks = [
        (
            "SSH-1", "permitrootlogin", "prohibit-password",
            lambda value: value.lower() not in ("no", "prohibit-password"),
            "no", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ),
        (
            "SSH-2", "passwordauthentication", "yes",
            lambda value: value.lower() != "no",
            "no (keys only)", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        ),
        (
            "SSH-3", "maxauthtries", "6",
            lambda value: _integer_greater(value, 4),
            "4 or less", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        ),
        (
            "SSH-4", "permitemptypasswords", "no",
            lambda value: value.lower() != "no",
            "no", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ),
        (
            "SSH-5", "x11forwarding", "no",
            lambda value: value.lower() != "no",
            "no", "AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
        ),
    ]

    for identifier, setting, default, weak, recommended, vector in checks:
        found = config.get(setting, default)

        if weak(found):
            findings.append(
                _finding(
                    identifier, "sshd", setting, found,
                    recommended, vector
                )
            )

    if "allowusers" not in config:
        findings.append(
            _finding(
                "SSH-6", "sshd", "allowusers", "(not set)",
                "AllowUsers with named admin accounts",
                "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
            )
        )

    return findings


def _integer_greater(value, limit):
    try:
        return int(value) > limit
    except ValueError:
        return True


def audit_nginx(text):
    directives = nginx_directives(text)
    findings = []

    autoindex_values = [
        value for name, value in directives if name == "autoindex"
    ]
    if any(value.split()[0].lower() == "on" for value in autoindex_values):
        findings.append(
            _finding(
                "WEB-1", "nginx", "autoindex", "on",
                "off", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            )
        )

    server_tokens = [
        value for name, value in directives if name == "server_tokens"
    ]
    if not server_tokens or server_tokens[0].split()[0].lower() != "off":
        found = server_tokens[0] if server_tokens else "(not set = on)"
        findings.append(
            _finding(
                "WEB-2", "nginx", "server_tokens", found,
                "off", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            )
        )

    if not any(name == "limit_req" for name, _ in directives):
        findings.append(
            _finding(
                "WEB-3", "nginx", "limit_req", "(not set)",
                "limit_req on /api/login",
                "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            )
        )

    ssl_protocols = [
        value for name, value in directives if name == "ssl_protocols"
    ]
    weak_tls = any(
        protocol.lower() in ("tlsv1", "tlsv1.1")
        for value in ssl_protocols
        for protocol in value.split()
    )

    if weak_tls:
        findings.append(
            _finding(
                "WEB-4", "nginx", "ssl_protocols",
                ssl_protocols[0], "TLSv1.2 TLSv1.3",
                "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            )
        )

    hsts_present = any(
        name == "add_header"
        and value.lower().startswith("strict-transport-security")
        for name, value in directives
    )

    if not hsts_present:
        findings.append(
            _finding(
                "WEB-5", "nginx", "add_header Strict-Transport-Security",
                "(not set)", "max-age=31536000",
                "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
            )
        )

    return findings


def risk_register(sshd_text, nginx_text):
    findings = audit_sshd(sshd_text) + audit_nginx(nginx_text)

    findings.extend([
        _finding(
            "APP-1", "shop web app", "/search?q=",
            "logs: <script> is sent back in the page (200)",
            "encode output; add a Content-Security-Policy",
            "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        ),
        _finding(
            "APP-2", "shop web app", "/product?id=",
            "logs: SQL text in id gives HTTP 500",
            "parameterised SQL queries; validate id as a number",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ),
    ])

    return sorted(
        findings,
        key=lambda item: (-item["score"], item["id"])
    )


def write_register(rows, path="out/risk_register.csv"):
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)

    columns = [
        "id", "asset", "setting", "found", "recommended",
        "vector", "score", "severity",
    ]

    with output.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def main(argv=None):
    sshd_path = Path("config/sshd_config")
    nginx_path = Path("config/nginx.conf")

    sshd_text = sshd_path.read_text(encoding="utf-8")
    nginx_text = nginx_path.read_text(encoding="utf-8")

    rows = risk_register(sshd_text, nginx_text)

    counts = {
        severity: sum(row["severity"] == severity for row in rows)
        for severity in ("Critical", "High", "Medium", "Low")
    }

    print(
        f"Findings: {len(rows)} "
        f"(Critical {counts['Critical']}, High {counts['High']}, "
        f"Medium {counts['Medium']}, Low {counts['Low']})"
    )

    for row in rows[:3]:
        print(
            f'  {row["id"]} {row["setting"]} = {row["found"].removeprefix("logs: ")}: '
            f'{row["score"]:.1f} {row["severity"]}'
        )

    write_register(rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())

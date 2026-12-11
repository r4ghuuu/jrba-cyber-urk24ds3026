import re
import sys
from pathlib import Path
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

from sec_utils import url_domain, levenshtein, sha256_hex, defang

TRUSTED = "sembaruthi.example"
BRAND = "sembaruthi"

URL_RE = re.compile(r"""https?://[^\s"'<>]+""", re.IGNORECASE)
URL_TRAILING = ".,)"
RISKY_EXTENSIONS = {".html", ".htm", ".exe", ".js", ".zip", ".iso", ".scr", ".vbs"}
URGENT_WORDS = {
    "urgent", "suspend", "overdue", "immediately", "verify",
    "won", "winner", "prize", "gift", "today", "confidential"
}


def load_email(path):
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def auth_results(msg):
    result = {"spf": "none", "dkim": "none", "dmarc": "none"}

    for header in msg.get_all("Authentication-Results", []):
        text = str(header).lower()
        for name in result:
            match = re.search(r"\b" + name + r"\s*=\s*([a-z0-9_-]+)", text)
            if match:
                result[name] = match.group(1)

    return result


def _address_domain(header_value):
    if not header_value:
        return None
    address = parseaddr(str(header_value))[1]
    if "@" not in address:
        return None
    domain = address.rsplit("@", 1)[1].strip().lower()
    return domain or None


def sender_domains(msg):
    return {
        "from": _address_domain(msg.get("From")),
        "return_path": _address_domain(msg.get("Return-Path")),
        "reply_to": _address_domain(msg.get("Reply-To")),
    }


def body_texts(msg):
    results = []

    parts = msg.walk() if msg.is_multipart() else [msg]

    for part in parts:
        content_type = part.get_content_type().lower()

        if content_type not in ("text/plain", "text/html"):
            continue

        if part.get_content_disposition() == "attachment" or part.get_filename():
            continue

        try:
            content = part.get_content()
            if isinstance(content, bytes):
                content = content.decode(
                    part.get_content_charset() or "utf-8", errors="replace"
                )
            results.append((content_type, str(content)))
        except (LookupError, UnicodeDecodeError, TypeError):
            payload = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            results.append((content_type, payload.decode(charset, errors="replace")))

    return results


def extract_urls(msg):
    urls = set()

    for _, text in body_texts(msg):
        for match in URL_RE.findall(text):
            urls.add(match.rstrip(URL_TRAILING))

    return sorted(urls)


class _AnchorParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.anchors = []
        self.current_href = None
        self.current_text = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self.current_href = dict(attrs).get("href")
            self.current_text = []

    def handle_data(self, data):
        if self.current_href is not None:
            self.current_text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self.current_href is not None:
            visible_text = "".join(self.current_text).strip()
            self.anchors.append((visible_text, self.current_href))
            self.current_href = None
            self.current_text = []


def link_mismatches(msg):
    mismatches = []

    for content_type, text in body_texts(msg):
        if content_type != "text/html":
            continue

        parser = _AnchorParser()
        parser.feed(text)

        for visible_text, href in parser.anchors:
            if not visible_text.lower().startswith("http") or not href:
                continue

            visible_domain = url_domain(visible_text)
            href_domain = url_domain(href)

            if visible_domain and href_domain and visible_domain != href_domain:
                mismatches.append((visible_text, href))

    return mismatches


def attachments(msg):
    results = []

    for part in msg.walk():
        filename = part.get_filename()
        if not filename:
            continue

        data = part.get_payload(decode=True) or b""

        results.append({
            "filename": str(filename),
            "size": len(data),
            "sha256": sha256_hex(data),
        })

    return results


def originating_ip(msg):
    received_headers = msg.get_all("Received", [])
    if not received_headers:
        return None

    oldest_received = str(received_headers[-1])
    matches = re.findall(
        r"\[([0-9]{1,3}(?:\.[0-9]{1,3}){3})\]", oldest_received
    )

    if not matches:
        return None

    return matches[-1]


def registered_domain(domain):
    if not domain:
        return None
    labels = domain.lower().strip(".").split(".")
    if len(labels) < 2:
        return domain.lower().strip(".")
    return ".".join(labels[-2:])


def is_lookalike(domain):
    if not domain:
        return False

    registered = registered_domain(domain)
    if registered == TRUSTED:
        return False

    first_label = registered.split(".")[0]
    parts = first_label.split("-")

    return any(levenshtein(part, BRAND) <= 2 for part in parts)


def score_email(msg):
    score = 0
    reasons = []

    def add(points, reason):
        nonlocal score
        score += points
        reasons.append(reason)

    auth = auth_results(msg)
    domains = sender_domains(msg)

    if auth["spf"] != "pass":
        add(2, "SPF did not pass")

    if auth["dkim"] != "pass":
        add(1, "DKIM did not pass")

    if auth["dmarc"] == "fail":
        add(2, "DMARC failed")

    from_domain = domains["from"]

    if domains["reply_to"] and domains["reply_to"] != from_domain:
        add(2, "Reply-To domain differs from From")

    if domains["return_path"] and domains["return_path"] != from_domain:
        add(1, "Return-Path domain differs from From")

    if is_lookalike(from_domain):
        add(3, "From domain is a brand lookalike")

    urls = extract_urls(msg)

    if link_mismatches(msg):
        add(3, "Visible link domain differs from destination")

    if any(is_lookalike(url_domain(url)) for url in urls):
        add(2, "URL uses a lookalike domain")

    if any(url.lower().startswith("http://") for url in urls):
        add(1, "Email contains an unencrypted HTTP link")

    if any(
        Path(item["filename"]).suffix.lower() in RISKY_EXTENSIONS
        for item in attachments(msg)
    ):
        add(2, "Email contains a risky attachment")

    subject = str(msg.get("Subject", "")).lower()
    if any(word in subject for word in URGENT_WORDS):
        add(1, "Subject uses urgent or prize-related language")

    body = " ".join(text for _, text in body_texts(msg)).lower()
    if any(word in body for word in ("bank transfer", "wire transfer", "gift card", "upi")):
        add(2, "Body requests a financial transfer or gift card")

    return score, reasons


def verdict(score):
    if score >= 6:
        return "phishing"
    if score >= 3:
        return "suspicious"
    return "clean"


def analyse(path):
    msg = load_email(path)
    score, reasons = score_email(msg)

    return {
        "file": Path(path).name,
        "from": parseaddr(str(msg.get("From", "")))[1],
        "subject": str(msg.get("Subject", "")),
        "auth": auth_results(msg),
        "score": score,
        "verdict": verdict(score),
        "reasons": reasons,
    }


def iocs(path):
    msg = load_email(path)
    source_file = Path(path).name
    rows = []

    ip = originating_ip(msg)
    if ip:
        rows.append(("ip", defang(ip), source_file))

    domains = set()
    sender = sender_domains(msg)

    for domain in sender.values():
        if domain and registered_domain(domain) != TRUSTED:
            domains.add(domain)

    urls = extract_urls(msg)
    for url in urls:
        domain = url_domain(url)
        if domain and registered_domain(domain) != TRUSTED:
            domains.add(domain)

    for domain in sorted(domains):
        rows.append(("domain", defang(domain), source_file))

    for url in sorted(urls):
        if registered_domain(url_domain(url)) != TRUSTED:
            rows.append(("url", defang(url), source_file))

    for item in attachments(msg):
        rows.append(("sha256", item["sha256"], source_file))

    return rows


def write_iocs(rows, path="out/iocs.csv"):
    import csv

    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["type", "value", "source"])
        writer.writerows(rows)


def main(argv=None):
    email_dir = Path("data/emails")
    files = sorted(email_dir.glob("*.eml"), key=lambda p: p.name.lower())

    all_iocs = []

    for path in files:
        result = analyse(path)
        auth = result["auth"]

        print(
            f'{result["file"]}: score {result["score"]} -> '
            f'{result["verdict"]} '
            f'(spf={auth["spf"]} dkim={auth["dkim"]} dmarc={auth["dmarc"]})'
        )

        if result["verdict"] == "phishing":
            all_iocs.extend(iocs(path))

    write_iocs(all_iocs)
    print(f"IOCs: {len(all_iocs)} saved to out/iocs.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())

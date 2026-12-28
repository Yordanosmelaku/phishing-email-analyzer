#!/usr/bin/env python3
"""Phishing Email Analyzer - read a saved .eml file and explain why it looks suspicious.

Works offline: it never opens links or attachments. URLs are defanged in the report.
"""
import argparse
import hashlib
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

RISKY = {".exe", ".scr", ".js", ".vbs", ".hta", ".lnk", ".iso", ".img", ".bat", ".cmd", ".ps1", ".docm", ".xlsm", ".html", ".htm", ".svg"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy"}
URGENT = re.compile(r"urgent|immediately|within 24 hours|account (?:is |will be )?(?:suspended|locked|closed)|verify your|unusual activity|final notice", re.I)
URL = re.compile(r"https?://[^\s\"'<>)]+", re.I)


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.href, self.text = [], None, ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.href, self.text = dict(attrs).get("href") or "", ""

    def handle_data(self, data):
        if self.href is not None:
            self.text += data

    def handle_endtag(self, tag):
        if tag == "a" and self.href is not None:
            self.links.append((self.href, self.text.strip()))
            self.href = None


def host(url):
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def domain(address):
    return parseaddr(str(address or ""))[1].rpartition("@")[2].lower()


def related(a, b):
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def defang(url):
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def analyze(raw):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    reasons, urls, attachments = [], set(), []

    def add(points, text):
        if (points, text) not in reasons:
            reasons.append((points, text))

    sender = domain(msg["From"])
    for header, points in (("Reply-To", 20), ("Return-Path", 10)):
        other = domain(msg[header])
        if other and sender and not related(other, sender):
            add(points, f"{header} domain ({other}) differs from sender ({sender})")
    shown = re.search(r"@([\w.-]+\.\w+)", parseaddr(str(msg["From"] or ""))[0])
    if shown and not related(shown[1].lower(), sender):
        add(25, f"display name shows {shown[1]} but the sender is {sender}")
    auth = " ".join(map(str, msg.get_all("Authentication-Results", []))).lower()
    for check, points in (("spf", 15), ("dkim", 15), ("dmarc", 25)):
        if re.search(rf"\b{check}=(?:fail|softfail)", auth):
            add(points, f"{check.upper()} failed")

    text = str(msg["Subject"] or "")
    for part in msg.walk():
        name = part.get_filename()
        if name:
            data = part.get_payload(decode=True) or b""
            attachments.append({"name": name, "sha256": hashlib.sha256(data).hexdigest()})
            if any(name.lower().endswith(ext) for ext in RISKY):
                add(30, f"risky attachment: {name}")
            if re.search(r"\.(?:pdf|docx?|xlsx?|jpe?g|png)\.\w+$", name, re.I):
                add(20, f"double file extension: {name}")
        elif part.get_content_type() in ("text/plain", "text/html"):
            body = part.get_content()
            text += "\n" + body
            urls.update(URL.findall(body))
            if part.get_content_type() == "text/html":
                parser = Links()
                parser.feed(body)
                for href, label in parser.links:
                    m = re.match(r"(?:https?://)?([\w-]+(?:\.[\w-]+)+)", label)
                    if m and host(href) and not related(m[1].lower(), host(href)):
                        add(35, f"link text shows {m[1]} but opens {host(href).replace('.', '[.]')}")
    if URGENT.search(text):
        add(10, "urgent or threatening language")
    for url in urls:
        h = host(url)
        if re.fullmatch(r"[\d.]+", h):
            add(25, "link uses an IP address instead of a name")
        if h in SHORTENERS:
            add(10, f"link shortener: {h}")
        if "xn--" in h:
            add(20, "link uses a punycode domain (possible look-alike)")

    score = min(100, sum(p for p, _ in reasons))
    return {"subject": str(msg["Subject"] or ""), "from": str(msg["From"] or ""), "score": score,
            "verdict": "likely phishing" if score >= 60 else "suspicious" if score >= 25 else "no strong signs",
            "reasons": [r for _, r in sorted(reasons, reverse=True)],
            "urls": sorted(map(defang, urls)), "attachments": attachments}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("eml")
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    with open(a.eml, "rb") as f:
        r = analyze(f.read())
    if a.json:
        print(json.dumps(r, indent=2))
    else:
        print(f"Subject: {r['subject']}\nFrom:    {r['from']}\nVerdict: {r['verdict'].upper()} (score {r['score']}/100)")
        for reason in r["reasons"]:
            print(f"  - {reason}")
        for url in r["urls"]:
            print(f"  URL: {url}")
        for x in r["attachments"]:
            print(f"  Attachment: {x['name']}  sha256={x['sha256']}")
    sys.exit(1 if r["score"] >= 60 else 0)


if __name__ == "__main__":
    main()

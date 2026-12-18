#!/usr/bin/env python3
"""IOC extractor and enricher.

Usage:
  python ioc_tool.py extract report.txt --source "https://vendor.com/blog/post"
  python ioc_tool.py enrich            # VirusTotal + AbuseIPDB (whichever keys are set)
  python ioc_tool.py export iocs.csv
  python ioc_tool.py run report.txt --source "..." --out iocs.csv   # all three
"""
import argparse
import csv
import ipaddress
import os
import re
import sqlite3
import sys
import time
from datetime import datetime, timezone

import requests
import tldextract
from dotenv import load_dotenv

# Offline TLD validation using the snapshot bundled with tldextract (no network calls).
_TLD = tldextract.TLDExtract(suffix_list_urls=())

load_dotenv()  # reads VT_API_KEY / ABUSEIPDB_API_KEY from .env

DB_PATH = os.getenv("IOC_DB", "iocs.db")
VT_KEY = os.getenv("VT_API_KEY")
ABUSE_KEY = os.getenv("ABUSEIPDB_API_KEY")

# Free tier limits: VirusTotal 4 requests/min, AbuseIPDB 1000 checks/day.
VT_DELAY = float(os.getenv("VT_DELAY", "16"))
ABUSE_DELAY = float(os.getenv("ABUSE_DELAY", "1"))

# ---------------------------------------------------------------- extraction

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}\b", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b")
HASH_RES = {
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
}

# Things that look like domains but are really file names or code.
FILE_EXTS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "py", "sh", "txt", "log", "pdf",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "rar", "7z", "gz", "tar", "iso", "img",
    "png", "jpg", "jpeg", "gif", "svg", "html", "htm", "css", "json", "xml", "yml", "yaml",
    "ini", "cfg", "conf", "dat", "bin", "tmp", "lnk", "jar", "class", "php", "asp", "aspx",
    "md", "csv", "msc", "local", "lan", "internal", "so", "o", "c", "h", "cpp", "go", "rs", "rb", "pl", "msi", "scr", "docm",
}
# Domains that show up in every blog post and are not indicators.
BENIGN_DOMAINS = {
    "example.com", "example.org", "example.net", "w3.org", "schema.org",
    # government / reference sites that appear in advisories as references, not IOCs
    "cisa.gov", "stopransomware.gov", "fbi.gov", "ic3.gov", "nist.gov", "mitre.org",
    "mitre.org", "microsoft.com", "github.com", "githubusercontent.com", "virustotal.com",
    "hhs.gov", "dhs.gov", "usa.gov", "whitehouse.gov", "paloaltonetworks.com", "darktrace.com",
}
# Optional: put extra known-good domains (one per line) in allowlist.txt
if os.path.exists("allowlist.txt"):
    with open("allowlist.txt") as _f:
        BENIGN_DOMAINS |= {l.strip().lower() for l in _f if l.strip() and not l.startswith("#")}


def is_benign(domain: str) -> bool:
    """True for a known-good domain or any of its subdomains."""
    return any(domain == b or domain.endswith("." + b) for b in BENIGN_DOMAINS)


def has_valid_tld(domain: str) -> bool:
    """Rejects code like Net.WebClient or System.IO.StreamReader that only look like domains."""
    if domain.endswith(".onion"):
        return True
    ext = _TLD(domain)
    return bool(ext.domain and ext.suffix)


HEX_LINE = re.compile(r"^[0-9a-fA-F]+$")
URL_START = re.compile(r"^(?:hxxps?|https?):?//\S+$", re.I)


def join_wrapped(text: str) -> str:
    """Re-join hashes and URLs that a PDF table wrapped across several lines."""
    lines = [l.strip() for l in text.splitlines()]
    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        # URL cut mid-way by a narrow table cell: "https://3324.requestc" + "atcher[.]com/hihi"
        if i + 1 < len(lines) and URL_START.match(line):
            nxt = lines[i + 1]
            if nxt and " " not in nxt and nxt.upper() != "URL" and re.search(r"[./\d]", nxt):
                out.append(line + nxt)
                i += 2
                continue
        # Hash cut over 2-4 lines: accept only if the pieces add up to 32/40/64 hex chars
        toks = line.split()
        if toks and re.fullmatch(r"[0-9a-fA-F]{8,63}", toks[-1]):
            buf, j = toks[-1], i + 1
            while j < len(lines) and HEX_LINE.match(lines[j]) and len(buf) < 64:
                buf += lines[j]
                j += 1
            if j > i + 1 and len(buf) in (32, 40, 64):
                out.append(" ".join(toks[:-1] + [buf]))
                i = j
                continue
        out.append(line)
        i += 1
    return "\n".join(out)


def refang(text: str) -> str:
    """Undo common defanging: hxxp://, evil[.]com, evil(.)com, user[at]evil.com"""
    text = re.sub(r"hxxp", "http", text, flags=re.I)
    text = re.sub(r"\bhttp(s?)//", r"http\1://", text)  # PDF copy often drops the colon
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", ".", text, flags=re.I)
    text = re.sub(r"\[:\]", ":", text)
    return text


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_reserved
                or ip.is_link_local or ip.is_unspecified)


def extract_iocs(text: str) -> dict:
    """Return {'ip', 'domain', 'email', 'md5', 'sha1', 'sha256'} -> set of values."""
    text = refang(join_wrapped(text))
    found = {"ip": set(), "domain": set(), "email": set(), "md5": set(), "sha1": set(), "sha256": set()}

    # Emails first, then remove them so their pieces aren't mistaken for domains.
    for m in EMAIL_RE.findall(text):
        if not is_benign(m.lower().rsplit("@", 1)[1]):
            found["email"].add(m.lower())
    text = EMAIL_RE.sub(" ", text)

    for m in IPV4_RE.findall(text):
        if is_public_ip(m):
            found["ip"].add(m)

    for kind, rx in HASH_RES.items():
        for m in rx.findall(text):
            found[kind].add(m.lower())

    for m in DOMAIN_RE.findall(text):
        d = m.lower().rstrip(".")
        tld = d.rsplit(".", 1)[-1]
        if tld in FILE_EXTS or is_benign(d) or tld.isdigit() or not has_valid_tld(d):
            continue
        if re.fullmatch(r"[\d.]+", d):  # leftover IPs
            continue
        found["domain"].add(d)
    return found


# ------------------------------------------------------------------ database

SCHEMA = """
CREATE TABLE IF NOT EXISTS iocs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    value         TEXT NOT NULL,
    type          TEXT NOT NULL,          -- ip | domain | email | md5 | sha1 | sha256
    source        TEXT,
    date_added    TEXT NOT NULL,
    vt_malicious  INTEGER,
    vt_suspicious INTEGER,
    vt_harmless   INTEGER,
    vt_undetected INTEGER,
    vt_status     TEXT,                   -- ok | not_found | error
    abuse_score   INTEGER,                -- 0-100 confidence of abuse (IPs only)
    abuse_reports INTEGER,
    abuse_country TEXT,
    abuse_isp     TEXT,
    enriched_at   TEXT,
    UNIQUE(value, type, source)
);
"""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_report(path: str) -> str:
    if path.lower().endswith(".pdf"):
        from pypdf import PdfReader
        return "\n".join((pg.extract_text() or "") for pg in PdfReader(path).pages)
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def cmd_extract(args):
    text = read_report(args.report)
    source = args.source or os.path.basename(args.report)
    found = extract_iocs(text)
    conn = connect()
    new = 0
    for kind, values in found.items():
        for v in sorted(values):
            cur = conn.execute(
                "INSERT OR IGNORE INTO iocs (value, type, source, date_added) VALUES (?,?,?,?)",
                (v, kind, source, now()),
            )
            new += cur.rowcount
    conn.commit()
    summary = ", ".join(f"{len(v)} {k}" for k, v in found.items())
    print(f"Extracted: {summary}. {new} new rows added to {DB_PATH}.")


# ---------------------------------------------------------------- enrichment

def _get(url, headers, params=None, retries=3):
    """GET with simple backoff on 429 (rate limit)."""
    for attempt in range(retries):
        r = requests.get(url, headers=headers, params=params, timeout=30)
        if r.status_code == 429:
            wait = int(r.headers.get("Retry-After", 60))
            print(f"  rate limited, sleeping {wait}s...")
            time.sleep(wait)
            continue
        return r
    return r


def vt_lookup(value: str, kind: str) -> dict:
    path = {"ip": "ip_addresses", "domain": "domains"}.get(kind, "files")
    r = _get(f"https://www.virustotal.com/api/v3/{path}/{value}", {"x-apikey": VT_KEY})
    if r.status_code == 404:
        return {"vt_status": "not_found"}
    if r.status_code != 200:
        return {"vt_status": f"error_{r.status_code}"}
    stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
    return {
        "vt_status": "ok",
        "vt_malicious": stats.get("malicious", 0),
        "vt_suspicious": stats.get("suspicious", 0),
        "vt_harmless": stats.get("harmless", 0),
        "vt_undetected": stats.get("undetected", 0),
    }


def abuse_lookup(ip: str) -> dict:
    r = _get(
        "https://api.abuseipdb.com/api/v2/check",
        {"Key": ABUSE_KEY, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
    )
    if r.status_code != 200:
        return {}
    d = r.json()["data"]
    return {
        "abuse_score": d.get("abuseConfidenceScore"),
        "abuse_reports": d.get("totalReports"),
        "abuse_country": d.get("countryCode"),
        "abuse_isp": d.get("isp"),
    }


def update_row(conn, row_id, fields: dict):
    if not fields:
        return
    fields["enriched_at"] = now()
    cols = ", ".join(f"{k}=?" for k in fields)
    conn.execute(f"UPDATE iocs SET {cols} WHERE id=?", (*fields.values(), row_id))
    conn.commit()


def cmd_enrich(args):
    if not (VT_KEY or ABUSE_KEY):
        sys.exit("No API keys found. Copy .env.example to .env and add VT_API_KEY and/or ABUSEIPDB_API_KEY.")
    conn = connect()
    where = "" if args.force else "WHERE enriched_at IS NULL"
    rows = conn.execute(f"SELECT * FROM iocs {where} ORDER BY id").fetchall()
    if args.limit:
        rows = rows[: args.limit]
    print(f"Enriching {len(rows)} indicators...")

    for i, row in enumerate(rows, 1):
        print(f"[{i}/{len(rows)}] {row['type']:6} {row['value']}")
        if row["type"] == "email":  # VT/AbuseIPDB don't look up emails
            update_row(conn, row["id"], {"vt_status": "skipped"})
            continue
        fields = {}
        if VT_KEY:
            fields.update(vt_lookup(row["value"], row["type"]))
            time.sleep(VT_DELAY)
        if ABUSE_KEY and row["type"] == "ip":
            fields.update(abuse_lookup(row["value"]))
            time.sleep(ABUSE_DELAY)
        update_row(conn, row["id"], fields)
    print("Done.")


# -------------------------------------------------------------------- export

def cmd_export(args):
    conn = connect()
    rows = conn.execute("SELECT * FROM iocs ORDER BY type, value").fetchall()
    with open(args.out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(rows[0].keys() if rows else [d[1] for d in conn.execute("PRAGMA table_info(iocs)")])
        for r in rows:
            w.writerow(tuple(r))
    print(f"Exported {len(rows)} rows to {args.out}")


def cmd_run(args):
    cmd_extract(args)
    args.force, args.limit = False, args.limit
    cmd_enrich(args)
    cmd_export(args)


def main():
    p = argparse.ArgumentParser(description="IOC extractor and enricher")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("extract", help="pull IOCs from a text file into SQLite")
    e.add_argument("report")
    e.add_argument("--source", help="URL or name of the report (stored in the source column)")
    e.set_defaults(func=cmd_extract)

    n = sub.add_parser("enrich", help="look up un-enriched IOCs in VirusTotal / AbuseIPDB")
    n.add_argument("--limit", type=int, help="max indicators this run (free tiers are small)")
    n.add_argument("--force", action="store_true", help="re-enrich everything")
    n.set_defaults(func=cmd_enrich)

    x = sub.add_parser("export", help="write the database to CSV")
    x.add_argument("out", nargs="?", default="iocs.csv")
    x.set_defaults(func=cmd_export)

    r = sub.add_parser("run", help="extract, enrich, export")
    r.add_argument("report")
    r.add_argument("--source")
    r.add_argument("--limit", type=int)
    r.add_argument("--out", default="iocs.csv")
    r.set_defaults(func=cmd_run)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

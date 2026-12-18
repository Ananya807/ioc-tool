# IOC Extractor & Enricher

A small command-line tool that pulls indicators of compromise (IOCs) out of a public threat report, stores them in SQLite, enriches them with [VirusTotal](https://www.virustotal.com) and [AbuseIPDB](https://www.abuseipdb.com), and exports a CSV.

It takes a threat report (a PDF or a saved text file), finds the IPs, domains, file hashes, and emails in it, and tells you which of them security vendors already flag.

## What it does

1. **Extracts** IPv4 addresses, domains, MD5/SHA1/SHA256 hashes, and email addresses from a `.pdf` or `.txt` report using Python's `re` module.
2. **Cleans** the results: un-defangs `hxxp://` and `evil[.]com`, drops private and loopback IPs, drops file names that look like domains (`payload.exe`), validates TLDs so code like `Net.WebClient` isn't mistaken for a domain, and skips known-good sites such as `cisa.gov` and `github.com`.
3. **Stores** everything in a SQLite database (`value`, `type`, `source`, `date_added`, plus enrichment columns). Re-running won't create duplicates.
4. **Enriches** each indicator through the VirusTotal API (all types) and AbuseIPDB API (IPs), pausing between calls to stay inside the free-tier limits and backing off if rate limited.
5. **Exports** the database to CSV.

## Setup

Requires Python 3.9+.

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env               # then add your API keys
```

Get free keys from VirusTotal (profile menu, **API Key**) and AbuseIPDB (account, **API** tab). Either key alone works; the tool uses whichever it finds.

```
VT_API_KEY=your_virustotal_key
ABUSEIPDB_API_KEY=your_abuseipdb_key
```

Keys are read from `.env`, which is listed in `.gitignore`. **Never commit it.**

## Usage

```bash
# 1. Extract IOCs from a report into iocs.db
python ioc_tool.py extract report.pdf --source "https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a"

# 2. Enrich (try a small batch first to confirm your keys work)
python ioc_tool.py enrich --limit 5
python ioc_tool.py enrich

# 3. Export
python ioc_tool.py export iocs.csv

# Or all three at once
python ioc_tool.py run report.pdf --source "..." --out iocs.csv
```

Useful options:

| Command | What it does |
|---|---|
| `enrich --limit N` | Look up at most N indicators this run |
| `enrich --force` | Re-check indicators that were already enriched |
| `allowlist.txt` | Optional file, one known-good domain per line, skipped during extraction |

Enrichment only processes rows that haven't been enriched yet, so you can stop with Ctrl+C and resume later.

## Output columns

| Column | Meaning |
|---|---|
| `value`, `type` | The indicator and its kind (`ip`, `domain`, `email`, `md5`, `sha1`, `sha256`) |
| `source`, `date_added` | Where it came from and when it was added |
| `vt_malicious` | Number of VirusTotal engines (92 in this run) that flagged it malicious |
| `vt_suspicious` | Engines that flagged it suspicious |
| `vt_harmless` | Engines that rated it clean |
| `vt_undetected` | Engines that checked it and found nothing (not the same as safe) |
| `vt_status` | `ok`, `not_found` (VirusTotal has never seen it), `error_NNN`, or `skipped` (emails) |
| `abuse_score` | AbuseIPDB confidence of abuse, 0 to 100 (IPs only) |
| `abuse_reports` | Reports filed against the IP in the last 90 days |
| `abuse_country`, `abuse_isp` | Where the IP is registered and who owns it |

The VirusTotal columns are counts of vendors, not percentages.

## Example: CISA advisory AA25-071A (Medusa ransomware)

I ran the tool on CISA's updated Medusa ransomware advisory (revised Aug 18, 2026). Full results are in [`results/medusa_enriched.csv`](results/medusa_enriched.csv).

It extracted **35 indicators**: 21 IPs, 5 domains, and 9 file hashes. The report's tables match this count.

![VirusTotal vs AbuseIPDB for the 21 IPs](docs/detections.png)

**IPs (21)**

| Measure | IPs | % |
|---|---|---|
| Flagged by 1+ VirusTotal engines | 21 | 100% |
| Flagged by 5+ engines | 12 | 57.1% |
| Flagged by 10+ engines | 6 | 28.6% |
| AbuseIPDB score above 0 | 12 | 57.1% |
| AbuseIPDB score 50+ | 3 | 14.3% |
| AbuseIPDB score of 0 | 9 | 42.9% |

**Findings**

- **The two sources catch different things.** Nine IPs had an AbuseIPDB score of 0 yet 3 to 11 VirusTotal flags. These include the IPs the advisory ties to the backdoor (`94.156.67.145`), the Nezha agent (`83.138.53.139`), and a SimpleHelp session (`85.155.186.121`). Command-and-control servers rarely attract the user-submitted reports AbuseIPDB relies on, so using AbuseIPDB alone would have missed them.
- **High abuse scores aren't always the campaign.** The highest AbuseIPDB scores (82 and 69) belong to a consumer-VPN-hosted pair with only 5 and 7 VirusTotal flags, which likely reflects unrelated users sharing the address.
- **Provider clustering.** Five IPs in the `185.238.231.0/24` block (Invermae Solutions SL) average about 10 VirusTotal detections each. The advisory lists them as VPN addresses used to reach remote-support sessions.
- **Hashes: 3 of 9 known.** `mimilib.dll` (57 flags), `nezha-agent.exe` (35), and `openrdp.bat` (19) were found. The other six, mostly scripts, config files, and rarer binaries, had never been seen by VirusTotal. Not found does not mean safe.
- **Legitimate services can be indicators.** The three `oast.*` domains (public Interactsh servers, 11 to 15 flags) and `3324.requestcatcher.com` (a request-testing service, 1 flag) were abused by the attackers, but blocking them blindly could hit security testers. The advisory itself warns some indicators may be legitimate.

Results reflect the day the lookups ran; detection counts change over time.

## Limitations

- **Free-tier limits.** VirusTotal's public API allows 4 requests per minute and 500 per day and is for non-commercial use, so large reports are slow. The default 16-second delay can be changed with `VT_DELAY` in `.env`.
- **Regex extraction is imperfect.** It handles defanged indicators and PDF line wrapping, but an unusual report may still produce a false positive or miss an indicator. Check the output against the source.
- **Indicators are leads, not verdicts.** Shared VPN and hosting IPs, legitimate tools abused by attackers, and brand-new infrastructure all make scores misleading in both directions.
- **Not covered yet:** full URLs, IPv6, and other enrichment sources.

## Security notes

- API keys live only in `.env`, which is git-ignored. Commit `.env.example`, never `.env`.
- The database (`iocs.db`) is also git-ignored. The example CSV in `results/` contains only public advisory data.
- If a key is ever exposed, regenerate it from the provider's account page.

## Project layout

```
ioc_tool.py          # extract / enrich / export CLI
make_chart.py        # optional: builds docs/detections.png (pip install matplotlib pandas)
requirements.txt
.env.example         # template for API keys
results/             # example enriched output (CISA AA25-071A)
docs/detections.png
```

## Possible next steps

- Extract and look up full URLs and IPv6 addresses
- Add more sources (for example AlienVault OTX or URLhaus)
- Add a score column that combines the VirusTotal and AbuseIPDB signals
- Add tests with a few sample reports

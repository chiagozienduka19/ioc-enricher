"""
enrich.py

Looks up each IOC from ioc_parser.py on VirusTotal and AbuseIPDB, then prints
a verdict for each one and saves the results to a CSV report.

Usage:
    python enrich.py iocs.txt
"""

import base64
import csv
import ipaddress
import os
import sys
import time
from datetime import datetime
from pathlib import Path

import requests
from dotenv import load_dotenv

from ioc_parser import load_iocs

VT_BASE = "https://www.virustotal.com/api/v3"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"

# VirusTotal's free tier allows 4 lookups a minute, so I leave 15 seconds between them.
VT_WAIT_SECONDS = 15

# These cut-offs are my own choice. One engine can be wrong, so I want 3 before saying "malicious".
VT_MALICIOUS = 3
ABUSE_MALICIOUS = 75
ABUSE_SUSPICIOUS = 25


def vt_path(value, ioc_type):
    """Return the VirusTotal address for one IOC, or None if it can't be looked up."""
    if ioc_type in ("ipv4", "ipv6"):
        return f"ip_addresses/{value}"
    if ioc_type == "domain":
        return f"domains/{value}"
    if ioc_type == "email":
        # VirusTotal has no email lookup, but the sender's domain is still worth checking.
        return f"domains/{value.split('@')[1]}"
    if ioc_type in ("md5", "sha1", "sha256"):
        return f"files/{value}"
    if ioc_type == "url":
        # URLs have to be sent as base64 text with the = padding removed.
        url_id = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        return f"urls/{url_id}"
    return None


def get_json(url, headers, params=None):
    """Send one lookup and return (data, problem). Only one of the two is ever set."""
    try:
        response = requests.get(url, headers=headers, params=params, timeout=20)
    except requests.RequestException:
        return None, "network error"

    if response.status_code == 200:
        return response.json()["data"], None
    # Anything else gets a short label, so one failed lookup doesn't stop the whole run.
    problems = {401: "bad API key", 403: "not allowed", 404: "not found", 429: "rate limit"}
    return None, problems.get(response.status_code, f"error {response.status_code}")


def check_virustotal(path, api_key):
    """Return how many engines flagged the IOC, or the problem if the lookup failed."""
    data, problem = get_json(f"{VT_BASE}/{path}", {"x-apikey": api_key})
    if problem:
        return {"problem": problem}
    stats = data["attributes"].get("last_analysis_stats", {})
    total = sum(stats.values())
    if total == 0:
        return {"problem": "no scans"}
    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "total": total,
    }


def check_abuseipdb(ip, api_key):
    """Return the abuse score (0 to 100) and report count for an IP."""
    data, problem = get_json(
        ABUSEIPDB_URL,
        {"Key": api_key, "Accept": "application/json"},
        {"ipAddress": ip, "maxAgeInDays": 90},
    )
    if problem:
        return {"problem": problem}
    return {"score": data["abuseConfidenceScore"], "reports": data["totalReports"]}


def get_verdict(vt, abuse):
    """Turn the two results into one word."""
    # A missing result counts as 0 here, and the last check below stops it being called clean.
    malicious = vt.get("malicious", 0)
    score = abuse.get("score", 0)

    if malicious >= VT_MALICIOUS or score >= ABUSE_MALICIOUS:
        return "MALICIOUS"
    if malicious > 0 or vt.get("suspicious", 0) > 0 or score >= ABUSE_SUSPICIOUS:
        return "SUSPICIOUS"
    # No data is not the same as safe, so "no detections" needs a real VirusTotal result.
    if "total" in vt:
        return "NO DETECTIONS"
    return "UNKNOWN"


def defang(value):
    """Make an IOC unclickable, e.g. https://evil.com becomes hxxps://evil[.]com."""
    if value.lower().startswith("http"):
        value = "hxxp" + value[4:]
    return value.replace(".", "[.]").replace("@", "[@]")


def save_report(rows, ioc_path):
    """Write the results to a dated CSV file and return its name."""
    # The date and time go in the name so a new run never overwrites an older report.
    stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    report = Path(f"{Path(ioc_path).stem}_report_{stamp}.csv")
    with report.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["checked_at", "verdict", "type", "value", "virustotal", "abuseipdb"])
        for row in rows:
            # Spreadsheet apps turn URLs into live links, and nobody should click a C2 address.
            row[3] = defang(row[3])
            # Excel runs cells that start with these characters as formulas, and IOC lists come
            # from outside sources. A leading apostrophe makes Excel treat the cell as text.
            if row[3].startswith(("=", "+", "-", "@")):
                row[3] = "'" + row[3]
            writer.writerow(row)
    return report


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "iocs.txt"
    if not Path(path).exists():
        sys.exit(f"File not found: {path}")

    load_dotenv(Path(__file__).with_name(".env"))
    vt_key = os.getenv("VT_API_KEY")
    abuse_key = os.getenv("ABUSEIPDB_API_KEY")
    if not vt_key or not abuse_key:
        sys.exit("Missing API key. Check VT_API_KEY and ABUSEIPDB_API_KEY in .env")

    print(f"{'VERDICT':<14} {'TYPE':<7} {'VIRUSTOTAL':<14} {'ABUSEIPDB':<20} VALUE")
    print("-" * 95)

    # An email and its domain share one lookup, so I keep earlier answers and reuse them.
    vt_results = {}
    rows = []
    for ioc in load_iocs(path):
        value, ioc_type = ioc["value"], ioc["type"]
        vt, abuse = {"problem": "-"}, {"problem": "-"}
        is_ip = ioc_type in ("ipv4", "ipv6")

        # Internal addresses like 10.0.0.6 mean nothing to outside services, so they stay private.
        if is_ip and not ipaddress.ip_address(value).is_global:
            vt = {"problem": "internal IP"}
        else:
            lookup = vt_path(value, ioc_type)
            if lookup:
                if lookup not in vt_results:
                    if vt_results:
                        time.sleep(VT_WAIT_SECONDS)
                    vt_results[lookup] = check_virustotal(lookup, vt_key)
                vt = vt_results[lookup]
            if is_ip:
                abuse = check_abuseipdb(value, abuse_key)

        verdict = get_verdict(vt, abuse)
        # "5 of 90" rather than "5/90", because Excel turns values like 5/12 into dates.
        vt_text = vt.get("problem") or f"{vt['malicious']} of {vt['total']}"
        abuse_text = abuse.get("problem") or f"{abuse['score']}% ({abuse['reports']} reports)"
        print(f"{verdict:<14} {ioc_type:<7} {vt_text:<14} {abuse_text:<20} {value}", flush=True)
        checked_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        rows.append([checked_at, verdict, ioc_type, value, vt_text, abuse_text])

    print("-" * 95)
    print(f"Report saved: {save_report(rows, path)}")


if __name__ == "__main__":
    main()

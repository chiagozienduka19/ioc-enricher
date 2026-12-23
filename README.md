# IOC Enricher

A Python command-line tool that takes a list of indicators of compromise (IOCs), looks each one up on VirusTotal and AbuseIPDB, and saves the verdicts to a CSV report.

It automates a routine SOC triage task: checking IPs, domains, URLs, email senders and file hashes against threat intelligence, one source at a time.

## Features

- Detects the IOC type automatically: IPv4, IPv6, URL, email, domain, MD5, SHA-1 or SHA-256
- Accepts defanged input such as `hxxps://evil[.]com`
- Skips duplicates, blank lines and `#` comments
- Stays within VirusTotal's free limit of 4 lookups per minute
- Never sends internal IP addresses to outside services
- Saves a dated CSV report with the IOCs defanged so they can't be clicked
- Protects the report against CSV injection

## Setup

You need Python 3 and free API keys from [VirusTotal](https://www.virustotal.com) and [AbuseIPDB](https://www.abuseipdb.com).

```bash
git clone https://github.com/chiagozienduka19/ioc-enricher.git
cd ioc-enricher
python -m pip install -r requirements.txt
```

Create a file called `.env` in the project folder:

```
VT_API_KEY=your_virustotal_key
ABUSEIPDB_API_KEY=your_abuseipdb_key
```

`.env` is listed in `.gitignore`, so the keys are never committed.

## Usage

Put one IOC on each line of a text file, then run:

```bash
python enrich.py iocs.txt
```

To check IOC types without using any API lookups:

```bash
python ioc_parser.py iocs.txt
```

## Example

`test_iocs.txt` contains the MD5 of the EICAR file, a harmless file that antivirus products detect on purpose for testing:

```
VERDICT        TYPE    VIRUSTOTAL     ABUSEIPDB            VALUE
MALICIOUS      md5     66 of 74       -                    44d88612fea8a8f36de82e1278abb02f
```

## Verdicts

| Verdict | Rule |
|---|---|
| `MALICIOUS` | 3 or more VirusTotal engines flag it, or its AbuseIPDB score is 75% or higher |
| `SUSPICIOUS` | 1 or 2 engines flag it, any engine calls it suspicious, or its AbuseIPDB score is 25% to 74% |
| `NO DETECTIONS` | VirusTotal has results and nothing reached the levels above |
| `UNKNOWN` | No VirusTotal result, and AbuseIPDB did not flag it |

The cut-offs are set at the top of `enrich.py`.

## Limitations

**`NO DETECTIONS` does not mean safe.** `iocs.txt` holds IOCs from my investigation of Splunk's BOTS v3 dataset, plus test entries. The command-and-control IP from that 2018 attack data returned 0 of 92 detections in December 2026. IP addresses change owners and reputation data goes out of date, so a lookup supports log evidence but does not replace it.

- AbuseIPDB covers IP addresses only, and the tool asks for the last 90 days of reports.
- An email address is judged by its domain, not by the individual sender.

## Files

| File | Purpose |
|---|---|
| `ioc_parser.py` | Reads the IOC list and works out each type |
| `enrich.py` | Looks up each IOC, assigns a verdict and saves the report |
| `iocs.txt` | Sample IOCs from the BOTS v3 investigation |
| `test_iocs.txt` | EICAR hash for testing detection |

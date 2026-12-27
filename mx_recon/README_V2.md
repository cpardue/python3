# MX Recon v2 - Email Security DNS Reconnaissance Tool

A comprehensive command-line tool for analyzing email security posture by checking MX, SPF, DMARC, and DKIM DNS records. Identifies email hosting providers, parses record details, and provides a scored security assessment.

## Features

- **MX Record Analysis** - Resolves and sorts MX records by priority, identifies 40+ email providers
- **SPF Parsing** - Extracts version, includes, redirects, all-mechanism, macros, IP counts, and DNS lookup estimates
- **DMARC Parsing** - Proper tag=value parsing for policy (p), subdomain policy (sp), alignment (adkim/aspf), percentage (pct), and report addresses (rua/ruf)
- **DKIM Detection** - Tries 13 common selectors to find DKIM public keys
- **Security Scoring** - 0-100 score with A-F grade based on email authentication posture
- **Multiple Output Formats** - Text (human-readable), JSON (for automation), CSV (for spreadsheets)
- **Batch Processing** - Scan multiple domains from command line or input file
- **Interactive Mode** - Enter domains interactively when no arguments provided

## Quick Start

```bash
# Install dependency
pip install dnspython

# Scan a single domain
python mx_recon_v2.py example.com

# Scan multiple domains
python mx_recon_v2.py google.com github.com microsoft.com

# Output as JSON
python mx_recon_v2.py example.com --format json

# Batch mode from file
python mx_recon_v2.py --batch domains.txt --format csv -o results.csv

# Use custom DNS nameserver
python mx_recon_v2.py --nameserver 8.8.8.8 example.com
```

## CLI Options

```
usage: mx_recon_v2 [-h] [--batch FILE] [--format {text,json,csv}]
                   [--output FILE] [--nameserver NS] [--quiet] [--verbose]
                   [DOMAIN ...]

positional arguments:
  DOMAIN                Domain(s) to analyze

options:
  -h, --help            show this help message and exit
  --batch, -b FILE      Batch file (one domain/line, # comments)
  --format, -f {text,json,csv}
                        Output format (default: text)
  --output, -o FILE     Write output to file
  --nameserver, -n NS   DNS nameserver (e.g., 8.8.8.8)
  --quiet, -q           Suppress informational output
  --verbose, -v         Enable verbose/debug output
  --version             show program's version number and exit
```

## Security Scoring

| Factor | Points |
|--------|--------|
| MX records present | +20 |
| SPF hard fail (-all) | +30 |
| SPF soft fail (~all) | +25 |
| SPF neutral (?all) | +10 |
| SPF within DNS lookup limit | +10 |
| DMARC p=reject | +25 |
| DMARC p=quarantine | +18 |
| DMARC p=none | +8 |
| DMARC rua configured | +10 |
| DKIM record found | +5 |

**Grades:** A (90+), B (80-89), C (70-79), D (60-69), F (<60)

## Supported Providers (40+)

Google Workspace, Microsoft 365/EOP, Proofpoint, Mimecast, Cisco/IronPort, Barracuda, Rackspace, GoDaddy, Zoho, Fastmail, Amazon WorkMail/SES, SpamTitan, IceWarp, Cloudflare Area 1, Symantec/Broadcloud, OpenText/Zix, Trend Micro, Mailgun, SendGrid, Mailjet, Postmark, Mandrill, IONOS/1&1, Apple iCloud+, ProtonMail, Yahoo, Titan Email, Hostinger, Bluehost, Namecheap, cPanel, OVHcloud, DreamHost, HornetSecurity

## Requirements

- Python 3.10+
- dnspython (`pip install dnspython`)

## Comparison with v1

| Feature | v1 (mx_recon.py) | v2 (mx_recon_v2.py) |
|---------|------------------|---------------------|
| CLI arguments | No (interactive only) | Yes (argparse) |
| Batch processing | No | Yes (--batch file) |
| Output formats | Text only | Text, JSON, CSV |
| Provider database | 13 providers | 40+ providers |
| DKIM checking | No | Yes (13 selectors) |
| Security scoring | No | Yes (0-100 + grade) |
| Error handling | Bare except | Specific exceptions |
| DNS parsing | Regex on strings | Proper dnspython API |
| SPF lookup limit check | No | Yes |
| Custom nameserver | No | Yes (--nameserver) |

## Original Credit

Original concept and v1 by Chris Pardue ([github.com/cpardue](https://github.com/cpardue))

---

*If you like this tool, check out the [original repo](https://github.com/cpardue/python3/tree/main/mx_recon).*
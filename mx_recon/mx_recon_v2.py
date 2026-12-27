#!/usr/bin/env python3
"""
mx_recon_v2.py - Email DNS Reconnaissance Tool (v2)

Performs comprehensive email security reconnaissance by checking MX, SPF,
DMARC, and DKIM DNS records for domains. Provides security assessment
with scoring and grading, provider identification, and multiple output formats.
"""

import argparse
import csv
import io
import json
import logging
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

try:
    import dns.resolver
except ImportError:
    print("ERROR: dnspython is required. Install with: pip install dnspython")
    sys.exit(1)

VERSION = "2.0.0"
LOG_FILE = "mx_recon.log"
MAX_DNS_LOOKUPS_SPF = 10

DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2",
    "mail", "email", "dkim", "s1", "s2", "fm1", "fm2",
]


@dataclass(frozen=True)
class ProviderInfo:
    name: str
    product: str
    category: str


PROVIDER_DB: list[tuple[str, ProviderInfo]] = [
    ("aspmx.l.google.com", ProviderInfo("Google", "Workspace", "cloud_email")),
    ("alt1.aspmx.l.google.com", ProviderInfo("Google", "Workspace", "cloud_email")),
    ("smtp.google.com", ProviderInfo("Google", "Workspace", "cloud_email")),
    (".mail.protection.outlook.com", ProviderInfo("Microsoft", "Microsoft 365 / EOP", "cloud_email")),
    (".olc.protection.outlook.com", ProviderInfo("Microsoft", "Exchange Online", "cloud_email")),
    (".gslb.pphosted.com", ProviderInfo("Proofpoint", "Email Defense", "security_gateway")),
    (".pphosted.com", ProviderInfo("Proofpoint", "Email Defense", "security_gateway")),
    (".mimecast.com", ProviderInfo("Mimecast", "Email Security", "security_gateway")),
    (".ironport.com", ProviderInfo("Cisco", "IronPort / ESA", "security_gateway")),
    (".iphmx.com", ProviderInfo("Cisco", "Secure Email", "security_gateway")),
    (".barracudanetworks.com", ProviderInfo("Barracuda", "Email Firewall", "security_gateway")),
    (".emailsrvr.com", ProviderInfo("Rackspace", "Email", "hosted_email")),
    (".secureserver.net", ProviderInfo("GoDaddy", "Email", "hosted_email")),
    (".zoho.com", ProviderInfo("Zoho", "Mail", "cloud_email")),
    (".fastmail.com", ProviderInfo("Fastmail", "Business Email", "cloud_email")),
    (".messagingengine.com", ProviderInfo("Fastmail", "Email Platform", "cloud_email")),
    (".mail.amazon.com", ProviderInfo("Amazon", "WorkMail", "cloud_email")),
    (".inbound-smtp.us-east-1.amazonaws.com", ProviderInfo("Amazon", "SES", "cloud_email")),
    (".spamtitan.com", ProviderInfo("SpamTitan", "Email Filtering", "security_gateway")),
    (".icewarp.net", ProviderInfo("IceWarp", "Email Server", "hosted_email")),
    (".cloudflare-emailsecurity.net", ProviderInfo("Cloudflare", "Area 1 Email Security", "security_gateway")),
    (".broadcloud.com", ProviderInfo("Broadcloud", "Email Security", "security_gateway")),
    (".messagelabs.com", ProviderInfo("Symantec", "Email Security", "security_gateway")),
    (".zixmail.com", ProviderInfo("OpenText/Zix", "Email Encryption", "cloud_email")),
    (".trendmicro.com", ProviderInfo("Trend Micro", "Email Security", "security_gateway")),
    (".mailgun.org", ProviderInfo("Mailgun", "Email API", "transactional_email")),
    (".sendgrid.net", ProviderInfo("SendGrid", "Email API", "transactional_email")),
    (".mailjet.com", ProviderInfo("Mailjet", "Email API", "transactional_email")),
    (".postmarkapp.com", ProviderInfo("Postmark", "Transactional Email", "transactional_email")),
    (".mandrillapp.com", ProviderInfo("Mandrill", "Transactional Email", "transactional_email")),
    (".perfora.net", ProviderInfo("IONOS/1&1", "Email", "hosted_email")),
    (".kasserver.com", ProviderInfo("IONOS/1&1", "Email", "hosted_email")),
    (".icloud.com", ProviderInfo("Apple", "iCloud Mail", "cloud_email")),
    (".protonmail.ch", ProviderInfo("Proton", "ProtonMail", "privacy_email")),
    (".proton.me", ProviderInfo("Proton", "ProtonMail", "privacy_email")),
    (".yahoodns.net", ProviderInfo("Yahoo", "Business Mail", "hosted_email")),
    (".titan.email", ProviderInfo("Titan", "Email", "hosted_email")),
    (".hostinger.com", ProviderInfo("Hostinger", "Email", "hosted_email")),
    (".bluehost.com", ProviderInfo("Bluehost", "Email", "hosted_email")),
    (".namecheap.com", ProviderInfo("Namecheap", "Email Hosting", "hosted_email")),
    (".cpanel.net", ProviderInfo("cPanel", "Web Host Email", "hosted_email")),
    (".mail.ovh.net", ProviderInfo("OVHcloud", "Email", "hosted_email")),
    (".dreamhost.com", ProviderInfo("DreamHost", "Email", "hosted_email")),
    (".hornetsecurity.com", ProviderInfo("HornetSecurity", "Email Security", "security_gateway")),
]


def identify_provider(mx_host: str) -> Optional[ProviderInfo]:
    mx_lower = mx_host.lower().rstrip(".")
    for pattern, info in PROVIDER_DB:
        if pattern.startswith("."):
            if mx_lower.endswith(pattern):
                return info
        else:
            if mx_lower == pattern or mx_lower.startswith(pattern + "."):
                return info
    return None


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------

@dataclass
class MXRecord:
    preference: int
    hostname: str
    provider: Optional[ProviderInfo] = None


@dataclass
class SPFResult:
    found: bool = False
    record: str = ""
    version: str = ""
    redirect: str = ""
    includes: list[str] = field(default_factory=list)
    all_mechanism: str = ""
    macros: list[str] = field(default_factory=list)
    ip4_count: int = 0
    ip6_count: int = 0
    mechanisms_used: list[str] = field(default_factory=list)
    lookup_count_estimate: int = 0


@dataclass
class DMARCResult:
    found: bool = False
    record: str = ""
    version: str = ""
    p: str = ""
    sp: str = ""
    adkim: str = ""
    aspf: str = ""
    pct: int = 100
    rua: list[str] = field(default_factory=list)
    ruf: list[str] = field(default_factory=list)


@dataclass
class DKIMResult:
    found: bool = False
    selector: str = ""
    record: str = ""
    domain_tried: str = ""


@dataclass
class SecurityAssessment:
    score: int = 0
    grade: str = "F"
    factors: list[str] = field(default_factory=list)


@dataclass
class DomainReport:
    domain: str
    timestamp: str = ""
    mx_records: list[MXRecord] = field(default_factory=list)
    spf: SPFResult = field(default_factory=SPFResult)
    dmarc: DMARCResult = field(default_factory=DMARCResult)
    dkim: DKIMResult = field(default_factory=DKIMResult)
    assessment: SecurityAssessment = field(default_factory=SecurityAssessment)
    error: str = ""

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# DNS Helpers
# ---------------------------------------------------------------------------

def get_resolver(nameserver: Optional[str] = None) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5.0
    resolver.lifetime = 10.0
    if nameserver:
        resolver.nameservers = [nameserver]
    return resolver


def resolve_txt(resolver: dns.resolver.Resolver, qname: str) -> list[str]:
    try:
        answers = resolver.resolve(qname, "TXT")
        results = []
        for rdata in answers:
            txt_val = b"".join(
                rdata.strings if hasattr(rdata, "strings") else [rdata.to_text().encode()]
            ).decode("utf-8", errors="replace")
            results.append(txt_val)
        return results
    except dns.resolver.NXDOMAIN:
        return []
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.LifetimeTimeout:
        logging.warning(f"Timeout resolving TXT for {qname}")
        return []
    except dns.resolver.NoNameservers:
        logging.warning(f"No nameservers for {qname}")
        return []
    except Exception as e:
        logging.debug(f"Unexpected error resolving TXT {qname}: {e}")
        return []


def resolve_mx(resolver: dns.resolver.Resolver, qname: str) -> list[MXRecord]:
    try:
        answers = resolver.resolve(qname, "MX")
        records = []
        for rdata in answers:
            pref = int(rdata.preference)
            host = str(rdata.exchange).rstrip(".")
            provider = identify_provider(host)
            records.append(MXRecord(preference=pref, hostname=host, provider=provider))
        records.sort(key=lambda r: r.preference)
        return records
    except dns.resolver.NXDOMAIN:
        return []
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.LifetimeTimeout:
        logging.warning(f"Timeout resolving MX for {qname}")
        return []
    except dns.resolver.NoNameservers:
        logging.warning(f"No nameservers for {qname}")
        return []


# ---------------------------------------------------------------------------
# SPF Parser
# ---------------------------------------------------------------------------

def estimate_spf_lookups(record: str) -> int:
    lookups = 0
    parts = record.split()
    for part in parts:
        if part.startswith("include:") or part.startswith("redirect="):
            lookups += 1
        elif part.startswith("a") and len(part) > 1 and part[1] not in "/:":
            lookups += 1
        elif part.startswith("mx") and len(part) > 1 and part[1] not in "/:":
            lookups += 1
        elif part.startswith("exists"):
            lookups += 1
    return lookups


def parse_spf(txt_records: list[str]) -> SPFResult:
    result = SPFResult()
    spf_record = ""
    for rec in txt_records:
        if rec.strip().lower().startswith("v=spf1"):
            spf_record = rec.strip()
            break

    if not spf_record:
        return result

    result.found = True
    result.record = spf_record

    ver_match = re.search(r"v=(\S+)", spf_record)
    if ver_match:
        result.version = ver_match.group(1)

    # Tokenize respecting quotes
    terms = []
    current = ""
    in_quotes = False
    for ch in spf_record:
        if ch == '"':
            in_quotes = not in_quotes
            current += ch
        elif ch == " " and not in_quotes:
            if current:
                terms.append(current)
            current = ""
        else:
            current += ch
    if current:
        terms.append(current)

    macro_pattern = re.compile(r"%[vVsScchioOdpPttrqGlP]")
    all_found = False

    for term in terms[1:]:
        term_lower = term.lower()

        if term_lower.startswith("redirect="):
            result.redirect = term.split("=", 1)[1]
        elif term_lower.startswith("include:"):
            result.includes.append(term.split(":", 1)[1])
        elif "all" in term_lower and len(term) <= 5:
            # Handle: all, +all, -all, ~all, ?all
            stripped = term.lstrip("+-~?")
            if stripped.lower() == "all":
                all_found = True
                if len(term) > 3 and term[0] in "+-~?":
                    result.all_mechanism = term[0]
                else:
                    result.all_mechanism = "+"
        elif term_lower.startswith("ip4:"):
            result.ip4_count += 1
        elif term_lower.startswith("ip6:"):
            result.ip6_count += 1

        # Track mechanisms used
        for prefix in ("a", "mx", "ptr", "exists", "exp", "include", "redirect"):
            if term_lower.startswith(prefix) and len(term) > len(prefix):
                next_ch = term[len(prefix)]
                if next_ch not in "/:.=" or prefix in ("include", "redirect"):
                    if prefix not in result.mechanisms_used:
                        result.mechanisms_used.append(prefix)

        for m in macro_pattern.findall(term):
            if m not in result.macros:
                result.macros.append(m)

    if not all_found:
        result.all_mechanism = ""

    result.lookup_count_estimate = estimate_spf_lookups(spf_record)
    return result


# ---------------------------------------------------------------------------
# DMARC Parser (proper tag=value parsing)
# ---------------------------------------------------------------------------

def parse_dmarc_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            key, _, value = part.partition("=")
            tags[key.strip().lower()] = value.strip()
    return tags


def parse_dmarc(txt_records: list[str]) -> DMARCResult:
    result = DMARCResult()
    dmarc_record = ""
    for rec in txt_records:
        if rec.strip().lower().startswith("v=dmarc"):
            dmarc_record = rec.strip()
            break

    if not dmarc_record:
        return result

    result.found = True
    result.record = dmarc_record
    tags = parse_dmarc_tags(dmarc_record)

    result.version = tags.get("v", "")
    result.p = tags.get("p", "").lower()
    result.sp = tags.get("sp", "").lower() or result.p
    result.adkim = tags.get("adkim", "").lower()
    result.aspf = tags.get("aspf", "").lower()

    try:
        result.pct = int(tags.get("pct", "100"))
    except ValueError:
        result.pct = 100

    rua_raw = tags.get("rua", "")
    if rua_raw:
        result.rua = [addr.strip() for addr in rua_raw.split(",") if addr.strip()]

    ruf_raw = tags.get("ruf", "")
    if ruf_raw:
        result.ruf = [addr.strip() for addr in ruf_raw.split(",") if addr.strip()]

    return result


# ---------------------------------------------------------------------------
# DKIM Checker
# ---------------------------------------------------------------------------

def check_dkim(resolver: dns.resolver.Resolver, domain: str) -> DKIMResult:
    for selector in DKIM_SELECTORS:
        qname = f"{selector}._domainkey.{domain}"
        txt_records = resolve_txt(resolver, qname)
        if txt_records:
            for rec in txt_records:
                if "v=dkim1" in rec.lower():
                    return DKIMResult(
                        found=True, selector=selector,
                        record=rec.strip(), domain_tried=qname,
                    )
    return DKIMResult()


# ---------------------------------------------------------------------------
# Security Assessment
# ---------------------------------------------------------------------------

def assess_security(report: DomainReport) -> SecurityAssessment:
    score = 0
    factors: list[str] = []

    # MX presence (20 points)
    if report.mx_records:
        score += 20
        factors.append("+20: MX records present")
    else:
        factors.append("+0: No MX records found")

    # SPF all mechanism strength (30 points max)
    spf = report.spf
    if not spf.found:
        factors.append("+0: No SPF record found")
    elif spf.all_mechanism == "-":
        score += 30
        factors.append("+30: SPF hard fail (-all)")
    elif spf.all_mechanism == "~":
        score += 25
        factors.append("+25: SPF soft fail (~all)")
    elif spf.all_mechanism == "?":
        score += 10
        factors.append("+10: SPF neutral (?all)")
    elif spf.all_mechanism == "+":
        score += 5
        factors.append("+5: SPF pass all (+all) - insecure")
    else:
        score += 5
        factors.append("+5: SPF present but no 'all' mechanism")

    # SPF DNS lookup limit (10 points)
    if spf.found:
        if spf.lookup_count_estimate <= MAX_DNS_LOOKUPS_SPF:
            score += 10
            factors.append(f"+10: SPF lookups within limit ({spf.lookup_count_estimate}/{MAX_DNS_LOOKUPS_SPF})")
        else:
            score -= 5
            factors.append(f"-5: SPF lookups exceed limit ({spf.lookup_count_estimate}/{MAX_DNS_LOOKUPS_SPF})")

    # DMARC policy level (25 points max)
    dmarc = report.dmarc
    if not dmarc.found:
        factors.append("+0: No DMARC record found")
    elif dmarc.p == "reject":
        score += 25
        factors.append("+25: DMARC policy=reject")
    elif dmarc.p == "quarantine":
        score += 18
        factors.append("+18: DMARC policy=quarantine")
    elif dmarc.p == "none":
        score += 8
        factors.append("+8: DMARC policy=none (monitoring only)")
    else:
        score += 5
        factors.append(f"+5: DMARC present with unknown policy '{dmarc.p}'")

    # DMARC rua configured (10 points)
    if dmarc.found and dmarc.rua:
        score += 10
        factors.append("+10: DMARC aggregate reporting (rua) configured")
    else:
        factors.append("+0: No DMARC rua (aggregate reports)")

    # DKIM presence (5 points)
    if report.dkim.found:
        score += 5
        factors.append(f"+5: DKIM record found (selector: {report.dkim.selector})")
    else:
        factors.append("+0: No DKIM record found with common selectors")

    score = max(0, min(100, score))

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    return SecurityAssessment(score=score, grade=grade, factors=factors)


# ---------------------------------------------------------------------------
# Main Recon Function
# ---------------------------------------------------------------------------

def perform_recon(domain: str, resolver: dns.resolver.Resolver) -> DomainReport:
    domain = domain.strip().lower().rstrip(".")
    report = DomainReport(domain=domain)
    logging.info(f"Starting recon for {domain}")

    try:
        report.mx_records = resolve_mx(resolver, domain)
        logging.info(f"  Found {len(report.mx_records)} MX records for {domain}")
    except Exception as e:
        report.error = f"MX lookup failed: {e}"
        logging.error(f"  MX lookup failed for {domain}: {e}")

    try:
        txt_records = resolve_txt(resolver, domain)
        report.spf = parse_spf(txt_records)
        logging.info(f"  SPF found={report.spf.found} for {domain}")
    except Exception as e:
        logging.error(f"  SPF lookup failed for {domain}: {e}")

    try:
        dmarc_txt = resolve_txt(resolver, f"_dmarc.{domain}")
        report.dmarc = parse_dmarc(dmarc_txt)
        logging.info(f"  DMARC found={report.dmarc.found} for {domain}")
    except Exception as e:
        logging.error(f"  DMARC lookup failed for {domain}: {e}")

    try:
        report.dkim = check_dkim(resolver, domain)
        logging.info(f"  DKIM found={report.dkim.found} for {domain}")
    except Exception as e:
        logging.error(f"  DKIM lookup failed for {domain}: {e}")

    report.assessment = assess_security(report)
    logging.info(f"  Assessment: score={report.assessment.score} grade={report.assessment.grade}")
    return report


# ---------------------------------------------------------------------------
# Text Report Formatter
# ---------------------------------------------------------------------------

def format_text_report(report: DomainReport) -> str:
    lines: list[str] = []
    sep = "=" * 70
    thin_sep = "-" * 70

    lines.append(sep)
    lines.append("  EMAIL DNS RECONNAISSANCE REPORT")
    lines.append(f"  Domain: {report.domain}")
    lines.append(f"  Timestamp: {report.timestamp}")
    lines.append(sep)

    if report.error:
        lines.append(f"\n  ERROR: {report.error}\n")
        return "\n".join(lines)

    # Security Posture Summary
    lines.append("")
    lines.append("  SECURITY POSTURE SUMMARY")
    lines.append(f"  Score: {report.assessment.score}/100  Grade: {report.assessment.grade}")

    # TL;DR summary line
    provider_name = "Unknown"
    if report.mx_records and report.mx_records[0].provider:
        provider_name = report.mx_records[0].provider.name

    if not report.spf.found:
        spf_action = "NO SPF"
    elif report.spf.all_mechanism == "-":
        spf_action = "-all (hard fail)"
    elif report.spf.all_mechanism == "~":
        spf_action = "~all (soft fail)"
    elif report.spf.all_mechanism == "?":
        spf_action = "?all (neutral)"
    elif report.spf.all_mechanism == "+":
        spf_action = "+all (pass all)"
    else:
        spf_action = "present (no all)"

    dkim_status = "USING DKIM" if report.dkim.found else "DKIM UNK"

    if not report.dmarc.found:
        dmarc_action = "NO DMARC"
    else:
        dmarc_action = f"p={report.dmarc.p or '(not set)'}"

    lines.append(f"  TL;DR: {provider_name} | SPF: {spf_action} | {dkim_status} | DMARC: {dmarc_action}")
    lines.append(thin_sep)
    for factor in report.assessment.factors:
        lines.append(f"    {factor}")

    # MX Records
    lines.append("")
    lines.append("  MX RECORDS")
    lines.append(thin_sep)
    if report.mx_records:
        lines.append(f"    {'Pref':<6} {'Hostname':<45} Provider")
        lines.append(f"    {'----':<6} {'--------':<45} --------")
        for mx in report.mx_records:
            prov = f"{mx.provider.name} - {mx.provider.product}" if mx.provider else "Unknown"
            lines.append(f"    {mx.preference:<6} {mx.hostname:<45} {prov}")
    else:
        lines.append("    No MX records found.")

    # SPF Record
    lines.append("")
    lines.append("  SPF RECORD")
    lines.append(thin_sep)
    if report.spf.found:
        lines.append(f"    Record:      {report.spf.record}")
        lines.append(f"    Version:     {report.spf.version}")
        lines.append(f"    All:         {report.spf.all_mechanism or '(none)'}")
        if report.spf.redirect:
            lines.append(f"    Redirect:    {report.spf.redirect}")
        if report.spf.includes:
            lines.append(f"    Includes:    {', '.join(report.spf.includes)}")
        lines.append(f"    IP4 Count:   {report.spf.ip4_count}")
        lines.append(f"    IP6 Count:   {report.spf.ip6_count}")
        if report.spf.macros:
            lines.append(f"    Macros:      {', '.join(report.spf.macros)}")
        if report.spf.mechanisms_used:
            lines.append(f"    Mechanisms:  {', '.join(report.spf.mechanisms_used)}")
        lines.append(f"    Est. Lookups:{report.spf.lookup_count_estimate} (limit: {MAX_DNS_LOOKUPS_SPF})")
    else:
        lines.append("    No SPF record found.")

    # DMARC Record
    lines.append("")
    lines.append("  DMARC RECORD")
    lines.append(thin_sep)
    if report.dmarc.found:
        lines.append(f"    Record:       {report.dmarc.record}")
        lines.append(f"    Version:      {report.dmarc.version}")
        lines.append(f"    Policy (p):   {report.dmarc.p or '(not set)'}")
        lines.append(f"    Subdomain(sp):{report.dmarc.sp or '(inherits p)'}")
        lines.append(f"    ADKIM:        {report.dmarc.adkim or '(default: r)'}")
        lines.append(f"    ASPF:         {report.dmarc.aspf or '(default: r)'}")
        lines.append(f"    Pct:          {report.dmarc.pct}%")
        rua_str = ", ".join(report.dmarc.rua) if report.dmarc.rua else "(not configured)"
        lines.append(f"    RUA:          {rua_str}")
        if report.dmarc.ruf:
            lines.append(f"    RUF:          {', '.join(report.dmarc.ruf)}")
    else:
        lines.append("    No DMARC record found.")

    # DKIM Record
    lines.append("")
    lines.append("  DKIM RECORD")
    lines.append(thin_sep)
    if report.dkim.found:
        lines.append(f"    Selector: {report.dkim.selector}")
        lines.append(f"    Query:    {report.dkim.domain_tried}")
        rec_display = report.dkim.record[:120] + ('...' if len(report.dkim.record) > 120 else '')
        lines.append(f"    Record:   {rec_display}")
    else:
        lines.append(f"    No DKIM record found (tried {len(DKIM_SELECTORS)} common selectors).")

    lines.append("")
    lines.append(sep)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# JSON Report Formatter
# ---------------------------------------------------------------------------

def format_json_report(reports: list[DomainReport]) -> str:
    data = []
    for report in reports:
        entry: dict = {
            "domain": report.domain,
            "timestamp": report.timestamp,
            "mx_records": [
                {
                    "preference": mx.preference,
                    "hostname": mx.hostname,
                    "provider": {
                        "name": mx.provider.name,
                        "product": mx.provider.product,
                        "category": mx.provider.category,
                    } if mx.provider else None,
                }
                for mx in report.mx_records
            ],
            "spf": {
                "found": report.spf.found,
                "record": report.spf.record,
                "version": report.spf.version,
                "redirect": report.spf.redirect,
                "includes": report.spf.includes,
                "all_mechanism": report.spf.all_mechanism,
                "macros": report.spf.macros,
                "ip4_count": report.spf.ip4_count,
                "ip6_count": report.spf.ip6_count,
                "mechanisms_used": report.spf.mechanisms_used,
                "lookup_count_estimate": report.spf.lookup_count_estimate,
            },
            "dmarc": {
                "found": report.dmarc.found,
                "record": report.dmarc.record,
                "version": report.dmarc.version,
                "p": report.dmarc.p,
                "sp": report.dmarc.sp,
                "adkim": report.dmarc.adkim,
                "aspf": report.dmarc.aspf,
                "pct": report.dmarc.pct,
                "rua": report.dmarc.rua,
                "ruf": report.dmarc.ruf,
            },
            "dkim": {
                "found": report.dkim.found,
                "selector": report.dkim.selector,
                "record": report.dkim.record,
                "domain_tried": report.dkim.domain_tried,
            },
            "assessment": {
                "score": report.assessment.score,
                "grade": report.assessment.grade,
                "factors": report.assessment.factors,
            },
        }
        if report.error:
            entry["error"] = report.error
        data.append(entry)
    return json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# CSV Report Formatter
# ---------------------------------------------------------------------------

def format_csv_report(reports: list[DomainReport]) -> str:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "domain", "timestamp", "mx_count", "mx_hosts", "providers",
        "spf_found", "spf_all", "spf_includes", "spf_lookups",
        "dmarc_found", "dmarc_p", "dmarc_sp", "dmarc_rua",
        "dkim_found", "dkim_selector", "score", "grade",
    ])
    for report in reports:
        mx_hosts = "; ".join(mx.hostname for mx in report.mx_records)
        providers = "; ".join(
            mx.provider.name for mx in report.mx_records if mx.provider
        )
        writer.writerow([
            report.domain, report.timestamp, len(report.mx_records),
            mx_hosts, providers,
            report.spf.found, report.spf.all_mechanism,
            "; ".join(report.spf.includes), report.spf.lookup_count_estimate,
            report.dmarc.found, report.dmarc.p, report.dmarc.sp,
            "; ".join(report.dmarc.rua),
            report.dkim.found, report.dkim.selector,
            report.assessment.score, report.assessment.grade,
        ])
    return output.getvalue()


# ---------------------------------------------------------------------------
# Batch File Parser
# ---------------------------------------------------------------------------

def parse_batch_file(filepath: str) -> list[str]:
    domains = []
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    domains.append(line)
    except FileNotFoundError:
        logging.error(f"Batch file not found: {filepath}")
        print(f"ERROR: Batch file not found: {filepath}", file=sys.stderr)
        sys.exit(1)
    except PermissionError:
        logging.error(f"Permission denied reading batch file: {filepath}")
        print(f"ERROR: Permission denied reading: {filepath}", file=sys.stderr)
        sys.exit(1)
    return domains


# ---------------------------------------------------------------------------
# Interactive Mode
# ---------------------------------------------------------------------------

def interactive_mode(resolver: dns.resolver.Resolver) -> None:
    print(f"mx_recon v{VERSION} - Email DNS Reconnaissance Tool")
    print("Enter domains one per line (blank line or 'quit' to finish):")
    print("-" * 50)

    domains = []
    while True:
        try:
            line = input("domain> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line or line.lower() in ("quit", "exit", "q"):
            break
        domains.append(line)

    if not domains:
        print("No domains entered.")
        return

    for domain in domains:
        report = perform_recon(domain, resolver)
        print(format_text_report(report))


# ---------------------------------------------------------------------------
# CLI Argument Parser
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mx_recon_v2",
        description="Email DNS Reconnaissance Tool - Check MX, SPF, DMARC, and DKIM records.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  %(prog)s example.com google.com\n"
            "  %(prog)s --batch domains.txt --format json -o results.json\n"
            "  %(prog)s --nameserver 8.8.8.8 example.com\n"
        ),
    )
    parser.add_argument("domains", nargs="*", metavar="DOMAIN", help="Domain(s) to analyze")
    parser.add_argument("--batch", "-b", metavar="FILE", help="Batch file (one domain/line, # comments)")
    parser.add_argument("--format", "-f", choices=["text", "json", "csv"], default="text", dest="output_format", help="Output format")
    parser.add_argument("--output", "-o", metavar="FILE", help="Write output to file")
    parser.add_argument("--nameserver", "-n", metavar="NS", help="DNS nameserver (e.g., 8.8.8.8)")
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress informational output")
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable verbose/debug output")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser


# ---------------------------------------------------------------------------
# Main Entry Point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()

    log_level = logging.DEBUG if args.verbose else logging.WARNING
    if args.quiet:
        log_level = logging.CRITICAL

    logging.basicConfig(
        filename=LOG_FILE,
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    if args.verbose:
        console = logging.StreamHandler(sys.stderr)
        console.setLevel(logging.DEBUG)
        console.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
        logging.getLogger().addHandler(console)

    resolver = get_resolver(args.nameserver)

    domains: list[str] = []
    if args.batch:
        domains.extend(parse_batch_file(args.batch))
    if args.domains:
        domains.extend(args.domains)

    if not domains:
        interactive_mode(resolver)
        sys.exit(0)

    reports: list[DomainReport] = []
    for domain in domains:
        logging.info(f"Processing domain: {domain}")
        report = perform_recon(domain, resolver)
        reports.append(report)

    if args.output_format == "json":
        output_str = format_json_report(reports)
    elif args.output_format == "csv":
        output_str = format_csv_report(reports)
    else:
        output_str = "\n".join(format_text_report(r) for r in reports)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(output_str)
            if not args.quiet:
                print(f"Results written to: {args.output}")
        except PermissionError:
            print(f"ERROR: Permission denied writing to {args.output}", file=sys.stderr)
            sys.exit(1)
        except OSError as e:
            print(f"ERROR: Failed to write output: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        print(output_str)

    logging.info(f"Completed recon for {len(reports)} domain(s)")


if __name__ == "__main__":
    main()
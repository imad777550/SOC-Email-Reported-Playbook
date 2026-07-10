#!/usr/bin/env python3
"""
Retrieve User-Reported Emails from Microsoft XDR — SOC Triage Playbook.

Enrichment:
  - DMARC + SPF          (MXToolbox)
  - IP reputation        (VirusTotal)
  - IP geolocation/ASN   (ip-api.com, no key)
  - Hash reputation      (VirusTotal) + malware family
  - URL reputation       (VirusTotal)
  - Sender domain rep.   (VirusTotal)
  - Sender domain age    (RDAP, no key)
  - Attachment file-type risk classification
  - Campaign correlation (XDR CampaignInfo, 30d)

Analytics:
  - Weighted severity score  -> Critical / High / Medium / Low
  - Recommended action + analyst triage status
  - Repeat sender / repeat IP detection
  - Subject clustering (mass-phish detection)
  - Reporter spread analysis

Output:
    - One Excel workbook (Summary, Reported Emails, SOC Action View)

Usage:
    python Retreive-User-Reported-Emails-from-XDR.py \
        --tenant-id <TENANT_ID> \
        --client-id <CLIENT_ID> \
        --client-secret <CLIENT_SECRET> \
        --virustotal-key <VT_API_KEY> \
        --mxtoolbox-key <MXTOOLBOX_API_KEY> \
        [--hours 24] [--output-dir <PATH>]
"""

import argparse
import base64
import collections
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

import requests
import pandas as pd
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Severity scoring weights
SCORE_DMARC_FAIL      = 20
SCORE_SPF_FAIL        = 15
SCORE_MALICIOUS_IP    = 40
SCORE_MALICIOUS_HASH  = 50
SCORE_MALICIOUS_URL   = 40
SCORE_MALICIOUS_DOM   = 35
SCORE_CAMPAIGN        = 30
SCORE_PER_REPORTER    = 10
SCORE_NEW_DOMAIN      = 25   # domain younger than NEW_DOMAIN_DAYS
SCORE_RISKY_FILETYPE  = 20

NEW_DOMAIN_DAYS       = 30

# Severity thresholds
SEV_CRITICAL = 90
SEV_HIGH     = 60
SEV_MEDIUM   = 30

# High-risk geolocation signals (tune for your org)
HIGH_RISK_COUNTRIES = {"RU", "KP", "IR", "CN", "BY", "SY"}
HOSTING_KEYWORDS    = ("hosting", "vpn", "proxy", "colo", "cloud", "server",
                       "digitalocean", "ovh", "vps", "bulletproof")

# Attachment file-type risk
FILETYPE_CRITICAL = {"exe", "js", "vbs", "lnk", "iso", "scr", "bat", "cmd",
                     "ps1", "jar", "hta", "wsf", "msi", "img"}
FILETYPE_HIGH     = {"doc", "docm", "xls", "xlsm", "xlsb", "ppt", "pptm",
                     "zip", "rar", "7z", "gz", "cab", "ace", "one"}
FILETYPE_LOW      = {"pdf", "png", "jpg", "jpeg", "gif", "txt", "html", "htm"}

_FAMILY_SEP = " ||fam= "


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args():
    p = argparse.ArgumentParser(
        description="Retrieve user-reported emails from Microsoft XDR and enrich for SOC triage."
    )
    p.add_argument("--tenant-id",      required=True, help="Azure AD tenant ID")
    p.add_argument("--client-id",      required=True, help="Entra App Registration client ID")
    p.add_argument("--client-secret",  required=True, help="Entra App Registration client secret")
    p.add_argument("--virustotal-key", required=True, help="VirusTotal API key")
    p.add_argument("--mxtoolbox-key",  required=True, help="MXToolbox API key")
    p.add_argument("--hours",          type=int, default=24,
                   help="Alert lookback window in hours (default: 24). Campaigns always use 30 days.")
    p.add_argument("--output-dir",     default=None,
                   help="Optional output directory for the generated Excel workbook. Defaults to script folder.")
    return p.parse_args()


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

def get_access_token(tenant_id: str, client_id: str, client_secret: str) -> str:
    url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    resp = requests.post(url, data={
        "grant_type":    "client_credentials",
        "client_id":     client_id,
        "client_secret": client_secret,
        "scope":         "https://api.security.microsoft.com/.default",
    })
    resp.raise_for_status()
    return resp.json()["access_token"]


# ---------------------------------------------------------------------------
# KQL query
# ---------------------------------------------------------------------------

def build_query(hours: int) -> str:
    return f"""
// 1) Extract alerts
let base = SecurityAlert
| where TimeGenerated >= ago({hours}h)
| where ProviderName contains "OATP"
| where AlertName has_any ("reported", "junk", "phish")
| extend EntitiesDynamic = parse_json(Entities)
| project TimeGenerated, SystemAlertId, EntitiesDynamic;
// 2) Extract mailMessage info
let msg = base
| mv-expand e = EntitiesDynamic
| where tostring(e.Type) == "mailMessage"
| extend
    Subject                    = tostring(e.Subject),
    P1Sender                   = tostring(e.P1Sender),
    SenderIP                   = tostring(e.SenderIP),
    RawNetworkMessageId        = tostring(e.NetworkMessageId),
    NormalizedNetworkMessageId = replace_string(replace_string(tolower(tostring(e.NetworkMessageId)), "<", ""), ">", ""),
    P2Sender                   = tostring(e.P2Sender)
| summarize
    Subject                    = any(Subject),
    P1Sender                   = any(P1Sender),
    SenderIP                   = any(SenderIP),
    RawNetworkMessageId        = any(RawNetworkMessageId),
    NormalizedNetworkMessageId = any(NormalizedNetworkMessageId),
    P2Sender                   = any(P2Sender),
    FirstSeen                  = min(TimeGenerated),
    LastSeen                   = max(TimeGenerated)
    by SystemAlertId;
// 3) Extract mailbox reporters
let reporters = base
| mv-expand e = EntitiesDynamic
| where tostring(e.Type) == "mailbox"
| extend Reporter = tostring(e.MailboxPrimaryAddress)
| where isnotempty(Reporter)
| project SystemAlertId, Reporter;
// 4) Get attachments (same lookback window as alerts)
let attachments =
    EmailAttachmentInfo
    | where TimeGenerated >= ago({hours}h)
    | extend NormalizedNetworkMessageId = replace_string(replace_string(tolower(tostring(NetworkMessageId)), "<", ""), ">", "")
    | project NormalizedNetworkMessageId, FileName, SHA256;
// 5) Get URLs from email telemetry
let urls =
    EmailUrlInfo
    | where TimeGenerated >= ago({hours}h)
    | extend NormalizedNetworkMessageId = replace_string(replace_string(tolower(tostring(NetworkMessageId)), "<", ""), ">", "")
    | project NormalizedNetworkMessageId, Url;
// 6) Campaign information (always last 30 days regardless of --hours)
let campaigns =
    CampaignInfo
    | where TimeGenerated >= ago(30d)
    | extend NormalizedNetworkMessageId = replace_string(replace_string(tolower(tostring(NetworkMessageId)), "<", ""), ">", "")
    | project NormalizedNetworkMessageId, CampaignId, CampaignName, CampaignType;
// 7) Join everything
msg
| extend Sender = iff(isempty(P1Sender), P2Sender, P1Sender)
| join kind=inner   reporters  on SystemAlertId
| join kind=leftouter attachments on NormalizedNetworkMessageId
| join kind=leftouter urls        on NormalizedNetworkMessageId
| join kind=leftouter campaigns   on NormalizedNetworkMessageId
| summarize
    ReportedUsers     = make_set(Reporter),
    CountUsers        = dcount(Reporter),
    P1Senders         = make_set(P1Sender),
    P2Senders         = make_set(P2Sender),
    SenderIPs         = make_set(SenderIP),
    Subjects          = make_set(Subject),
    URLs              = make_set_if(Url, isnotempty(Url)),
    AttachmentNames   = make_set_if(FileName,     isnotempty(FileName)),
    SHA256Hashes      = make_set_if(SHA256,        isnotempty(SHA256)),
    CampaignIds       = make_set_if(CampaignId,   isnotempty(CampaignId)),
    CampaignNames     = make_set_if(CampaignName, isnotempty(CampaignName)),
    CampaignTypes     = make_set_if(CampaignType, isnotempty(CampaignType)),
    FirstSeen         = min(FirstSeen),
    LastSeen          = max(LastSeen),
    TotalSenders      = dcount(Sender),
    TotalSubjects     = dcount(Subject),
    NetworkMessageIDs = make_set_if(RawNetworkMessageId, isnotempty(RawNetworkMessageId)),
    Senders           = make_set(Sender)
    by NormalizedNetworkMessageId, Subject, Sender
| extend
    IsCampaign = iff(array_length(CampaignIds) > 0, "Yes", "No"),
    timestamp  = LastSeen
| order by CountUsers desc, LastSeen desc
"""


def run_kql_query(access_token: str, query: str) -> list:
    resp = requests.post(
        "https://api.security.microsoft.com/api/advancedhunting/run",
        headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
        json={"Query": query},
    )
    resp.raise_for_status()
    data = resp.json()
    if "Results" not in data:
        print("[!] Unexpected API response:", json.dumps(data, indent=2))
        sys.exit(1)
    return data["Results"]


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

class _RateLimiter:
    """Thread-safe sliding-window rate limiter."""
    def __init__(self, calls: int, period: float = 60.0):
        self._max    = calls
        self._period = period
        self._lock   = threading.Lock()
        self._times: collections.deque = collections.deque()

    def acquire(self):
        while True:
            with self._lock:
                now = time.monotonic()
                while self._times and now - self._times[0] >= self._period:
                    self._times.popleft()
                if len(self._times) < self._max:
                    self._times.append(time.monotonic())
                    return
                wait = self._period - (now - self._times[0]) + 0.05
            time.sleep(wait)


_vt_limiter   = _RateLimiter(calls=4,  period=60.0)   # VirusTotal free tier
_mx_limiter   = _RateLimiter(calls=10, period=60.0)   # MXToolbox
_geo_limiter  = _RateLimiter(calls=40, period=60.0)   # ip-api.com (45/min cap)
_rdap_limiter = _RateLimiter(calls=20, period=60.0)   # RDAP courtesy limit


# ---------------------------------------------------------------------------
# Enrichment helpers
# ---------------------------------------------------------------------------

def extract_domain(email: str):
    if email and "@" in email:
        return email.split("@")[-1].strip().lower()
    return None


def _vt_verdict(stats: dict) -> str:
    malicious  = stats.get("malicious",  0)
    suspicious = stats.get("suspicious", 0)
    total      = sum(stats.values())
    if malicious  > 0:
        return f"Malicious ({malicious}/{total})"
    if suspicious > 0:
        return f"Suspicious ({suspicious}/{total})"
    return f"Clean (0/{total})"


def is_malicious(verdict: str) -> bool:
    return bool(verdict) and verdict.startswith("Malicious")


def is_suspicious(verdict: str) -> bool:
    return bool(verdict) and verdict.startswith("Suspicious")


# --- MXToolbox: DMARC + SPF -------------------------------------------------

def _mxtoolbox_lookup(kind: str, domain: str, api_key: str) -> str:
    if not domain:
        return "N/A"
    _mx_limiter.acquire()
    try:
        url = f"https://api.mxtoolbox.com/api/v1/lookup/{kind}/{domain}"
        resp = requests.get(url, headers={"Authorization": api_key}, timeout=15)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("HasErrors") and data.get("Errors"):
                name = data["Errors"][0].get("Name", "")
                if "not found" in name.lower() or "no record" in name.lower():
                    return f"No {kind.upper()} Record"
                return f"Error: {name}"
            if data.get("Failed"):
                return "FAIL"
            if data.get("Passed") or data.get("Information"):
                return "PASS"
            return f"No {kind.upper()} Record"
        if resp.status_code == 404:
            return f"No {kind.upper()} Record"
        return f"HTTP {resp.status_code}"
    except requests.RequestException as exc:
        return f"Error: {str(exc)[:60]}"


def check_dmarc(domain: str, api_key: str) -> str:
    return _mxtoolbox_lookup("dmarc", domain, api_key)


def check_spf(domain: str, api_key: str) -> str:
    return _mxtoolbox_lookup("spf", domain, api_key)


# --- VirusTotal: IP / hash / URL / domain -----------------------------------

def check_ip_virustotal(ip: str, api_key: str) -> str:
    if not ip:
        return "N/A"
    _vt_limiter.acquire()
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": api_key}, timeout=20)
        if resp.status_code == 200:
            return _vt_verdict(resp.json()["data"]["attributes"]["last_analysis_stats"])
        if resp.status_code == 404:
            return "Not Found"
        if resp.status_code == 429:
            return "Rate Limited"
        return f"HTTP {resp.status_code}"
    except requests.RequestException as exc:
        return f"Error: {str(exc)[:60]}"


def check_hash_virustotal(sha256: str, api_key: str) -> str:
    """Returns 'verdict ||fam= family'."""
    if not sha256:
        return "N/A"
    _vt_limiter.acquire()
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": api_key}, timeout=20)
        if resp.status_code == 200:
            attrs   = resp.json()["data"]["attributes"]
            verdict = _vt_verdict(attrs["last_analysis_stats"])
            family  = ""
            ptc = attrs.get("popular_threat_classification", {})
            if ptc:
                label = ptc.get("suggested_threat_label", "")
                names = [n.get("value", "") for n in ptc.get("popular_threat_name", [])]
                family = label or ", ".join(n for n in names if n)
            return f"{verdict}{_FAMILY_SEP}{family}" if family else verdict
        if resp.status_code == 404:
            return "Not Found"
        if resp.status_code == 429:
            return "Rate Limited"
        return f"HTTP {resp.status_code}"
    except requests.RequestException as exc:
        return f"Error: {str(exc)[:60]}"


def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").rstrip("=")


def check_url_virustotal(url: str, api_key: str) -> str:
    if not url:
        return "N/A"
    _vt_limiter.acquire()
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{_vt_url_id(url)}",
            headers={"x-apikey": api_key}, timeout=20)
        if resp.status_code == 200:
            return _vt_verdict(resp.json()["data"]["attributes"]["last_analysis_stats"])
        if resp.status_code == 404:
            return "Not Found"
        if resp.status_code == 429:
            return "Rate Limited"
        return f"HTTP {resp.status_code}"
    except requests.RequestException as exc:
        return f"Error: {str(exc)[:60]}"


def check_domain_virustotal(domain: str, api_key: str) -> str:
    if not domain:
        return "N/A"
    _vt_limiter.acquire()
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}",
            headers={"x-apikey": api_key}, timeout=20)
        if resp.status_code == 200:
            return _vt_verdict(resp.json()["data"]["attributes"]["last_analysis_stats"])
        if resp.status_code == 404:
            return "Not Found"
        if resp.status_code == 429:
            return "Rate Limited"
        return f"HTTP {resp.status_code}"
    except requests.RequestException as exc:
        return f"Error: {str(exc)[:60]}"


# --- RDAP: domain age (no key) ----------------------------------------------

def get_domain_age(domain: str) -> str:
    """Returns 'N days' or 'Unknown'/'Error'."""
    if not domain:
        return "N/A"
    _rdap_limiter.acquire()
    try:
        resp = requests.get(f"https://rdap.org/domain/{domain}", timeout=15)
        if resp.status_code == 200:
            events = resp.json().get("events", [])
            reg = next((e["eventDate"] for e in events
                        if e.get("eventAction") == "registration"), None)
            if reg:
                created = datetime.fromisoformat(reg.replace("Z", "+00:00"))
                return f"{(datetime.now(timezone.utc) - created).days} days"
            return "Unknown"
        if resp.status_code == 404:
            return "Not Found"
        return f"HTTP {resp.status_code}"
    except (requests.RequestException, ValueError) as exc:
        return f"Error: {str(exc)[:60]}"


def domain_age_days(age_str: str) -> int:
    m = re.match(r"^(\d+) days$", age_str or "")
    return int(m.group(1)) if m else -1


# --- ip-api.com: geolocation (no key) ---------------------------------------

def geolocate_ip(ip: str) -> str:
    """Returns 'Country (CC) | ASN | ISP [RISK]' or a status string."""
    if not ip:
        return "N/A"
    _geo_limiter.acquire()
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}"
            "?fields=status,message,country,countryCode,isp,org,as",
            timeout=15)
        if resp.status_code == 200:
            d = resp.json()
            if d.get("status") != "success":
                return f"Lookup failed: {d.get('message', 'unknown')}"
            country = d.get("country", "?")
            cc      = d.get("countryCode", "?")
            asn     = d.get("as", "?")
            isp     = d.get("isp", "?")
            flags   = []
            if cc in HIGH_RISK_COUNTRIES:
                flags.append("HIGH-RISK-COUNTRY")
            blob = f"{isp} {d.get('org','')} {asn}".lower()
            if any(k in blob for k in HOSTING_KEYWORDS):
                flags.append("HOSTING/VPN")
            suffix = f" [{', '.join(flags)}]" if flags else ""
            return f"{country} ({cc}) | {asn} | {isp}{suffix}"
        return f"HTTP {resp.status_code}"
    except requests.RequestException as exc:
        return f"Error: {str(exc)[:60]}"


def geo_is_risky(geo_str: str) -> bool:
    return "HIGH-RISK-COUNTRY" in (geo_str or "") or "HOSTING/VPN" in (geo_str or "")


# --- File-type classification -----------------------------------------------

def classify_filetypes(filenames: list) -> str:
    if not filenames:
        return "None"
    worst = "Low"
    order = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
    seen  = []
    for fn in filenames:
        ext = fn.rsplit(".", 1)[-1].lower() if "." in fn else ""
        if ext in FILETYPE_CRITICAL:
            cat = "Critical"
        elif ext in FILETYPE_HIGH:
            cat = "High"
        elif ext in FILETYPE_LOW:
            cat = "Low"
        else:
            cat = "Medium"
        seen.append(f"{ext or 'noext'}:{cat}")
        if order[cat] > order[worst]:
            worst = cat
    return f"{worst} ({'; '.join(seen)})"


def filetype_is_risky(cls: str) -> bool:
    return cls.startswith("Critical") or cls.startswith("High")


# ---------------------------------------------------------------------------
# Concurrent artifact pre-fetch
# ---------------------------------------------------------------------------

def _prefetch(results: list, vt_key: str, mx_key: str) -> dict:
    domains, ips, hashes, urls = set(), set(), set(), set()
    for rec in results:
        p1 = next((s for s in rec.get("P1Senders", []) if s), None)
        p2 = next((s for s in rec.get("P2Senders", []) if s), None)
        d  = extract_domain(p1 or p2)
        if d:
            domains.add(d)
        for ip in rec.get("SenderIPs", []):
            if ip: ips.add(ip)
        for h in rec.get("SHA256Hashes", []):
            if h: hashes.add(h)
        for u in rec.get("URLs", []):
            if u: urls.add(u)

    caches = {
        "dmarc": {}, "spf": {}, "dom_age": {}, "dom_vt": {},
        "ip_vt": {}, "ip_geo": {}, "hash": {}, "url": {},
    }

    print(f"    Unique artifacts -> domains: {len(domains)}, IPs: {len(ips)}, "
          f"hashes: {len(hashes)}, URLs: {len(urls)}")
    vt_calls = len(ips) + len(hashes) + len(urls) + len(domains)
    if vt_calls > 12:
        est = (vt_calls / 4) * 60
        print(f"    VirusTotal-bound estimate: ~{int(est // 60)}m {int(est % 60)}s "
              f"(all sources run concurrently)")

    jobs = []  # (cache_dict, key, callable)
    for d in domains:
        jobs.append((caches["dmarc"],   d, lambda d=d: check_dmarc(d, mx_key)))
        jobs.append((caches["spf"],     d, lambda d=d: check_spf(d, mx_key)))
        jobs.append((caches["dom_age"], d, lambda d=d: get_domain_age(d)))
        jobs.append((caches["dom_vt"],  d, lambda d=d: check_domain_virustotal(d, vt_key)))
    for ip in ips:
        jobs.append((caches["ip_vt"],  ip, lambda ip=ip: check_ip_virustotal(ip, vt_key)))
        jobs.append((caches["ip_geo"], ip, lambda ip=ip: geolocate_ip(ip)))
    for h in hashes:
        jobs.append((caches["hash"], h, lambda h=h: check_hash_virustotal(h, vt_key)))
    for u in urls:
        jobs.append((caches["url"], u, lambda u=u: check_url_virustotal(u, vt_key)))

    if not jobs:
        return caches

    with ThreadPoolExecutor(max_workers=12) as pool:
        fut_map = {pool.submit(fn): (cache, key) for cache, key, fn in jobs}
        done = 0
        for fut in as_completed(fut_map):
            cache, key = fut_map[fut]
            try:
                cache[key] = fut.result()
            except Exception as exc:
                cache[key] = f"Error: {str(exc)[:60]}"
            done += 1
            print(f"\r    Enriched {done}/{len(fut_map)} artifacts", end="", flush=True)
    print()
    return caches


# ---------------------------------------------------------------------------
# Scoring / triage
# ---------------------------------------------------------------------------

def severity_from_score(score: int) -> str:
    if score >= SEV_CRITICAL:
        return "Critical"
    if score >= SEV_HIGH:
        return "High"
    if score >= SEV_MEDIUM:
        return "Medium"
    return "Low"


def recommended_action(sev: str) -> str:
    return {
        "Critical": "Block & Purge",
        "High":     "Investigate",
        "Medium":   "Monitor",
        "Low":      "Close - Benign",
    }[sev]


def normalize_subject(subject: str) -> str:
    s = (subject or "").lower()
    s = re.sub(r"\d+", "#", s)
    s = re.sub(r"[^\w\s]", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s or "(empty)"


# ---------------------------------------------------------------------------
# Row assembly
# ---------------------------------------------------------------------------

def arr_str(value) -> str:
    if isinstance(value, list):
        return "; ".join(str(v) for v in value if v)
    return str(value) if value else ""


def build_rows(results: list, caches: dict) -> list:
    rows = []
    for rec in results:
        p1     = next((s for s in rec.get("P1Senders", []) if s), None)
        p2     = next((s for s in rec.get("P2Senders", []) if s), None)
        domain = extract_domain(p1 or p2)

        ips    = [ip for ip in rec.get("SenderIPs", []) if ip]
        hashes = [h  for h  in rec.get("SHA256Hashes", []) if h]
        urls   = [u  for u  in rec.get("URLs", []) if u]
        atts   = [a  for a  in rec.get("AttachmentNames", []) if a]
        reps   = [r  for r  in rec.get("ReportedUsers", []) if r]

        dmarc   = caches["dmarc"].get(domain, "N/A")
        spf     = caches["spf"].get(domain, "N/A")
        dom_age = caches["dom_age"].get(domain, "N/A")
        dom_vt  = caches["dom_vt"].get(domain, "N/A")

        ip_parts, ip_geo_parts, ip_malicious = [], [], False
        for ip in ips:
            v = caches["ip_vt"].get(ip, "N/A")
            g = caches["ip_geo"].get(ip, "N/A")
            ip_parts.append(f"{ip}: {v}")
            ip_geo_parts.append(f"{ip}: {g}")
            ip_malicious = ip_malicious or is_malicious(v) or geo_is_risky(g)

        hash_parts, family_parts, hash_malicious = [], [], False
        for h in hashes:
            raw = caches["hash"].get(h, "N/A")
            verdict, _, family = raw.partition(_FAMILY_SEP)
            hash_parts.append(f"{h[:16]}...: {verdict}")
            if family:
                family_parts.append(family)
            hash_malicious = hash_malicious or is_malicious(verdict)

        url_parts, url_malicious = [], False
        for u in urls:
            v = caches["url"].get(u, "N/A")
            short = (u[:100] + "...") if len(u) > 100 else u
            url_parts.append(f"{short}: {v}")
            url_malicious = url_malicious or is_malicious(v)

        filetype_cls = classify_filetypes(atts)
        is_campaign  = rec.get("IsCampaign", "No") == "Yes"
        dom_malicious = is_malicious(dom_vt)
        age_days     = domain_age_days(dom_age)
        new_domain   = 0 <= age_days < NEW_DOMAIN_DAYS
        count_users  = rec.get("CountUsers", 0)

        # --- weighted severity score ---
        score  = 0
        score += SCORE_DMARC_FAIL     if dmarc == "FAIL" else 0
        score += SCORE_SPF_FAIL       if spf   == "FAIL" else 0
        score += SCORE_MALICIOUS_IP   if ip_malicious   else 0
        score += SCORE_MALICIOUS_HASH if hash_malicious else 0
        score += SCORE_MALICIOUS_URL  if url_malicious  else 0
        score += SCORE_MALICIOUS_DOM  if dom_malicious  else 0
        score += SCORE_CAMPAIGN       if is_campaign    else 0
        score += SCORE_NEW_DOMAIN     if new_domain     else 0
        score += SCORE_RISKY_FILETYPE if filetype_is_risky(filetype_cls) else 0
        score += SCORE_PER_REPORTER * count_users

        severity = severity_from_score(score)

        # reporter spread (distinct reporter domains as site proxy)
        rep_domains = {extract_domain(r) for r in reps if extract_domain(r)}
        reporter_spread = len(rep_domains)

        rows.append({
            "Severity":          severity,
            "Score":             score,
            "Recommended_Action": recommended_action(severity),
            "Triage_Status":     "Pending",
            "NetworkMessageId":  rec.get("NormalizedNetworkMessageId", ""),
            "Subject":           rec.get("Subject", ""),
            "Sender":            rec.get("Sender", ""),
            "Sender_Domain":     domain or "",
            "FirstSeen":         rec.get("FirstSeen", ""),
            "LastSeen":          rec.get("LastSeen", ""),
            "CountUsers":        count_users,
            "Reporter_Spread":   reporter_spread,
            "ReportedUsers":     arr_str(reps),
            "P1Senders":         arr_str(rec.get("P1Senders", [])),
            "P2Senders":         arr_str(rec.get("P2Senders", [])),
            "Senders":           arr_str(rec.get("Senders", [])),
            "SenderIPs":         arr_str(ips),
            "Subjects":          arr_str(rec.get("Subjects", [])),
            "URLs":              arr_str(urls),
            "AttachmentNames":   arr_str(atts),
            "SHA256Hashes":      arr_str(hashes),
            "NetworkMessageIDs": arr_str(rec.get("NetworkMessageIDs", [])),
            "TotalSenders":      rec.get("TotalSenders", 0),
            "TotalSubjects":     rec.get("TotalSubjects", 0),
            "IsCampaign":        rec.get("IsCampaign", "No"),
            "CampaignIds":       arr_str(rec.get("CampaignIds", [])),
            "CampaignNames":     arr_str(rec.get("CampaignNames", [])),
            "CampaignTypes":     arr_str(rec.get("CampaignTypes", [])),
            "DMARC_Check":       dmarc,
            "SPF_Check":         spf,
            "Domain_Age":        dom_age + (" [NEW <30d]" if new_domain else ""),
            "Domain_Reputation": dom_vt,
            "IP_Reputation":     "; ".join(ip_parts)     if ip_parts     else "N/A",
            "IP_Geolocation":    "; ".join(ip_geo_parts) if ip_geo_parts else "N/A",
            "Hash_Reputation":   "; ".join(hash_parts)   if hash_parts   else "N/A",
            "Malware_Family":    "; ".join(family_parts) if family_parts else "N/A",
            "URL_Reputation":    "; ".join(url_parts)    if url_parts    else "N/A",
            "FileType_Risk":     filetype_cls,
            # internal (used for block plan / dedupe, dropped in some views)
            "_ip_malicious":     ip_malicious,
            "_hash_malicious":   hash_malicious,
            "_url_malicious":    url_malicious,
            "_dom_malicious":    dom_malicious,
            "_ips":              ips,
            "_hashes":           hashes,
            "_urls":             urls,
        })

    _add_pattern_flags(rows)
    return rows


def _add_pattern_flags(rows: list):
    sender_counts = collections.Counter(r["Sender"] for r in rows if r["Sender"])
    ip_counts     = collections.Counter(
        ip for r in rows for ip in r["_ips"])
    subj_clusters = collections.defaultdict(list)
    for idx, r in enumerate(rows):
        subj_clusters[normalize_subject(r["Subject"])].append(idx)

    cluster_ids = {}
    for cid, (norm, idxs) in enumerate(subj_clusters.items(), 1):
        for i in idxs:
            cluster_ids[i] = (cid, len(idxs))

    for idx, r in enumerate(rows):
        r["Is_Repeat_Sender"] = "Yes" if sender_counts[r["Sender"]] > 1 else "No"
        r["Is_Repeat_IP"]     = "Yes" if any(ip_counts[ip] > 1 for ip in r["_ips"]) else "No"
        cid, size = cluster_ids[idx]
        r["Subject_Cluster"]  = cid
        r["Cluster_Size"]     = size
        r["Multi_Site_Report"] = "Yes" if r["Reporter_Spread"] > 1 else "No"


# ---------------------------------------------------------------------------
# Excel export
# ---------------------------------------------------------------------------

_FILL_CRIT   = PatternFill("solid", fgColor="C00000")
_FILL_HIGH   = PatternFill("solid", fgColor="FF8C00")
_FILL_MED    = PatternFill("solid", fgColor="FFD966")
_FILL_LOW    = PatternFill("solid", fgColor="A9D08E")
_FILL_BADRED = PatternFill("solid", fgColor="FFC7CE")
_FILL_ORANGE = PatternFill("solid", fgColor="FFEB9C")
_FILL_HEADER = PatternFill("solid", fgColor="1F4E78")

_SEV_FILL = {"Critical": _FILL_CRIT, "High": _FILL_HIGH,
             "Medium": _FILL_MED, "Low": _FILL_LOW}

# Columns that are internal only
_INTERNAL_COLS = {"_ip_malicious", "_hash_malicious", "_url_malicious",
                  "_dom_malicious", "_ips", "_hashes", "_urls"}


def _column_order(df_cols):
    preferred = [
        "Severity", "Score", "Recommended_Action", "Triage_Status",
        "NetworkMessageId", "Subject", "Sender", "Sender_Domain",
        "FirstSeen", "LastSeen", "CountUsers", "Reporter_Spread",
        "Multi_Site_Report", "Is_Repeat_Sender", "Is_Repeat_IP",
        "Subject_Cluster", "Cluster_Size",
        "DMARC_Check", "SPF_Check", "Domain_Age", "Domain_Reputation",
        "IP_Reputation", "IP_Geolocation", "Hash_Reputation",
        "Malware_Family", "URL_Reputation", "FileType_Risk",
        "IsCampaign", "CampaignIds", "CampaignNames", "CampaignTypes",
        "ReportedUsers", "P1Senders", "P2Senders", "Senders",
        "SenderIPs", "Subjects", "URLs", "AttachmentNames", "SHA256Hashes",
        "NetworkMessageIDs", "TotalSenders", "TotalSubjects",
    ]
    ordered = [c for c in preferred if c in df_cols]
    ordered += [c for c in df_cols if c not in ordered and c not in _INTERNAL_COLS]
    return ordered


def save_excel(rows: list, output_dir: str) -> str:
    ts      = datetime.now().strftime("%Y%m%d_%H%M%S")
    outpath = os.path.join(output_dir, f"user_reported_emails_{ts}.xlsx")

    clean = [{k: v for k, v in r.items() if k not in _INTERNAL_COLS} for r in rows]
    df = pd.DataFrame(clean)
    df = df[_column_order(df.columns)]

    with pd.ExcelWriter(outpath, engine="openpyxl") as writer:
        df.to_excel(writer, index=False, sheet_name="Reported Emails")
        ws = writer.sheets["Reported Emails"]
        _format_main_sheet(ws, df, rows)
        _write_summary_sheet(writer, rows)
        _write_soc_action_sheet(writer, df)

    return outpath


def _col_index(df, name):
    return list(df.columns).index(name) + 1 if name in df.columns else None


def _format_main_sheet(ws, df, rows):
    ws.freeze_panes = "A2"

    # header styling
    for c in range(1, len(df.columns) + 1):
        cell = ws.cell(row=1, column=c)
        cell.fill = _FILL_HEADER
        cell.font = Font(bold=True, color="FFFFFF")
        cell.alignment = Alignment(vertical="center")

    # column widths
    for i, col in enumerate(df.columns, 1):
        width = max(df[col].astype(str).map(len).max(), len(col)) + 2
        ws.column_dimensions[get_column_letter(i)].width = min(width, 70)

    sev_c   = _col_index(df, "Severity")
    dmarc_c = _col_index(df, "DMARC_Check")
    spf_c   = _col_index(df, "SPF_Check")
    ipr_c   = _col_index(df, "IP_Reputation")
    hr_c    = _col_index(df, "Hash_Reputation")
    ur_c    = _col_index(df, "URL_Reputation")
    dr_c    = _col_index(df, "Domain_Reputation")
    hashes_c = _col_index(df, "SHA256Hashes")
    ips_c    = _col_index(df, "SenderIPs")
    urls_c   = _col_index(df, "URLs")

    for r_idx in range(2, len(df) + 2):
        row = rows[r_idx - 2]

        if sev_c:
            cell = ws.cell(row=r_idx, column=sev_c)
            cell.fill = _SEV_FILL.get(row["Severity"], _FILL_LOW)
            cell.font = Font(bold=True,
                             color="FFFFFF" if row["Severity"] in ("Critical", "High") else "000000")

        for c in (dmarc_c, spf_c):
            if c:
                cell = ws.cell(row=r_idx, column=c)
                if cell.value == "FAIL":
                    cell.fill = _FILL_BADRED
                    cell.font = Font(bold=True, color="9C0006")

        for c in (ipr_c, hr_c, ur_c, dr_c):
            if c:
                cell = ws.cell(row=r_idx, column=c)
                val = str(cell.value)
                if "Malicious" in val:
                    cell.fill = _FILL_BADRED
                    cell.font = Font(bold=True, color="9C0006")
                elif "Suspicious" in val:
                    cell.fill = _FILL_ORANGE

        # clickable VirusTotal hyperlink for first artifact of each kind
        if hashes_c and row["_hashes"]:
            _hyperlink(ws.cell(row=r_idx, column=hashes_c),
                       f"https://www.virustotal.com/gui/file/{row['_hashes'][0]}")
        if ips_c and row["_ips"]:
            _hyperlink(ws.cell(row=r_idx, column=ips_c),
                       f"https://www.virustotal.com/gui/ip-address/{row['_ips'][0]}")
        if urls_c and row["_urls"]:
            _hyperlink(ws.cell(row=r_idx, column=urls_c),
                       f"https://www.virustotal.com/gui/url/{_vt_url_id(row['_urls'][0])}")


def _hyperlink(cell, url):
    cell.hyperlink = url
    cell.font = Font(color="0563C1", underline="single")


def _write_summary_sheet(writer, rows):
    ws = writer.book.create_sheet("Summary", 0)

    sev_counts = collections.Counter(r["Severity"] for r in rows)
    campaigns  = sum(1 for r in rows if r["IsCampaign"] == "Yes")
    sender_ct  = collections.Counter(r["Sender"] for r in rows if r["Sender"])
    mal_ips    = collections.Counter(
        ip for r in rows if r["_ip_malicious"] for ip in r["_ips"])
    repeat_snd = sum(1 for r in rows if r.get("Is_Repeat_Sender") == "Yes")

    def _hdr(cell, text):
        cell.value = text
        cell.font = Font(bold=True, size=12, color="FFFFFF")
        cell.fill = _FILL_HEADER

    r = 1
    _hdr(ws.cell(row=r, column=1), "SOC Triage Summary")
    ws.cell(row=r, column=2).value = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    r += 2

    ws.cell(row=r, column=1).value = "Total reported emails"
    ws.cell(row=r, column=2).value = len(rows)
    r += 1
    ws.cell(row=r, column=1).value = "Campaign-linked emails"
    ws.cell(row=r, column=2).value = campaigns
    r += 1
    ws.cell(row=r, column=1).value = "Repeat senders"
    ws.cell(row=r, column=2).value = repeat_snd
    r += 2

    ws.cell(row=r, column=1).value = "Severity Breakdown"
    ws.cell(row=r, column=1).font = Font(bold=True)
    r += 1
    for sev in ("Critical", "High", "Medium", "Low"):
        c1 = ws.cell(row=r, column=1); c1.value = sev
        c1.fill = _SEV_FILL[sev]
        c1.font = Font(bold=True,
                       color="FFFFFF" if sev in ("Critical", "High") else "000000")
        ws.cell(row=r, column=2).value = sev_counts.get(sev, 0)
        r += 1
    r += 1

    ws.cell(row=r, column=1).value = "Top Senders"
    ws.cell(row=r, column=1).font = Font(bold=True)
    r += 1
    for sender, cnt in sender_ct.most_common(10):
        ws.cell(row=r, column=1).value = sender
        ws.cell(row=r, column=2).value = cnt
        r += 1
    r += 1

    ws.cell(row=r, column=1).value = "Top Malicious IPs"
    ws.cell(row=r, column=1).font = Font(bold=True)
    r += 1
    if mal_ips:
        for ip, cnt in mal_ips.most_common(10):
            ws.cell(row=r, column=1).value = ip
            ws.cell(row=r, column=2).value = cnt
            r += 1
    else:
        ws.cell(row=r, column=1).value = "None detected"
        r += 1

    ws.column_dimensions["A"].width = 45
    ws.column_dimensions["B"].width = 24


def _write_soc_action_sheet(writer, df):
    df.to_excel(writer, index=False, sheet_name="SOC Action View")
    ws = writer.sheets["SOC Action View"]
    ws.freeze_panes = "A2"

    for c in range(1, len(df.columns) + 1):
        cell = ws.cell(row=1, column=c)
        cell.fill = _FILL_HEADER
        cell.font = Font(bold=True, color="FFFFFF")
        cell.alignment = Alignment(vertical="center")

    for i, col in enumerate(df.columns, 1):
        width = max(df[col].astype(str).map(len).max(), len(col)) + 2
        ws.column_dimensions[get_column_letter(i)].width = min(width, 70)

    sev_col = _col_index(df, "Severity")
    if sev_col:
        for r_idx in range(2, len(df) + 2):
            sev = str(ws.cell(row=r_idx, column=sev_col).value or "")
            if sev in ("Critical", "High"):
                fill = _FILL_BADRED
            elif sev == "Medium":
                fill = _FILL_ORANGE
            else:
                fill = _FILL_MED
            for c in range(1, len(df.columns) + 1):
                ws.cell(row=r_idx, column=c).fill = fill


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    args       = parse_args()
    script_dir = os.path.dirname(os.path.abspath(__file__))
    output_dir = args.output_dir if args.output_dir else script_dir
    os.makedirs(output_dir, exist_ok=True)

    print(f"[*] Lookback window : {args.hours} hours  |  Campaigns: always 30 days")
    print("[*] Authenticating with Microsoft XDR ...")
    token = get_access_token(args.tenant_id, args.client_id, args.client_secret)
    print("[+] Token obtained")

    print("[*] Running XDR advanced hunting query ...")
    results = run_kql_query(token, build_query(args.hours))
    print(f"[+] {len(results)} records returned")

    if not results:
        print("[!] No results - nothing to export.")
        sys.exit(0)

    print(f"[*] Enriching {len(results)} records (all sources run concurrently) ...")
    caches = _prefetch(results, args.virustotal_key, args.mxtoolbox_key)
    rows   = build_rows(results, caches)

    xlsx = save_excel(rows, output_dir)
    print(f"[+] Excel saved -> {xlsx}")
    print("[+] Workbook includes 3 sheets: Summary, Reported Emails, SOC Action View")

    sev_counts = collections.Counter(r["Severity"] for r in rows)
    print(f"[*] Severity: "
          f"Critical={sev_counts.get('Critical', 0)}, "
          f"High={sev_counts.get('High', 0)}, "
          f"Medium={sev_counts.get('Medium', 0)}, "
          f"Low={sev_counts.get('Low', 0)}")


if __name__ == "__main__":
    main()

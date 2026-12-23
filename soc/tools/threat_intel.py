from __future__ import annotations

import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request

_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")


def detect_indicator_type(indicator: str) -> str:
    """Classify an indicator as 'ip', 'file', or 'domain'."""
    cleaned = indicator.strip()
    try:
        ipaddress.ip_address(cleaned)
        return "ip"
    except ValueError:
        pass
    if _HEX_HASH_RE.match(cleaned):
        return "file"
    return "domain"


def query_virustotal_v3(indicator: str, api_key: str, timeout: int = 15) -> str:
    """Query the live VirusTotal API v3 for an IP, file hash, or domain."""
    cleaned = indicator.strip()
    kind = detect_indicator_type(cleaned)
    endpoint_map = {
        "ip": f"ip_addresses/{urllib.parse.quote(cleaned)}",
        "file": f"files/{urllib.parse.quote(cleaned)}",
        "domain": f"domains/{urllib.parse.quote(cleaned)}",
    }
    url = f"https://www.virustotal.com/api/v3/{endpoint_map[kind]}"
    req = urllib.request.Request(
        url,
        headers={
            "x-apikey": api_key,
            "Accept": "application/json",
            "User-Agent": "agenticSOC/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return f"VirusTotal API error (HTTP {exc.code}) for {cleaned}."
    except urllib.error.URLError as exc:
        return f"VirusTotal network error for {cleaned}: {exc.reason}"

    attrs = payload.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)
    reputation = attrs.get("reputation", 0)

    verdict = "Malicious" if malicious > 0 else ("Suspicious" if suspicious > 0 else "Clean")
    return (
        f"[VirusTotal Live] Indicator: {cleaned} ({kind}) | Verdict: {verdict} | "
        f"Stats: {malicious} malicious, {suspicious} suspicious, {harmless} harmless, "
        f"{undetected} undetected | Reputation: {reputation}"
    )


def query_abuseipdb(ip: str, api_key: str, max_age_days: int = 90, timeout: int = 15) -> str:
    """Query the live AbuseIPDB API v2 for an IP address."""
    cleaned = ip.strip()
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        return f"AbuseIPDB error: '{cleaned}' is not a valid IP address."

    params = urllib.parse.urlencode({"ipAddress": cleaned, "maxAgeInDays": max_age_days})
    url = f"https://api.abuseipdb.com/api/v2/check?{params}"
    req = urllib.request.Request(
        url,
        headers={
            "Key": api_key,
            "Accept": "application/json",
            "User-Agent": "agenticSOC/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return f"AbuseIPDB API error (HTTP {exc.code}) for {cleaned}."
    except urllib.error.URLError as exc:
        return f"AbuseIPDB network error for {cleaned}: {exc.reason}"

    data = payload.get("data", {})
    score = data.get("abuseConfidenceScore", 0)
    reports = data.get("totalReports", 0)
    country = data.get("countryCode") or "Unknown"
    isp = data.get("isp") or "Unknown"
    return (
        f"[AbuseIPDB Live] IP: {cleaned} | Abuse Confidence: {score}% | "
        f"Total Reports ({max_age_days}d): {reports} | Country: {country} | ISP: {isp}"
    )

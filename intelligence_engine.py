
import os
import json
import time
import requests
import pandas as pd
import ipaddress

from pathlib import Path
from dotenv import load_dotenv
from datetime import datetime, timezone
from urllib.parse import quote

load_dotenv(
    Path(__file__).resolve().parent / ".env",
    override=True
)


def check_abuseipdb(ip):

    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()

    if not api_key:
        return None, "API key not configured"

    try:
        if not ipaddress.ip_address(ip).is_global:
            return None, "Non-public IP skipped"

        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={
                "Key": api_key,
                "Accept": "application/json"
            },
            params={
                "ipAddress": ip,
                "maxAgeInDays": 90
            },
            timeout=15
        )

        if response.status_code == 200:
            data = response.json()["data"]

            return (
                data.get("abuseConfidenceScore"),
                "Checked"
            )

        return None, f"API error: {response.status_code}"

    except (requests.RequestException, ValueError, KeyError):
        return None, "Lookup failed"


def check_otx(indicator, indicator_type):

    api_key = os.getenv("OTX_API_KEY", "").strip()

    if not api_key:
        return None, "API key not configured"

    mapping = {
        "IP": "IPv4",
        "Domain": "domain",
        "URL": "url",
        "MD5": "file",
        "SHA1": "file",
        "SHA256": "file"
    }

    category = mapping.get(indicator_type)

    if not category:
        return None, "Unsupported indicator"

    try:
        if indicator_type == "IP":
            address = ipaddress.ip_address(indicator)

            if not address.is_global:
                return None, "Non-public IP skipped"

            category = "IPv4" if address.version == 4 else "IPv6"

        encoded = quote(indicator, safe="")

        url = (
            "https://otx.alienvault.com/api/v1/indicators/"
            f"{category}/{encoded}/general"
        )

        response = requests.get(
            url,
            headers={
                "X-OTX-API-KEY": api_key
            },
            timeout=15
        )

        if response.status_code == 200:

            data = response.json()

            count = data.get(
                "pulse_info", {}
            ).get("count")

            if count is None:
                return None, "Pulse count unavailable"

            status = (
                "Intelligence matches found"
                if count > 0
                else "No pulses found"
            )

            return count, status

        return None, f"API error: {response.status_code}"

    except (requests.RequestException, ValueError, KeyError):
        return None, "Lookup failed"


def run_intelligence(
    indicators,
    use_otx=True,
    use_abuseipdb=True,
    limit=10,
    progress_callback=None
):

    columns = [
        "Indicator",
        "Type",
        "Provider",
        "Metric",
        "Result",
        "Status",
        "Last_Checked"
    ]

    results = []

    if indicators.empty:
        return pd.DataFrame(columns=columns)

    unique = indicators.drop_duplicates(
        subset=["Type", "Indicator"]
    ).head(limit)

    total = len(unique)

    def add_result(
        indicator,
        indicator_type,
        provider,
        metric,
        value,
        status
    ):

        results.append({
            "Indicator": indicator,
            "Type": indicator_type,
            "Provider": provider,
            "Metric": metric,
            "Result": value,
            "Status": status,
            "Last_Checked": datetime.now(
                timezone.utc
            ).strftime("%Y-%m-%d %H:%M:%S UTC")
        })

    for index, (_, row) in enumerate(unique.iterrows()):

        indicator = str(row["Indicator"])
        indicator_type = str(row["Type"])

        if use_otx:

            count, status = check_otx(
                indicator,
                indicator_type
            )

            add_result(
                indicator,
                indicator_type,
                "AlienVault OTX",
                "Pulse Count",
                count,
                status
            )

        if use_abuseipdb and indicator_type == "IP":

            score, status = check_abuseipdb(indicator)

            add_result(
                indicator,
                indicator_type,
                "AbuseIPDB",
                "Abuse Confidence Score",
                score,
                status
            )

        if progress_callback and total:
            progress_callback((index + 1) / total)

    return pd.DataFrame(
        results,
        columns=columns
    )

    CACHE_FILE = Path(__file__).resolve().parent / "threat_intelligence_cache.json"
CACHE_TTL = 86400
CACHE_FILE = Path(__file__).resolve().parent / "threat_intelligence_cache.json"
CACHE_TTL = 86400

def cached_lookup(provider, indicator, indicator_type, lookup):

    try:
        cache = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
        if not isinstance(cache, dict):
            cache = {}
    except (OSError, ValueError):
        cache = {}

    key = f"{provider}:{indicator_type}:{indicator}"
    entry = cache.get(key)

    if isinstance(entry, dict):
        if time.time() - entry.get("timestamp", 0) < CACHE_TTL:
            return entry["value"], entry["status"] + " (Cached)"

    value, status = lookup()

    if value is not None:
        cache[key] = {
            "value": value,
            "status": status,
            "timestamp": time.time()
        }

        try:
            CACHE_FILE.write_text(
                json.dumps(cache, indent=4),
                encoding="utf-8"
            )
        except OSError:
            pass

    return value, status


original_check_otx = check_otx
original_check_abuseipdb = check_abuseipdb


def check_otx(indicator, indicator_type):
    return cached_lookup(
        "OTX", indicator, indicator_type,
        lambda: original_check_otx(indicator, indicator_type)
    )


def check_abuseipdb(ip):
    return cached_lookup(
        "AbuseIPDB", ip, "IP",
        lambda: original_check_abuseipdb(ip)
    )
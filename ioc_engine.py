
import re
import ipaddress
import pandas as pd
from urllib.parse import urlparse


def extract_iocs(logs):

    indicators = []

    for _, row in logs.fillna("").iterrows():

        text = " ".join(str(value) for value in row.values)
        found = set()

        # IPv4 addresses
        ips = re.findall(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            text
        )

        for ip in ips:
            try:
                address = ipaddress.IPv4Address(ip)
                found.add(("IP", str(address)))
            except ValueError:
                continue

        # File hashes
        patterns = {
            "MD5": r"\b[a-fA-F0-9]{32}\b",
            "SHA1": r"\b[a-fA-F0-9]{40}\b",
            "SHA256": r"\b[a-fA-F0-9]{64}\b"
        }

        for hash_type, pattern in patterns.items():

            for value in re.findall(pattern, text):
                found.add((hash_type, value.lower()))

        # URLs
        urls = re.findall(
            r'https?://[^\s<>"\'|]+',
            text,
            flags=re.IGNORECASE
        )

        for url in urls:

            url = url.rstrip(".,;)]")

            try:
                domain = urlparse(url).hostname

                if domain:
                    found.add(("URL", url))

                    try:
                        ipaddress.ip_address(domain)
                    except ValueError:
                        found.add(("Domain", domain.lower()))

            except ValueError:
                continue

        # Explicit domain fields
        domains = re.findall(
            r"(?:DomainName|QueryName|Hostname|Domain)"
            r"\s*=\s*"
            r"((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63})\b",
            text,
            flags=re.IGNORECASE
        )

        for domain in domains:
            found.add(("Domain", domain.lower()))

        # Store extracted indicators
        for indicator_type, indicator in sorted(found):

            scope = "Not applicable"

            if indicator_type == "IP":

                address = ipaddress.ip_address(indicator)

                scope = (
                    "Public" if address.is_global
                    else "Non-public"
                )

            indicators.append({
                "Type": indicator_type,
                "Indicator": indicator,
                "Scope": scope,
                "Event_ID": row.get("Event_ID", ""),
                "Timestamp": row.get("Timestamp", ""),
                "Source_File": row.get("Source_File", ""),
                "Status": "Not checked"
            })

    columns = [
        "Type",
        "Indicator",
        "Scope",
        "Event_ID",
        "Timestamp",
        "Source_File",
        "Status"
    ]

    return pd.DataFrame(
        indicators,
        columns=columns
    ).drop_duplicates().reset_index(drop=True)


def ioc_summary(indicators):

    types = [
        "IP", "Domain", "URL",
        "MD5", "SHA1", "SHA256"
    ]

    return {
        indicator_type: int(
            indicators.loc[
                indicators["Type"] == indicator_type,
                "Indicator"
            ].nunique()
        )
        for indicator_type in types
    }

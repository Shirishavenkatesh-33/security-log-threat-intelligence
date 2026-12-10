
import io
import os
import json
import tempfile
import pandas as pd
import xml.etree.ElementTree as ET
from pathlib import Path


def parse_windows_event(root):
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

    time_node = root.find(".//e:System/e:TimeCreated", ns)
    provider = root.find(".//e:System/e:Provider", ns)

    details = [
        f"{node.get('Name', '')}={node.text or ''}"
        for node in root.findall(".//e:EventData/e:Data", ns)
    ]

    return {
        "Event_ID": root.findtext(
            ".//e:System/e:EventID", default="", namespaces=ns
        ),
        "Timestamp": time_node.get("SystemTime", "")
        if time_node is not None else "",
        "Computer": root.findtext(
            ".//e:System/e:Computer", default="", namespaces=ns
        ),
        "Provider": provider.get("Name", "")
        if provider is not None else "",
        "Event_Details": " | ".join(details)
    }


def parse_evtx(data):
    from Evtx.Evtx import Evtx

    rows = []

    with tempfile.NamedTemporaryFile(
        suffix=".evtx", delete=False
    ) as temp:
        temp.write(data)
        path = temp.name

    try:
        with Evtx(path) as log:
            for record in log.records():
                rows.append(
                    parse_windows_event(
                        ET.fromstring(record.xml())
                    )
                )
    finally:
        os.remove(path)

    return pd.DataFrame(rows)


def parse_csv(data):
    return pd.read_csv(io.BytesIO(data), dtype=str)


def parse_json(data):
    records = json.loads(data.decode("utf-8-sig"))

    if isinstance(records, dict):
        for key in ["events", "logs", "records"]:
            if isinstance(records.get(key), list):
                records = records[key]
                break
        else:
            records = [records]

    return pd.json_normalize(records)


def parse_jsonl(data):
    return pd.read_json(io.BytesIO(data), lines=True)


def parse_xml(data):
    root = ET.fromstring(data)
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

    events = root.findall(".//e:Event", ns)

    if root.tag.endswith("}Event"):
        events = [root]

    if events:
        return pd.DataFrame(
            [parse_windows_event(event) for event in events]
        )

    return pd.read_xml(io.BytesIO(data))


def parse_text(data):
    text = data.decode("utf-8-sig", errors="replace")

    return pd.DataFrame({
        "Event_Details": [
            line for line in text.splitlines()
            if line.strip()
        ]
    })


def normalize_logs(df):
    df = df.copy()

    aliases = {
        "Event_ID": ["event_id", "eventid", "event.code"],
        "Timestamp": ["timestamp", "time", "@timestamp", "datetime"],
        "Computer": ["computer", "hostname", "host"],
        "Provider": ["provider", "source", "service"],
        "Event_Details": ["message", "event_details", "details", "log"],
        "Username": ["username", "user", "account"],
        "Source_IP": ["source_ip", "src_ip", "ipaddress", "client_ip"]
    }

    lookup = {str(col).lower(): col for col in df.columns}

    for target, options in aliases.items():
        if target not in df.columns:
            for option in options:
                if option.lower() in lookup:
                    df[target] = df[lookup[option.lower()]]
                    break
            else:
                df[target] = ""

    return df.fillna("")


PARSERS = {
    ".evtx": parse_evtx,
    ".csv": parse_csv,
    ".json": parse_json,
    ".jsonl": parse_jsonl,
    ".xml": parse_xml,
    ".log": parse_text,
    ".txt": parse_text
}


def parse_uploaded_file(uploaded_file):
    extension = Path(uploaded_file.name).suffix.lower()

    if extension not in PARSERS:
        raise ValueError("Unsupported log file format")

    data = uploaded_file.getvalue()

    df = PARSERS[extension](data)
    df = normalize_logs(df)

    df["Source_File"] = uploaded_file.name
    df["Log_Format"] = extension.upper().strip(".")

    return df

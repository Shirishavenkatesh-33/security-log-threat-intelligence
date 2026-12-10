

import csv
import os

INPUT_FILE = "logs/extracted_logs.csv"
OUTPUT_FILE = "logs/threat_alerts.csv"


def parse_details(details):
    result = {}

    for item in details.split(" | "):
        if "=" in item:
            key, value = item.split("=", 1)
            result[key.strip()] = value.strip()

    return result


def detect_threats():

    if not os.path.exists(INPUT_FILE):
        print("ERROR: Extracted logs not found!")
        return

    alerts = []

    with open(INPUT_FILE, "r", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        for row in reader:

            event_id = row.get("Event_ID", "").strip()
            details = parse_details(
                row.get("Event_Details", "")
            )

            image = details.get("Image", "").lower()
            command = details.get("CommandLine", "").lower()
            target = details.get("TargetObject", "").lower()
            loaded = details.get("ImageLoaded", "").lower()
            signed = details.get("Signed", "").lower()
            module = details.get("Details", "").lower()

            threat = None
            severity = None
            reason = None

            
            if event_id == "1" and (
                "pocacct.exe" in image
                or "payload.dll" in command
            ):
                threat = "Suspicious PrivEsc Test Process"
                severity = "High"
                reason = "pocacct.exe launched with payload.dll"

            
            elif event_id == "13" and (
                "cve-2020-1030" in target
                and "spoolsv.exe" in image
            ):
                threat = "Suspicious Print Spooler Registry Change"
                severity = "High"
                reason = "Print Spooler modified CVE-2020-1030 registry entry"

            
            elif event_id == "7" and (
                "payload.dll" in loaded
                and "spoolsv.exe" in image
                and signed == "false"
            ):
                threat = "Unsigned DLL Loaded by Print Spooler"
                severity = "Critical"
                reason = "spoolsv.exe loaded unsigned payload.dll"

            elif event_id == "13" and (
                "copyfiles\\payload\\module" in target
                and "payload.dll" in module
            ):
                threat = "Suspicious Payload Module Registration"
                severity = "High"
                reason = "Payload DLL registered in Print Spooler configuration"

            if threat:
                alerts.append({
                    "Event_ID": event_id,
                    "Timestamp": row.get("Timestamp", ""),
                    "Computer": row.get("Computer", ""),
                    "Threat": threat,
                    "Severity": severity,
                    "Reason": reason
                })

    fields = [
        "Event_ID",
        "Timestamp",
        "Computer",
        "Threat",
        "Severity",
        "Reason"
    ]

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(alerts)

    print("\n===== CYBER THREAT DETECTION REPORT =====")
    print("Total threats detected:", len(alerts))

    for alert in alerts:
        print("\nThreat:", alert["Threat"])
        print("Severity:", alert["Severity"])
        print("Reason:", alert["Reason"])

    print("\nReport saved:", OUTPUT_FILE)


if __name__ == "__main__":
    detect_threats()

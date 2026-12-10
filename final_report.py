
import csv
import os

FILES = [
    "logs/threat_alerts.csv",
    "logs/otx_results.csv",
    "logs/abuseipdb_results.csv"
]

OUTPUT = "logs/final_threat_report.csv"

with open(OUTPUT, "w", newline="", encoding="utf-8") as out:
    writer = csv.writer(out)
    writer.writerow(["Source", "Type", "Indicator", "Result", "Status"])

    for filename in FILES:
        if not os.path.exists(filename):
            print("Missing:", filename)
            continue

        with open(filename, "r", encoding="utf-8-sig") as file:
            reader = csv.DictReader(file)

            for row in reader:
                if "Severity" in row:
                    writer.writerow([
                        "Threat Detection",
                        "Alert",
                        row.get("Threat", ""),
                        row.get("Severity", ""),
                        row.get("Reason", "")
                    ])

                elif "Pulse_Count" in row:
                    writer.writerow([
                        "AlienVault OTX",
                        row.get("Type", ""),
                        row.get("Indicator", ""),
                        row.get("Pulse_Count", ""),
                        row.get("Status", "")
                    ])

                elif "Abuse_Confidence_Score" in row:
                    writer.writerow([
                        "AbuseIPDB",
                        "IP",
                        row.get("IP", ""),
                        row.get("Abuse_Confidence_Score", ""),
                        row.get("Status", "")
                    ])

print("Final report generated:", OUTPUT)

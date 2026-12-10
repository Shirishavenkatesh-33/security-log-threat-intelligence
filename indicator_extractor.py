
import csv
import re

INPUT_FILE = "logs/extracted_logs.csv"
OUTPUT_FILE = "logs/indicators.csv"

def extract_indicators():

    indicators = []

    with open(INPUT_FILE, "r", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        for row in reader:
            details = row.get("Event_Details", "")

            hashes = re.findall(
                r"SHA256=([A-Fa-f0-9]{64})",
                details
            )

            ips = re.findall(
                r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                details
            )

            for hash_value in set(hashes):
                indicators.append({
                    "Type": "SHA256",
                    "Indicator": hash_value,
                    "Event_ID": row["Event_ID"],
                    "Timestamp": row["Timestamp"]
                })

            for ip in set(ips):
                indicators.append({
                    "Type": "IP",
                    "Indicator": ip,
                    "Event_ID": row["Event_ID"],
                    "Timestamp": row["Timestamp"]
                })

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as file:
        fields = ["Type", "Indicator", "Event_ID", "Timestamp"]
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(indicators)

    print("\n===== INDICATOR EXTRACTION =====")
    print("Total indicators:", len(indicators))
    print("SHA256 hashes:", sum(i["Type"] == "SHA256" for i in indicators))
    print("IP addresses:", sum(i["Type"] == "IP" for i in indicators))
    print("Saved:", OUTPUT_FILE)

if __name__ == "__main__":
    extract_indicators()

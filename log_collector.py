
import os
import csv
import xml.etree.ElementTree as ET
from Evtx.Evtx import Evtx

LOG_FILE = "logs/security_logs.evtx"
OUTPUT_FILE = "logs/extracted_logs.csv"

def collect_logs():
    if not os.path.exists(LOG_FILE):
        print("ERROR: EVTX file not found!")
        return

    os.makedirs("logs", exist_ok=True)

    count = 0

    with Evtx(LOG_FILE) as log, open(
        OUTPUT_FILE, "w", newline="", encoding="utf-8"
    ) as csvfile:

        writer = csv.writer(csvfile)

        writer.writerow([
            "Event_ID",
            "Timestamp",
            "Computer",
            "Provider",
            "Event_Details"
        ])

        for record in log.records():
            try:
                root = ET.fromstring(record.xml())
                ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

                event_id = root.findtext(
                    ".//e:System/e:EventID", namespaces=ns
                )

                timestamp = root.find(
                    ".//e:System/e:TimeCreated", ns
                )

                computer = root.findtext(
                    ".//e:System/e:Computer", namespaces=ns
                )

                provider = root.find(
                    ".//e:System/e:Provider", ns
                )

                details = [
                    f"{item.get('Name')}={item.text or ''}"
                    for item in root.findall(".//e:EventData/e:Data", ns)
                ]

                writer.writerow([
                    event_id,
                    timestamp.get("SystemTime") if timestamp is not None else "",
                    computer,
                    provider.get("Name") if provider is not None else "",
                    " | ".join(details)
                ])

                count += 1

            except Exception as error:
                print("Skipped record:", error)

    print("\n===== LOG COLLECTION COMPLETE =====")
    print("Total events extracted:", count)
    print("Saved to:", OUTPUT_FILE)

if __name__ == "__main__":
    collect_logs()

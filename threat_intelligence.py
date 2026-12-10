import load_dotenv
load_dotenv()
import csv
import requests
import os

API_KEY = os.getenv(os.getenv("ABUSEIPDB_API_KEY", ""))

INPUT_FILE = "logs/indicators.csv"
OUTPUT_FILE = "logs/otx_results.csv"

def check_otx():

    if not os.path.exists(INPUT_FILE):
        print("Indicator file not found!")
        return

    headers = {
        "X-OTX-API-KEY": API_KEY
    }

    results = []

    with open(INPUT_FILE, "r", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        for row in reader:
            indicator = row["Indicator"]
            indicator_type = row["Type"]

            if indicator_type == "SHA256":
                url = (
                    "https://otx.alienvault.com/api/v1/indicators/file/"
                    + indicator + "/general"
                )
            elif indicator_type == "IP":
                url = (
                    "https://otx.alienvault.com/api/v1/indicators/IPv4/"
                    + indicator + "/general"
                )
            else:
                continue

            try:
                response = requests.get(
                    url, headers=headers, timeout=20
                )

                if response.status_code == 200:
                    data = response.json()
                    pulse_count = data.get("pulse_info", {}).get(
                        "count", 0
                    )
                    status = "Threat intelligence found" if pulse_count else "No pulses found"
                else:
                    pulse_count = 0
                    status = f"API error: {response.status_code}"

            except requests.RequestException as error:
                pulse_count = 0
                status = str(error)

            results.append({
                "Type": indicator_type,
                "Indicator": indicator,
                "Pulse_Count": pulse_count,
                "Status": status
            })

            print(indicator, "->", status)

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as file:
        fields = ["Type", "Indicator", "Pulse_Count", "Status"]
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(results)

    print("\nOTX analysis complete!")
    print("Saved:", OUTPUT_FILE)


if __name__ == "__main__":
    check_otx()


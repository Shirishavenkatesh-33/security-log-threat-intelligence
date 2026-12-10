
import csv
import requests
import os
from dotenv import load_dotenv
load_dotenv(override=True)
API_KEY = os.getenv(os.getenv("ABUSEIPDB_API_KEY", ""))
INPUT_FILE = "logs/indicators.csv"
OUTPUT_FILE = "logs/abuseipdb_results.csv"

def check_ip(ip):
    url = "https://api.abuseipdb.com/api/v2/check"

    headers = {
        "Key": API_KEY,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": "90"
    }

    response = requests.get(
        url, headers=headers, params=params, timeout=20
    )

    if response.status_code == 200:
        data = response.json()["data"]
        return data.get("abuseConfidenceScore", 0), "Checked"
    return 0, f"API error: {response.status_code}"

def main():
    results = []

    with open(INPUT_FILE, "r", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        for row in reader:
            if row["Type"] != "IP":
                continue

            ip = row["Indicator"]

            try:
                score, status = check_ip(ip)
            except requests.RequestException as error:
                score, status = 0, str(error)

            results.append({
                "IP": ip,
                "Abuse_Confidence_Score": score,
                "Status": status
            })

            print(ip, "->", score, status)

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as file:
        fields = ["IP", "Abuse_Confidence_Score", "Status"]
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(results)

    print("\nAbuseIPDB check complete!")
    print("Saved:", OUTPUT_FILE)

if __name__ == "__main__":
    main()



import requests
import os
from dotenv import load_dotenv
load_dotenv(override=True)
API_KEY = os.getenv(os.getenv("ABUSEIPDB_API_KEY", ""), "").strip()

url = "https://api.abuseipdb.com/api/v2/check"

headers = {
    "Key": API_KEY,
    "Accept": "application/json"
}

params = {
    "ipAddress": "8.8.8.8",
    "maxAgeInDays": "90"
}

response = requests.get(
    url,
    headers=headers,
    params=params,
    timeout=20
)

print("Status Code:", response.status_code)

if response.status_code == 200:
    data = response.json()["data"]
    print("IP Address:", data["ipAddress"])
    print("Abuse Confidence Score:", data["abuseConfidenceScore"])
    print("Total Reports:", data["totalReports"])
    print("API Connection Successful!")
else:
    print("Error:", response.text)


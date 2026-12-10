# Real-Time Cyber Threat Intelligence and Log Analysis

## Project Overview
This project analyses Windows security event logs, identifies suspicious activities, extracts threat indicators, and checks them against external threat intelligence sources.

## Technologies Used
- Python
- Visual Studio Code
- Streamlit
- Pandas
- AlienVault OTX API
- AbuseIPDB API
- Windows Event Logs

## Project Modules
1. Log Collection and Extraction
2. Threat Detection
3. Indicator Extraction
4. AlienVault OTX Integration
5. AbuseIPDB Integration
6. Final Threat Report Generation
7. Streamlit Dashboard

## Project Outputs
- extracted_logs.csv
- threat_alerts.csv
- indicators.csv
- otx_results.csv
- abuseipdb_results.csv
- final_threat_report.csv

## How to Run

Install dependencies:

    .\.venv\Scripts\python.exe -m pip install -r requirements.txt

Run the project modules in sequence:

    .\.venv\Scripts\python.exe log_collector.py
    .\.venv\Scripts\python.exe threat_detection.py
    .\.venv\Scripts\python.exe indicator_extractor.py
    .\.venv\Scripts\python.exe threat_intelligence.py
    .\.venv\Scripts\python.exe abuseipdb_check.py
    .\.venv\Scripts\python.exe final_report.py

Launch the dashboard:

    .\.venv\Scripts\python.exe -m streamlit run app.py

## Note
AbuseIPDB checks IP addresses only. If the collected logs contain no IP indicators, the report will have no IP lookup results. A separate API test was used to verify the connection.
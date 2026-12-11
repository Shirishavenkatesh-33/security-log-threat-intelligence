 Security Log + Threat Intelligence
 Project Overview
A Python-based cybersecurity application designed to analyse Windows security logs, detect suspicious activities, extract indicators of compromise (IOCs), and integrate external threat intelligence.

 Features
- Windows EVTX and CSV log analysis
- Automated rule-based threat detection
- Brute Force and Password Spraying detection
- Credential Dumping and Audit Log Tampering detection
- Severity-based alert classification
- MITRE ATT&CK mapping
- IOC extraction
- AbuseIPDB and AlienVault OTX integration
- Interactive Streamlit dashboard
- Downloadable security reports

 Technologies Used
- Python
- Pandas
- Regular Expressions
- Streamlit
- Plotly
- Requests
- Python-dotenv

 Installation

```bash
pip install -r requirements.txt
```

API Configuration

Create a `.env` file in the project directory.

```env
ABUSEIPDB_API_KEY=your_api_key
OTX_API_KEY=your_api_key
```

Do not share or commit actual API keys.

Run the Project


python -m streamlit run app.py


 Project Workflow

Log Upload → Log Parsing → Threat Detection → Alert Generation → IOC Extraction → Threat Intelligence → Dashboard and Reports

 Limitations
- Currently supports Windows logs.
- Uses predefined detection rules.
- External intelligence lookup requires internet connectivity.
- Detected suspicious activities require further investigation.

Future Enhancements
- Linux log support
- Continuous real-time monitoring
- Machine learning-based threat detection
- Automated security notifications

conclude

This project simplifies security log analysis and supports cybersecurity investigations through automated detection and threat intelligence integration.
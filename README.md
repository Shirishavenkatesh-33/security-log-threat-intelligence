**Security Log + Threat Intelligence**

**Project Overview**

A Python-based cybersecurity application designed to analyse Windows security logs, detect suspicious activities, extract Indicators of Compromise (IOCs), and integrate external threat intelligence.

**Features**

- Windows EVTX and CSV log analysis
- Automated rule-based threat detection
- Brute Force and Password Spraying detection
- Five-minute time-window-based failed login detection
- Successful login detection after repeated authentication failures
- Credential Dumping and Audit Log Tampering detection
- Dynamic severity classification
- AbuseIPDB reputation-based severity adjustment
- MITRE ATT&CK mapping
- IOC extraction
- AbuseIPDB and AlienVault OTX integration
- Local JSON caching with 24-hour expiration
- Private IP address filtering
- Interactive Streamlit dashboard
- Investigation notes
- Downloadable CSV security reports

**Severity Classification**

Alerts are classified into four severity levels:

- Critical
- High
- Medium
- Low

Severity is determined using detection rules, failed login counts, time-window correlation and available IP reputation scores.

**Time-Window Detection**

- Detects repeated failed login attempts within five minutes.
- Identifies possible brute force activity.
- Detects successful authentication following repeated login failures.
- Identifies possible account compromise.

**MITRE ATT&CK Mapping**

| Threat | Technique ID |
|---|---|
| Brute Force | T1110.001 |
| Password Spraying | T1110.003 |
| Possible Account Compromise | T1078 |
| Credential Dumping | T1003 |
| Audit Log Tampering | T1070.001 |
| PowerShell Execution | T1059.001 |

**Threat Intelligence**

AlienVault OTX – Checks extracted indicators against available threat intelligence pulses.

AbuseIPDB – Retrieves public IP abuse confidence scores to support alert prioritisation.

**API Caching**

- Stores successful API lookup results in a local JSON file.
- Reuses cached results for up to 24 hours.
- Reduces repeated API requests and rate-limit issues.
- Skips external reputation checks for non-public IP addresses.

**Dashboard**

- Overview Dashboard
- Log Analysis
- Alert Generation
- Threat Detection
- IOC Extraction
- Threat Intelligence
- Reports
- Settings
- About Project

**Report Generation**

- Parsed security logs
- Generated threat alerts
- Extracted indicators
- Threat intelligence results
- Investigation notes
- Analysis summary
- Combined final threat report

**Technologies Used**

- Python
- Pandas
- NumPy
- Regular Expressions
- Streamlit
- Plotly
- Requests
- Python-dotenv
- Python-evtx
- JSON

**Installation**

Install the required dependencies:

pip install -r requirements.txt

**API Configuration**

Create a .env file in the project directory.

ABUSEIPDB_API_KEY=your_api_key

OTX_API_KEY=your_api_key

Do not share or commit actual API keys.

**Run the Project**

python -m streamlit run app.py

**Project Workflow**

Log Upload → Log Parsing → Data Normalization → Threat Detection → Alert Generation → IOC Extraction → Threat Intelligence → Severity Adjustment → Dashboard and Reports

**Testing and Validation**

The application was tested using Windows security event samples and synthetic authentication logs.

| Detection | Alert Count |
|---|---:|
| Failed Login Attempts | 15 |
| Possible Brute Force Attacks | 2 |
| Possible Account Compromise | 2 |
| Total Alerts | 19 |

Additional validation included:

- Windows EVTX and CSV parsing
- Password spraying detection
- External intelligence lookups
- JSON cache retrieval
- Private IP filtering
- Investigation notes
- Final CSV report generation

Live severity escalation using a high AbuseIPDB confidence score requires further validation.

**Limitations**

- Primarily supports Windows security logs.
- Uses predefined detection rules.
- External intelligence lookups require internet connectivity when cached results are unavailable.
- Reputation scores do not independently confirm malicious activity.
- Detected suspicious activities require further investigation.
- Continuous background monitoring is not currently supported.

**Future Enhancements**

- Linux log support
- Continuous real-time monitoring
- Machine learning-based threat detection
- Automated security notifications
- PDF report generation
- Advanced event correlation

**Conclusion**

This project simplifies security log analysis and supports cybersecurity investigations through automated threat detection, time-based event correlation, dynamic severity classification, MITRE ATT&CK mapping and external threat intelligence integration.

The application helps security analysts identify suspicious activities, prioritise alerts and generate structured investigation reports efficiently.

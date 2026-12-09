# Network Security Alert Analyzer

A Python-based SOC project that analyzes simulated network security logs, detects suspicious activity using predefined detection rules, prioritizes alerts, and correlates related security events by source IP address.

## Project Overview

The Network Security Alert Analyzer is designed to demonstrate basic Security Operations Center (SOC) workflows. It processes network event data from a CSV file and identifies potentially suspicious activities, helping a security analyst investigate and prioritize alerts.

## Objectives

- Analyze network security logs using Python.
- Detect potential port scanning activity.
- Identify repeated connection attempts within a five-minute window.
- Detect high-severity outbound connections that were allowed.
- Assign alert severity and priority.
- Correlate related alerts by source IP address.
- Generate investigation results in CSV format.
- Produce a SOC alert summary.

## Technologies Used

- Python
- CSV
- Collections
- Datetime
- Thonny IDE
- Microsoft Excel
- Git and GitHub

## Detection Rules

| Detection Rule | Condition | Severity | Priority |
|---|---|---|---|
| Potential Port Scanning | Source IP contacts 5 or more unique destination ports on the same destination IP | Medium | P2 |
| Repeated Connection Attempts | 5 or more attempts to the same destination IP and port within a rolling 5-minute window | High | P1 |
| High-Severity Outbound Connection | High-severity outbound connection with action marked as Allowed | High | P1 |
| Normal Traffic | No detection rule is triggered | Low | P3 |

## Key Features

- **CSV Log Analysis:** Reads and processes network events from a CSV dataset.
- **Automated Detection:** Applies predefined rules to identify suspicious activity.
- **Time-Window Analysis:** Identifies repeated connection attempts within five minutes.
- **Evidence Extraction:** Displays supporting evidence for detected alerts.
- **Alert Prioritization:** Assigns P1, P2, and P3 priorities.
- **Alert Correlation:** Groups related security alerts by source IP address.
- **SOC Summary:** Displays overall event and alert statistics.
- **CSV Reporting:** Exports detection results to `results.csv`.

## Project Results

The analyzer was tested against a simulated dataset containing 20 network events.

| Metric | Result |
|---|---:|
| Total Network Events | 20 |
| Total Alerts Detected | 5 |
| High Severity Alerts | 4 |
| Medium Severity Alerts | 1 |
| Low Severity Alerts | 0 |
| Unique Suspicious Source IPs | 4 |

## Screenshots and Demonstration

### 1. Detection Output

Displays the detected network security alerts, including source IP addresses, evidence, severity, and priority.

![Detection Output](screenshots/detection-output.png)

### 2. Alert Correlation

Shows how related alerts are grouped by source IP address to support SOC investigations.

![Alert Correlation](screenshots/alert-correlation.png)

### 3. SOC Alert Summary

Displays the overall analysis statistics, including total events, detected alerts, severity distribution, and suspicious source IPs.

![SOC Alert Summary](screenshots/alert-summary.png)

### 4. Investigation Report

The investigation report documents the executive summary, detection findings, and supporting evidence.

![Investigation Report - Page 1](screenshots/investigation-report-1.png)

![Investigation Report - Page 2](screenshots/investigation-report-2.png)

![Investigation Report - Page 3](screenshots/investigation-report-3.png)

## Project Structure

```text
network-security-alert-analyzer/
│
├── analyzer.py
├── README.md
├── sample_network_logs.csv
├── detection-rules.md
├── investigation-report.md
├── results.csv
│
└── screenshots/
    ├── detection-output.png
    ├── alert-correlation.png
    ├── alert-summary.png
    ├── investigation-report-1.png
    ├── investigation-report-2.png
    └── investigation-report-3.png
```

## How to Run

1. Install Python 3.
2. Download or clone this repository.
3. Keep `analyzer.py` and `sample_network_logs.csv` in the same folder.
4. Open `analyzer.py` using Thonny or another Python IDE.
5. Run the program.
6. Review the detection output and generated `results.csv` file.

## Limitations

Although the project demonstrates fundamental SOC analysis and alert investigation techniques, it has some limitations:

- **Simulated Dataset:** The analyzer processes simulated CSV network logs rather than live network traffic.
- **Port Scanning Detection:** The current rule evaluates unique destination ports across the entire dataset rather than within a specific time window.
- **Basic Alert Correlation:** Related alerts are grouped primarily by source IP address.
- **No Live SIEM Integration:** The project does not currently integrate with SIEM platforms such as Splunk or Wazuh.
- **No Real-Time Monitoring:** Log analysis is performed on a static CSV file rather than continuously monitoring network activity.

## Future Improvements

The project can be enhanced with the following features:

- **Real-World Log Integration:** Support network logs from real-world security monitoring environments.
- **Time-Based Port Scanning Detection:** Implement time-window analysis to identify port scanning patterns more accurately.
- **Advanced Alert Correlation:** Correlate events using source IPs, destination IPs, timestamps, ports, and other relevant indicators.
- **SIEM Integration:** Explore integration with platforms such as Splunk or Wazuh.
- **Interactive Dashboard:** Develop a dashboard to visualize alerts, severity levels, suspicious IP addresses, and investigation statistics.
- **Automated Investigation:** Introduce additional analysis to help prioritize suspicious activity and support incident investigation.
## Author

**Cybersecurity Student | Aspiring SOC Analyst**

GitHub: (https://github.com/Abdullahhamid282)]

# Network Security Alert Analyzer

A Python-based network security log analyzer that detects suspicious network activities using predefined detection rules. This project simulates essential SOC Tier 1 analyst tasks, including alert detection, severity classification, prioritization, source-IP correlation, and investigation report generation.

## Project Overview

The analyzer processes simulated network security logs in CSV format and identifies potentially suspicious activities. It generates prioritized security alerts and groups related detections by source IP to support investigation.

## Objectives

- Analyze simulated network security logs.
- Detect potential port scanning activity.
- Identify repeated connection attempts.
- Detect high-severity allowed outbound connections.
- Assign alert priorities (P1, P2, P3).
- Correlate multiple alerts by source IP.
- Generate investigation results in CSV format.

## Technologies Used

- Python 3
- CSV Module
- Collections Module (`defaultdict`, `Counter`)
- Thonny IDE
- Microsoft Excel

## Detection Rules

| Detection Rule | Detection Condition | Severity |
|---|---|---|
| Potential Port Scanning | 5 or more unique destination ports from the same source to the same destination | Medium |
| Repeated Connection Attempts | 5 or more attempts to the same destination IP and port | High |
| High-Severity Outbound Connection | High-severity outbound connection with an Allowed action | High |

## Alert Prioritization

| Priority | Severity |
|---|---|
| P1 | High |
| P2 | Medium |
| P3 | Low |

## Key Features

1. CSV-based network log ingestion.
2. Grouping and analysis of network activity.
3. Rule-based suspicious activity detection.
4. Severity-based alert prioritization.
5. Source-IP-based alert correlation.
6. SOC alert summary statistics.
7. Automatic CSV investigation report generation.

## Sample Analysis Results

| Metric | Result |
|---|---:|
| Network events analyzed | 20 |
| Total alerts detected | 5 |
| High severity alerts | 4 |
| Medium severity alerts | 1 |
| Unique suspicious source IPs | 4 |

## Example: Correlated Security Investigation

**Source IP:** `192.168.1.50`

The analyzer identified two related detections:

- Potential Port Scanning — Medium (P2)
- Repeated Connection Attempts — High (P1)

**Total correlated alerts:** 2

This demonstrates how multiple detections from one source IP can be grouped into a single investigation view.

## Screenshots

### Alert Correlation
![Alert Correlation](screenshots/alert-correlation.png)

### Detection Output
![Detection Output](screenshots/detection-output.png)

### Investigation Report — Part 1
![Investigation Report Part 1](screenshots/investigation-report-1.png)

### Investigation Report — Part 2
![Investigation Report Part 2](screenshots/investigation-report-2.png)

## Project Structure

```text
network-security-alert-analyzer/
│
├── analyzer.py
├── sample_network_logs.csv
├── detection-rules.md
├── investigation-report.md
├── results.csv
├── README.md
│
└── screenshots/
    ├── alert-correlation.png
    ├── detection-output.png
    ├── investigation-report-1.png
    └── investigation-report-2.png
```

## How to Run

1. Install Python 3.
2. Download or clone this repository.
3. Keep `analyzer.py` and `sample_network_logs.csv` in the same directory.
4. Run `analyzer.py` using Python or Thonny.
5. Review the generated terminal output.
6. Open `results.csv` to inspect detected alerts.

## Limitations

- Uses simulated network log data.
- Detection is based on predefined rules.
- Does not perform live network monitoring.
- Alerts require human investigation before being classified as confirmed incidents.
- Correlation currently groups alerts by source IP.

## Disclaimer

This project is developed for educational purposes using simulated network logs. It does not identify real-world malicious activity or provide threat intelligence. Detection results are indicators that require further investigation.

## Author

Cybersecurity Student | Aspiring SOC Analyst
Technologies Used
- Python 3
- CSV Module
- Collections Module
- Thonny IDE
- Microsoft Excel

Detection Rules

| Rule | Detection Condition | Severity |
|---|---|---|
| Potential Port Scanning | 5 or more unique destination ports from the same source to the same destination | Medium |
| Repeated Connection Attempts | 5 or more attempts to the same destination IP and port | High |
| High-Severity Outbound Connection | High-severity outbound connection with an Allowed action | High |

Alert Prioritization

- P1 — High severity
- P2 — Medium severity
- P3 — Low severity

Key Features
1. Network log ingestion using CSV.
2. Grouping and analysis of network activity.
3. Rule-based suspicious activity detection.
4. Severity-based alert prioritization.
5. Source-IP-based alert correlation.
6. SOC alert summary statistics.
7. Automatic CSV report generation.

Sample Analysis Results

| Metric | Result |
|---|---:|
| Network events analyzed | 20 |
| Total alerts detected | 5 |
| High severity alerts | 4 |
| Medium severity alerts | 1 |
| Unique suspicious source IPs | 4 |

Example Detection
Source IP: `192.168.1.50`

- Potential Port Scanning — Medium (P2)
- Repeated Connection Attempts — High (P1)
- Total correlated alerts: 2

Project Structure

```text
network-security-alert-analyzer/
│
├── analyzer.py
├── analyzer_backup.py
├── sample_network_logs.csv
├── detection-rules.md
├── investigation-report.md
├── results.csv
└── screenshots/
```

How to Run

1. Install Python 3.
2. Place `analyzer.py` and `sample_network_logs.csv` in the same folder.
3. Run `analyzer.py` using Python or Thonny.
4. Review the terminal output.
5. Open `results.csv` to inspect detected alerts.

Limitations
- Uses simulated network log data.
- Detection is based on predefined rules.
- Does not perform live network monitoring.
- Alerts require human investigation before being classified as confirmed incidents.
- Correlation currently groups alerts by source IP.

Disclaimer
This project is developed for educational purposes using simulated network logs. It does not identify real-world malicious activity or provide threat intelligence.

Author
Cybersecurity Student | Aspiring SOC Analyst

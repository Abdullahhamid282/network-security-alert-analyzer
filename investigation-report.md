# Network Security Investigation Report

## 1. Executive Summary

A simulated network security log dataset containing 20 network events was analyzed using a Python-based detection engine.

The analyzer identified **five security alerts across three detection categories**, involving four unique source IP addresses.

The analysis included repeated connection detection within a configurable five-minute time window, potential port scanning detection, and high-severity outbound connection monitoring.

## 2. Detection Findings

| Source IP | Detection | Evidence | Severity | Priority |
|---|---|---|---|---|
| 192.168.1.50 | Repeated Connection Attempts | 6 attempts to port 22 within 5 minutes | High | P1 |
| 192.168.1.50 | Potential Port Scanning | 6 unique destination ports | Medium | P2 |
| 192.168.1.60 | Repeated Connection Attempts | 5 attempts to port 22 within 5 minutes | High | P1 |
| 192.168.1.70 | High-Severity Outbound Connection | Destination 203.0.113.50, port 4444 | High | P1 |
| 192.168.1.100 | High-Severity Outbound Connection | Destination 198.51.100.25, port 8080 | High | P1 |

## 3. Investigation Analysis

### Finding 1: Repeated Connection Attempts

- **Source IP:** 192.168.1.50
- **Destination IP:** 10.0.0.10
- **Destination Port:** 22
- **Attempts:** 6
- **Severity:** High
- **Priority:** P1

The source IP generated six connection attempts to destination port 22 within a five-minute window.

This behavior may indicate repeated SSH access attempts or unauthorized connection probing.

**Assessment:** Suspicious activity requiring further investigation.

### Finding 2: Potential Port Scanning

- **Source IP:** 192.168.1.50
- **Destination IP:** 10.0.0.10
- **Unique Destination Ports:** 6
- **Ports:** 21, 22, 23, 80, 443, 3389
- **Severity:** Medium
- **Priority:** P2

The source IP contacted six different destination ports on the same destination system.

This behavior may indicate port scanning or service discovery activity.

**Assessment:** Potentially suspicious. Further investigation is required to determine whether the activity was authorized.

### Finding 3: Repeated Connection Attempts

- **Source IP:** 192.168.1.60
- **Destination IP:** 10.0.0.20
- **Destination Port:** 22
- **Attempts:** 5
- **Severity:** High
- **Priority:** P1

The source IP generated five connection attempts to port 22 within a five-minute window. All five attempts were blocked.

This may indicate repeated probing or attempted SSH access.

**Assessment:** Suspicious activity requiring further investigation.

### Finding 4: High-Severity Outbound Connection

- **Source IP:** 192.168.1.70
- **Destination IP:** 203.0.113.50
- **Destination Port:** 4444
- **Action:** Allowed
- **Severity:** High
- **Priority:** P1

The source IP established an allowed outbound connection to the destination on port 4444.

The activity was marked High severity in the simulated dataset.

**Assessment:** Requires investigation of the destination, associated process, and connection context.

### Finding 5: High-Severity Outbound Connection

- **Source IP:** 192.168.1.100
- **Destination IP:** 198.51.100.25
- **Destination Port:** 8080
- **Action:** Allowed
- **Severity:** High
- **Priority:** P1

The source IP established an allowed outbound connection to the destination on port 8080.

The activity was marked High severity in the simulated dataset.

**Assessment:** Requires further investigation to establish whether the connection was legitimate or suspicious.

## 4. SOC Alert Summary

| Metric | Result |
|---|---:|
| Total network events analyzed | 20 |
| Total alerts detected | 5 |
| High-severity alerts | 4 |
| Medium-severity alerts | 1 |
| Low-severity alerts | 0 |
| Unique suspicious source IPs | 4 |

## 5. Recommended Analyst Actions

- Identify the devices associated with the suspicious source IP addresses.
- Review firewall, network, and endpoint logs.
- Investigate destination IP addresses and associated processes.
- Verify whether the observed connections were authorized.
- Correlate timestamps with other security events.
- Review repeated connection attempts and port scanning activity.
- Escalate confirmed suspicious activity according to SOC procedures.

## 6. Conclusion

The Python-based detection engine successfully analyzed 20 simulated network events and generated five security alerts across three detection categories.

The project demonstrates practical concepts in network security monitoring, detection-rule implementation, time-window-based analysis, alert prioritization, source-IP correlation, evidence analysis, and automated reporting.

The detected activities are indicators requiring investigation and do not independently prove malicious behavior.

## 7. Dataset Disclaimer

This project uses simulated network logs for educational and portfolio purposes. The IP addresses, events, detection rules, and severity levels are illustrative.

The detection rules are not production-ready security controls, and alerts should be validated using additional network and endpoint evidence.

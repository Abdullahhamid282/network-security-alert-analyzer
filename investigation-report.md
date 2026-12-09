Network Security Investigation Report

1. Executive Summary

A simulated network security log dataset was analyzed using a Python-based detection engine. Four suspicious activity patterns were identified across three detection categories.

2. Detection Findings

| Source IP | Detection | Evidence | Severity |
|---|---|---|---|
| 192.168.1.50 | Potential Port Scanning | 6 unique destination ports | Medium |
| 192.168.1.60 | Repeated Connection Attempts | 5 attempts to port 22 | High |
| 192.168.1.70 | High-Severity Outbound Connection | Destination 203.0.113.50, port 4444 | High |
| 192.168.1.100 | High-Severity Outbound Connection | Destination 198.51.100.25, port 8080 | High |

3. Investigation Analysis

Finding 1: Potential Port Scanning

The source IP 192.168.1.50 contacted six different destination ports on 10.0.0.10.

This behavior may indicate port scanning or service discovery activity.

**Assessment:** Potentially suspicious.

Finding 2: Repeated Connection Attempts

The source IP 192.168.1.60 made five connection attempts to port 22 on destination 10.0.0.20. All five attempts were blocked.

This may indicate repeated probing or attempted SSH access.

**Assessment:** Suspicious activity requiring further investigation.

Finding 3: High-Severity Outbound Connection

The source IP 192.168.1.70 established an allowed outbound connection to 203.0.113.50 on port 4444.

The alert was marked High severity in the simulated dataset.

**Assessment:** Requires investigation of the destination, process, and connection context.

Finding 4: High-Severity Outbound Connection

The source IP 192.168.1.100 established an allowed outbound connection to 198.51.100.25 on port 8080.

The alert was marked High severity in the simulated dataset.

**Assessment:** Requires further investigation.

4. Recommended Analyst Actions

- Identify the devices associated with the source IP addresses.
- Review firewall and endpoint logs.
- Investigate the destination IP addresses and associated processes.
- Determine whether the activity is authorized.
- Correlate timestamps with other security events.
- Escalate confirmed suspicious activity according to SOC procedures.

5. Conclusion

The Python detection engine successfully identified four network activity patterns based on predefined detection rules.

The findings demonstrate basic network security monitoring, alert triage, evidence analysis, and automated reporting.

These detections are indicators for investigation, not proof of confirmed malicious activity.

6. Dataset Disclaimer

This project uses simulated network logs for educational and portfolio purposes. The detection rules and severity levels are illustrative and are not production-ready security controls.
# Network Security Alert Analyzer — Detection Rules

## Rule 1: Potential Port Scanning

**Condition:**
- The same source IP contacts 5 or more unique destination ports on the same destination IP.

**Detection purpose:**
Identify possible port scanning activity.

**Severity:** Medium

## Rule 2: Repeated Connection Attempts

**Condition:**
- The same source IP makes 5 or more connection attempts to the same destination IP and destination port.

**Detection purpose:**
Identify repeated connection attempts that may indicate probing or brute-force activity.

**Severity:** High

## Rule 3: High-Severity Outbound Connections

**Condition:**
- An outbound connection has a High severity rating.
- The firewall action is Allowed.

**Detection purpose:**
Identify potentially risky outbound connections that require further investigation.

**Severity:** High

## Rule 4: Normal Traffic

**Condition:**
- No suspicious detection rule is triggered.

**Detection purpose:**
Classify events that do not meet the defined detection conditions.

**Severity:** Low

---

## Investigation Principles

- A detection is not automatically proof of an attack.
- Source IP addresses should be investigated before drawing conclusions.
- Destination ports provide context but do not independently prove malicious activity.
- Analysts should correlate multiple events before classifying an incident.

## Dataset Disclaimer

This project uses simulated network logs for educational purposes. Detection thresholds are illustrative and are not production-ready security rules.
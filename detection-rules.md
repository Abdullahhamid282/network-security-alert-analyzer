# Network Security Alert Analyzer — Detection Rules

## Rule 1: Potential Port Scanning

**Condition:**
- The same source IP contacts 5 or more unique destination ports on the same destination IP.
- The current implementation evaluates unique ports across the available dataset.

**Detection Purpose:**

Identify possible port scanning or service discovery activity.

**Severity:** Medium

**Priority:** P2

## Rule 2: Repeated Connection Attempts

**Condition:**
- The same source IP makes 5 or more connection attempts to the same destination IP and destination port.
- The attempts must occur within a rolling five-minute time window.

**Detection Purpose:**

Identify repeated connection attempts that may indicate probing or brute-force activity.

**Severity:** High

**Priority:** P1

## Rule 3: High-Severity Outbound Connections

**Condition:**
- An outbound connection has a High severity rating.
- The firewall action is Allowed.

**Detection Purpose:**

Identify potentially risky outbound connections that require further investigation.

**Severity:** High

**Priority:** P1

## Rule 4: Normal Traffic

**Condition:**
- No suspicious detection rule is triggered.

**Detection Purpose:**

Classify events that do not meet the defined detection conditions.

**Severity:** Low

**Priority:** P3

---

## Alert Prioritization

| Severity | Priority | Meaning |
|---|---|---|
| High | P1 | Requires urgent investigation |
| Medium | P2 | Requires further review |
| Low | P3 | Informational or normal activity |

## Investigation Principles

- A detection is not automatically proof of an attack.
- Source IP addresses should be investigated before drawing conclusions.
- Destination ports provide context but do not independently prove malicious activity.
- Analysts should correlate multiple events before classifying an incident.
- Detection timestamps should be reviewed to understand the sequence of events.
- Alerts should be validated using additional network and endpoint evidence.

## Dataset Disclaimer

This project uses simulated network logs for educational and portfolio purposes. Detection thresholds and severity levels are illustrative and are not production-ready security rules.

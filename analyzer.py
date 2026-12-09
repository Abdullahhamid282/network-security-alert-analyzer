
import csv
from collections import defaultdict, Counter

log_file = "sample_network_logs.csv"
report_file = "results.csv"

events = []

# Read network log data
with open(log_file, "r", newline="") as file:
    reader = csv.DictReader(file)

    for row in reader:
        events.append(row)

# Group network activity
port_activity = defaultdict(set)
connection_counts = defaultdict(int)

for event in events:
    source = event["Source_IP"]
    destination = event["Destination_IP"]
    port = event["Destination_Port"]

    port_activity[(source, destination)].add(port)
    connection_counts[(source, destination, port)] += 1

# Store detected alerts
alerts = []

# Rule 1: Potential port scanning
for (source, destination), ports in port_activity.items():

    if len(ports) >= 5:
        alerts.append({
            "Source_IP": source,
            "Detection": "Potential Port Scanning",
            "Evidence": f"{len(ports)} unique destination ports",
            "Severity": "Medium"
        })

# Rule 2: Repeated connection attempts
for (source, destination, port), count in connection_counts.items():

    if count >= 5:
        alerts.append({
            "Source_IP": source,
            "Detection": "Repeated Connection Attempts",
            "Evidence": f"{count} attempts to port {port}",
            "Severity": "High"
        })

# Rule 3: High-severity allowed outbound connections
for event in events:

    if (
        event["Alert_Type"] == "Outbound Connection"
        and event["Severity"] == "High"
        and event["Action"] == "Allowed"
    ):
        alerts.append({
            "Source_IP": event["Source_IP"],
            "Detection": "High-Severity Outbound Connection",
            "Evidence": (
                f"Destination: {event['Destination_IP']}, "
                f"Port: {event['Destination_Port']}"
            ),
            "Severity": "High"
        })

# Assign priority levels
priority_map = {
    "High": "P1",
    "Medium": "P2",
    "Low": "P3"
}

for alert in alerts:
    alert["Priority"] = priority_map[alert["Severity"]]

# Sort alerts: High -> Medium -> Low
priority_order = {
    "P1": 1,
    "P2": 2,
    "P3": 3
}

alerts.sort(key=lambda alert: priority_order[alert["Priority"]])

# Correlate alerts by source IP
correlated_alerts = defaultdict(list)

for alert in alerts:
    correlated_alerts[alert["Source_IP"]].append(alert)

# Display correlated investigations
print("\n=== CORRELATED SECURITY INVESTIGATIONS ===")

for source_ip, related_alerts in correlated_alerts.items():

    print(f"\nSource IP: {source_ip}")
    print(f"Total related alerts: {len(related_alerts)}")

    for alert in related_alerts:
        print(
            f"- {alert['Detection']} "
            f"({alert['Severity']}, {alert['Priority']})"
        )


# Calculate statistics
severity_counts = Counter(
    alert["Severity"] for alert in alerts
)

unique_suspicious_ips = set(
    alert["Source_IP"] for alert in alerts
)

# Display results
print("=== NETWORK SECURITY ALERT ANALYSIS ===")

for alert in alerts:
    print("\nALERT DETECTED")
    print(f"Source IP: {alert['Source_IP']}")
    print(f"Detection: {alert['Detection']}")
    print(f"Evidence: {alert['Evidence']}")
    print(f"Severity: {alert['Severity']}")
    print(f"Priority: {alert['Priority']}")

# Display summary
print("\n=== SOC ALERT SUMMARY ===")
print(f"Total network events analyzed: {len(events)}")
print(f"Total alerts detected: {len(alerts)}")
print(f"High severity alerts: {severity_counts['High']}")
print(f"Medium severity alerts: {severity_counts['Medium']}")
print(f"Low severity alerts: {severity_counts['Low']}")
print(f"Unique suspicious source IPs: {len(unique_suspicious_ips)}")

# Generate CSV report
with open(report_file, "w", newline="") as file:

    fieldnames = [
        "Source_IP",
        "Detection",
        "Evidence",
        "Severity",
        "Priority"
    ]

    writer = csv.DictWriter(file, fieldnames=fieldnames)

    writer.writeheader()
    writer.writerows(alerts)

print(f"\nInvestigation report saved as {report_file}")


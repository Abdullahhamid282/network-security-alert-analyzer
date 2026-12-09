

import csv
from collections import defaultdict, Counter
from datetime import datetime, timedelta

# ==========================================
# CONFIGURATION
# ==========================================

LOG_FILE = "sample_network_logs.csv"
REPORT_FILE = "results.csv"

TIME_WINDOW_MINUTES = 5
DETECTION_THRESHOLD = 5

REQUIRED_COLUMNS = [
    "Timestamp",
    "Source_IP",
    "Destination_IP",
    "Destination_Port",
    "Protocol",
    "Alert_Type",
    "Severity",
    "Action"
]

TIMESTAMP_FORMATS = [
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%d/%m/%Y %H:%M",
    "%d/%m/%Y %H:%M:%S"
]


# ==========================================
# TIMESTAMP PARSER
# ==========================================

def parse_timestamp(value):

    value = value.strip()

    for timestamp_format in TIMESTAMP_FORMATS:

        try:
            return datetime.strptime(
                value,
                timestamp_format
            )

        except ValueError:
            continue

    raise ValueError(
        f"Unsupported timestamp format: {value}"
    )


# ==========================================
# READ AND VALIDATE CSV
# ==========================================

events = []

try:

    with open(LOG_FILE, "r", newline="") as file:

        reader = csv.DictReader(file)

        if not reader.fieldnames:
            raise ValueError("CSV file has no header.")

        missing_columns = [
            column for column in REQUIRED_COLUMNS
            if column not in reader.fieldnames
        ]

        if missing_columns:
            raise ValueError(
                f"Missing columns: {missing_columns}"
            )

        for row_number, row in enumerate(reader, start=2):

            try:

                row["Parsed_Timestamp"] = parse_timestamp(
                    row["Timestamp"]
                )

                events.append(row)

            except (ValueError, AttributeError) as error:

                raise ValueError(
                    f"Invalid timestamp at CSV row "
                    f"{row_number}: {error}"
                )

except FileNotFoundError:

    print(f"ERROR: {LOG_FILE} not found.")
    raise SystemExit

except (OSError, ValueError) as error:

    print(f"ERROR: {error}")
    raise SystemExit


# ==========================================
# GROUP NETWORK ACTIVITY
# ==========================================

port_activity = defaultdict(set)
connection_events = defaultdict(list)

for event in events:

    source = event["Source_IP"]
    destination = event["Destination_IP"]
    port = event["Destination_Port"]

    port_activity[(source, destination)].add(port)

    connection_events[
        (source, destination, port)
    ].append(event["Parsed_Timestamp"])


# ==========================================
# DETECT SECURITY ALERTS
# ==========================================

alerts = []


# RULE 1: POTENTIAL PORT SCANNING

for (source, destination), ports in port_activity.items():

    if len(ports) >= DETECTION_THRESHOLD:

        sorted_ports = sorted(ports, key=int)

        alerts.append({
            "Source_IP": source,
            "Destination_IP": destination,
            "Detection": "Potential Port Scanning",
            "Evidence": (
                f"{len(ports)} unique destination ports: "
                f"{', '.join(sorted_ports)}"
            ),
            "Severity": "Medium"
        })


# RULE 2: REPEATED CONNECTION ATTEMPTS
# Rolling five-minute window

for (source, destination, port), timestamps in connection_events.items():

    parsed_times = sorted(timestamps)

    left = 0
    max_attempts = 0
    best_start = None
    best_end = None

    for right, current_time in enumerate(parsed_times):

        while (
            current_time - parsed_times[left]
            > timedelta(minutes=TIME_WINDOW_MINUTES)
        ):
            left += 1

        attempts = right - left + 1

        if attempts > max_attempts:

            max_attempts = attempts
            best_start = parsed_times[left]
            best_end = current_time

    if max_attempts >= DETECTION_THRESHOLD:

        alerts.append({
            "Source_IP": source,
            "Destination_IP": destination,
            "Detection": "Repeated Connection Attempts",
            "Evidence": (
                f"{max_attempts} attempts to port {port} "
                f"within {TIME_WINDOW_MINUTES} minutes "
                f"({best_start} to {best_end})"
            ),
            "Severity": "High"
        })


# RULE 3: HIGH-SEVERITY ALLOWED OUTBOUND CONNECTIONS

for event in events:

    if (
        event["Alert_Type"] == "Outbound Connection"
        and event["Severity"] == "High"
        and event["Action"] == "Allowed"
    ):

        alerts.append({
            "Source_IP": event["Source_IP"],
            "Destination_IP": event["Destination_IP"],
            "Detection": "High-Severity Outbound Connection",
            "Evidence": (
                f"Destination: {event['Destination_IP']}, "
                f"Port: {event['Destination_Port']}"
            ),
            "Severity": "High"
        })


# ==========================================
# ASSIGN PRIORITY LEVELS
# ==========================================

priority_map = {
    "High": "P1",
    "Medium": "P2",
    "Low": "P3"
}

priority_order = {
    "P1": 1,
    "P2": 2,
    "P3": 3
}

for alert in alerts:

    alert["Priority"] = priority_map[alert["Severity"]]

alerts.sort(
    key=lambda alert: priority_order[alert["Priority"]]
)


# ==========================================
# CORRELATE ALERTS BY SOURCE IP
# ==========================================

correlated_alerts = defaultdict(list)

for alert in alerts:

    correlated_alerts[alert["Source_IP"]].append(alert)

print("\n=== CORRELATED SECURITY INVESTIGATIONS ===")

for source_ip, related_alerts in correlated_alerts.items():

    print(f"\nSource IP: {source_ip}")
    print(f"Total related alerts: {len(related_alerts)}")

    for alert in related_alerts:

        print(
            f"- {alert['Detection']} "
            f"({alert['Severity']}, {alert['Priority']})"
        )


# ==========================================
# SOC STATISTICS
# ==========================================

severity_counts = Counter(
    alert["Severity"] for alert in alerts
)

unique_suspicious_ips = {
    alert["Source_IP"] for alert in alerts
}


# ==========================================
# DISPLAY DETECTIONS
# ==========================================

print("\n=== NETWORK SECURITY ALERT ANALYSIS ===")

if alerts:

    for alert in alerts:

        print("\nALERT DETECTED")
        print(f"Source IP: {alert['Source_IP']}")
        print(f"Destination IP: {alert['Destination_IP']}")
        print(f"Detection: {alert['Detection']}")
        print(f"Evidence: {alert['Evidence']}")
        print(f"Severity: {alert['Severity']}")
        print(f"Priority: {alert['Priority']}")

else:

    print("No suspicious activity detected.")


# ==========================================
# DISPLAY SOC SUMMARY
# ==========================================

print("\n=== SOC ALERT SUMMARY ===")

print(f"Total network events analyzed: {len(events)}")
print(f"Total alerts detected: {len(alerts)}")
print(f"High severity alerts: {severity_counts['High']}")
print(f"Medium severity alerts: {severity_counts['Medium']}")
print(f"Low severity alerts: {severity_counts['Low']}")
print(f"Unique suspicious source IPs: {len(unique_suspicious_ips)}")


# ==========================================
# GENERATE CSV REPORT
# ==========================================

fieldnames = [
    "Source_IP",
    "Destination_IP",
    "Detection",
    "Evidence",
    "Severity",
    "Priority"
]

try:

    with open(REPORT_FILE, "w", newline="") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(alerts)

    print(f"\nInvestigation report saved as {REPORT_FILE}")

except OSError as error:

    print(f"ERROR: Could not save report: {error}")

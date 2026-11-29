import time
import re
from datetime import datetime

SURICATA_LOG = "/var/log/suricata/fast.log"
RESPONSE_LOG = "/home/kali/CodeAlpha_NetworkIntrusionDetectionSystem/logs/incident_responses.log"

def classify_and_respond(alert_line):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+):\d+\s*->\s*(\d+\.\d+\.\d+\.\d+):(\d+)", alert_line)
    src_ip = ip_match.group(1) if ip_match else "Unknown"
    dst_ip = ip_match.group(2) if ip_match else "Unknown"
    dst_port = ip_match.group(3) if ip_match else "N/A"

    if "SSH Brute Force" in alert_line or "Port Scan" in alert_line:
        severity = "HIGH"
        action = f"ESCALATE: Flagged {src_ip} for SOC review & rate-limit watch on port {dst_port}"
    elif "HTTP Admin Panel" in alert_line:
        severity = "MEDIUM"
        action = f"AUDIT: Logged unauthorized /admin URI probe from {src_ip} to {dst_ip}:{dst_port}"
    elif "ICMP Ping" in alert_line:
        severity = "LOW"
        action = f"NOTIFY: Recorded network reconnaissance (ICMP Echo) from {src_ip}"
    else:
        severity = "INFO"
        action = f"LOGGED: General signature match from {src_ip}"

    record = f"[{timestamp}] [{severity}] {action} | Raw: {alert_line.strip()}"
    print(f"\n>>> {record}")

    import os; os.makedirs(os.path.dirname(RESPONSE_LOG), exist_ok=True)
    with open(RESPONSE_LOG, "a") as out:
        out.write(record + "\n")

def monitor_alerts():
    print(f"[*] Starting Suricata Alert Responder (Alert-Only / Non-Blocking Mode)")
    print(f"[*] Watching: {SURICATA_LOG}")
    print(f"[*] Logging responses to: {RESPONSE_LOG}\n")

    with open(SURICATA_LOG, "r") as f:
        f.seek(0, 2)  # Jump to end of file for live monitoring
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            classify_and_respond(line)

if __name__ == "__main__":
    try:
        monitor_alerts()
    except KeyboardInterrupt:
        print("\n[*] Alert Responder stopped cleanly.")

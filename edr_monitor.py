import os
import time
from datetime import datetime

import psutil


LOG_FOLDER = "logs"
LOG_FILE = os.path.join(LOG_FOLDER, "edr_alerts.log")

# Safe test rule used for the project demonstration
SUSPICIOUS_KEYWORDS = [
    "test_suspicious.py",
    "EDR_TEST_TRIGGER"
]


def create_log_folder():
    """Create the log directory if it does not already exist."""
    os.makedirs(LOG_FOLDER, exist_ok=True)


def get_running_pids():
    """Return all currently running process IDs."""
    return set(psutil.pids())


def check_detection_rules(process_name, command_line):
    """
    Check whether a process matches one of the predefined
    suspicious detection rules.
    """
    combined_text = f"{process_name} {command_line}".lower()

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword.lower() in combined_text:
            return keyword

    return None


def log_alert(timestamp, pid, process_name, command_line, rule):
    """Save a detected security event to the log file."""
    with open(LOG_FILE, "a", encoding="utf-8") as log:
        log.write(
            f"{timestamp} | "
            f"PID={pid} | "
            f"Process={process_name} | "
            f"Rule={rule} | "
            f"Command={command_line}\n"
        )


def generate_alert(pid, process_name, command_line, rule):
    """Generate and record a security alert."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("\n" + "=" * 70)
    print("SECURITY ALERT")
    print("=" * 70)
    print(f"Time: {timestamp}")
    print(f"PID: {pid}")
    print(f"Process: {process_name}")
    print(f"Detection Rule: {rule}")
    print(f"Command: {command_line}")
    print("=" * 70)

    log_alert(
        timestamp,
        pid,
        process_name,
        command_line,
        rule
    )


def show_system_performance():
    """Display current CPU and memory usage."""
    cpu = psutil.cpu_percent(interval=None)
    memory = psutil.virtual_memory().percent

    print(f"[SYSTEM] CPU: {cpu}% | Memory: {memory}%")


def monitor_processes():
    """Continuously monitor for newly created processes."""
    create_log_folder()

    print("=" * 70)
    print("AI PHISHING EDR PROTOTYPE")
    print("=" * 70)
    print("Endpoint monitoring started.")
    print("Monitoring newly created processes...")
    print("Press Ctrl+C to stop.")
    print("=" * 70)

    known_pids = get_running_pids()
    last_performance_check = time.time()

    try:
        while True:
            current_pids = get_running_pids()
            new_pids = current_pids - known_pids

            for pid in sorted(new_pids):
                try:
                    process = psutil.Process(pid)
                    process_name = process.name()
                    command_line = " ".join(process.cmdline())

                    timestamp = datetime.now().strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )

                    print(
                        f"[PROCESS] {timestamp} | "
                        f"PID: {pid} | "
                        f"{process_name}"
                    )

                    rule = check_detection_rules(
                        process_name,
                        command_line
                    )

                    if rule:
                        generate_alert(
                            pid,
                            process_name,
                            command_line,
                            rule
                        )

                except (
                    psutil.NoSuchProcess,
                    psutil.AccessDenied,
                    psutil.ZombieProcess
                ):
                    pass

            known_pids = current_pids

            if time.time() - last_performance_check >= 10:
                show_system_performance()
                last_performance_check = time.time()

            time.sleep(0.5)

    except KeyboardInterrupt:
        print("\nEndpoint monitoring stopped.")


if __name__ == "__main__":
    monitor_processes()

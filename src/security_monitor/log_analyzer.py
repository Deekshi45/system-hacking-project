
from collections import Counter
from pathlib import Path
import re


FAILED_PATTERNS = [
    r"failed password",
    r"authentication failure",
    r"invalid user",
    r"login failed"
]


def analyze_logs(log_path):
    """Analyze an authorized log file for suspicious login activity."""

    path = Path(log_path)

    if not path.is_file():
        return [{
            "severity": "INFO",
            "finding": "Log file not found.",
            "recommendation": "Provide an existing authorized log file."
        }]

    failed_events = []

    try:
        with path.open("r", errors="ignore") as log_file:
            for line in log_file:
                if any(re.search(pattern, line, re.IGNORECASE)
                       for pattern in FAILED_PATTERNS):
                    failed_events.append(line.strip())

    except PermissionError:
        return [{
            "severity": "INFO",
            "finding": "Permission denied while reading the log.",
            "recommendation": "Use an authorized readable log file."
        }]

    if not failed_events:
        return [{
            "severity": "LOW",
            "finding": "No matching failed-login events found.",
            "recommendation": "Continue regular log monitoring."
        }]

    severity = "HIGH" if len(failed_events) >= 5 else "MEDIUM"

    return [{
        "severity": severity,
        "finding": f"{len(failed_events)} failed-login events detected.",
        "recommendation": "Review the events, verify account activity, and investigate repeated failures.",
        "events": failed_events[:20]
    }]

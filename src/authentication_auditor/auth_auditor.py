
import re
from pathlib import Path


def audit_ssh_config(config_path):
    """Audit an SSH configuration file for basic security settings."""

    path = Path(config_path)

    if not path.exists():
        return [{
            "severity": "INFO",
            "finding": "SSH configuration file not found",
            "recommendation": "Check whether OpenSSH server is installed."
        }]

    settings = {}

    for line in path.read_text(errors="ignore").splitlines():
        line = line.split("#", 1)[0].strip()

        if not line:
            continue

        parts = re.split(r"\s+", line, maxsplit=1)

        if len(parts) == 2:
            key, value = parts
            settings.setdefault(key.lower(), value.strip().lower())

    findings = []

    if settings.get("permitrootlogin", "yes") in ("yes", "without-password", "prohibit-password"):
        findings.append({
            "severity": "HIGH",
            "finding": "Root SSH login may be permitted",
            "recommendation": "Set PermitRootLogin no."
        })

    if settings.get("passwordauthentication", "yes") == "yes":
        findings.append({
            "severity": "MEDIUM",
            "finding": "SSH password authentication is enabled",
            "recommendation": "Consider key-based authentication after validating access."
        })

    try:
        max_attempts = int(settings.get("maxauthtries", "6"))

        if max_attempts > 4:
            findings.append({
                "severity": "MEDIUM",
                "finding": f"MaxAuthTries is relatively high ({max_attempts})",
                "recommendation": "Consider setting MaxAuthTries to 4 or lower."
            })
    except ValueError:
        findings.append({
            "severity": "INFO",
            "finding": "MaxAuthTries has an invalid value",
            "recommendation": "Review the SSH configuration."
        })

    if not findings:
        findings.append({
            "severity": "LOW",
            "finding": "No basic SSH authentication weaknesses detected",
            "recommendation": "Continue regular security reviews."
        })

    return findings

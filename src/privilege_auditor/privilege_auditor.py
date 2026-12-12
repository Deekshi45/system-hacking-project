
import os
import stat
import subprocess


def check_sudo_access():
    """Check whether the current user has sudo privileges."""
    try:
        result = subprocess.run(
            ["sudo", "-n", "-l"],
            capture_output=True,
            text=True,
            timeout=5
        )

        if result.returncode == 0:
            return {
                "severity": "INFO",
                "finding": "Current user has passwordless sudo permissions.",
                "recommendation": "Review sudo permissions and restrict them to required commands."
            }

        return {
            "severity": "INFO",
            "finding": "Passwordless sudo access was not confirmed.",
            "recommendation": "Review sudo policies through an authorized administrator."
        }

    except (FileNotFoundError, subprocess.TimeoutExpired):
        return {
            "severity": "INFO",
            "finding": "Sudo availability could not be checked.",
            "recommendation": "Review sudo configuration manually."
        }


def check_sensitive_file_permissions(paths=None):
    """Check permissions on selected sensitive Linux files."""

    if paths is None:
        paths = ["/etc/passwd", "/etc/shadow"]

    findings = []

    for path in paths:
        if not os.path.exists(path):
            continue

        try:
            mode = stat.S_IMODE(os.stat(path).st_mode)

            if mode & (stat.S_IWGRP | stat.S_IWOTH):
                findings.append({
                    "severity": "HIGH",
                    "finding": f"{path} is writable by group or others.",
                    "recommendation": "Review ownership and permissions with the system administrator."
                })
            else:
                findings.append({
                    "severity": "LOW",
                    "finding": f"{path} is not group/other writable.",
                    "recommendation": "Continue monitoring sensitive file permissions."
                })

        except PermissionError:
            findings.append({
                "severity": "INFO",
                "finding": f"Permission to inspect {path} was denied.",
                "recommendation": "Ask an authorized administrator to review the file."
            })

    return findings


def run_privilege_audit():
    results = [check_sudo_access()]
    results.extend(check_sensitive_file_permissions())
    return results

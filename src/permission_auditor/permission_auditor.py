
import os
import stat


def audit_permissions(target_paths):
    """
    Inspect selected files and directories.
    Read-only checks; does not change permissions.
    """

    findings = []

    for target in target_paths:

        if not os.path.exists(target):
            findings.append({
                "severity": "INFO",
                "path": target,
                "finding": "Path does not exist."
            })
            continue

        try:
            mode = stat.S_IMODE(os.stat(target).st_mode)

            if mode & stat.S_IWOTH:
                findings.append({
                    "severity": "HIGH",
                    "path": target,
                    "finding": "World-writable permissions detected.",
                    "recommendation": "Review whether other users need write access."
                })

            elif mode & stat.S_IWGRP:
                findings.append({
                    "severity": "MEDIUM",
                    "path": target,
                    "finding": "Group-writable permissions detected.",
                    "recommendation": "Review group membership and write access."
                })

            else:
                findings.append({
                    "severity": "LOW",
                    "path": target,
                    "finding": "No group or world write permission detected.",
                    "recommendation": "Continue regular permission reviews."
                })

        except PermissionError:
            findings.append({
                "severity": "INFO",
                "path": target,
                "finding": "Permission denied during inspection.",
                "recommendation": "Ask an authorized administrator to inspect this path."
            })

    return findings

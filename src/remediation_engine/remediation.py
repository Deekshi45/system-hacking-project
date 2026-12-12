
def generate_recommendations(findings):
    """
    Convert security findings into remediation recommendations.
    """

    recommendations = []

    for finding in findings:
        severity = finding.get("severity", "INFO").upper()
        description = finding.get("finding", "Unknown finding")

        recommendation = finding.get("recommendation")

        if not recommendation:
            if severity == "HIGH":
                recommendation = (
                    "Investigate immediately and apply an appropriate security fix."
                )
            elif severity == "MEDIUM":
                recommendation = (
                    "Review the configuration and apply recommended hardening."
                )
            elif severity == "LOW":
                recommendation = (
                    "Maintain current security practices and monitor regularly."
                )
            else:
                recommendation = (
                    "Review the finding and verify the system configuration."
                )

        recommendations.append({
            "severity": severity,
            "finding": description,
            "action": recommendation
        })

    return recommendations


def print_recommendations(recommendations):
    print("\nSECURITY REMEDIATION REPORT")
    print("=" * 45)

    for index, item in enumerate(recommendations, start=1):
        print(f"\n{index}. [{item['severity']}] {item['finding']}")
        print("Recommended action:", item["action"])

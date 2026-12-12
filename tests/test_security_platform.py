
from src.authentication_auditor.auth_auditor import audit_ssh_config
from src.permission_auditor.permission_auditor import audit_permissions
from src.remediation_engine.remediation import generate_recommendations
from src.security_monitor.log_analyzer import analyze_logs
from src.report_generator.pdf_report import generate_pdf_report

import os


def test_authentication_auditor(tmp_path):
    config = tmp_path / "sshd_config"

    config.write_text(
        "PermitRootLogin yes\n"
        "PasswordAuthentication yes\n"
        "MaxAuthTries 8\n"
    )

    results = audit_ssh_config(config)
    severities = [item["severity"] for item in results]

    assert "HIGH" in severities
    assert severities.count("MEDIUM") >= 2


def test_permission_auditor(tmp_path):
    test_file = tmp_path / "test.txt"
    test_file.write_text("Security test")

    os.chmod(test_file, 0o666)

    results = audit_permissions([str(test_file)])

    assert results[0]["severity"] == "HIGH"


def test_remediation_engine():
    findings = [{
        "severity": "HIGH",
        "finding": "Root login enabled"
    }]

    results = generate_recommendations(findings)

    assert len(results) == 1
    assert results[0]["severity"] == "HIGH"
    assert results[0]["action"]


def test_log_analyzer(tmp_path):
    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "Failed password for user1\n"
        "Failed password for user2\n"
        "Failed password for user3\n"
        "Failed password for user4\n"
        "Failed password for user5\n"
    )

    results = analyze_logs(log_file)

    assert results[0]["severity"] == "HIGH"


def test_pdf_report(tmp_path):
    output = tmp_path / "security_report.pdf"

    findings = [{
        "severity": "HIGH",
        "finding": "Test finding",
        "recommendation": "Test recommendation"
    }]

    result = generate_pdf_report(findings, str(output))

    assert os.path.exists(result)
    assert os.path.getsize(result) > 0

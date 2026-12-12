
import streamlit as st
import pandas as pd
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.report_generator.pdf_report import generate_pdf_report

st.set_page_config(
    page_title="System Security Assessment",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 System Hacking & Linux Security Assessment")
st.caption("Educational security assessment dashboard")

findings = [
    {
        "severity": "HIGH",
        "finding": "Root SSH login may be permitted",
        "recommendation": "Review PermitRootLogin configuration."
    },
    {
        "severity": "MEDIUM",
        "finding": "SSH password authentication is enabled",
        "recommendation": "Consider key-based authentication."
    },
    {
        "severity": "LOW",
        "finding": "File permissions are restrictive",
        "recommendation": "Continue regular permission reviews."
    }
]

df = pd.DataFrame(findings)

high = len(df[df["severity"] == "HIGH"])
medium = len(df[df["severity"] == "MEDIUM"])
low = len(df[df["severity"] == "LOW"])

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Findings", len(df))
col2.metric("High", high)
col3.metric("Medium", medium)
col4.metric("Low", low)

st.subheader("Security Findings")
st.dataframe(df, use_container_width=True)

st.subheader("Severity Overview")
st.bar_chart(df["severity"].value_counts())

st.subheader("PDF Report")

if st.button("Generate Security Report"):
    Path("reports").mkdir(exist_ok=True)

    report_path = generate_pdf_report(findings)

    with open(report_path, "rb") as report:
        st.download_button(
            label="Download PDF Report",
            data=report,
            file_name="security_assessment_report.pdf",
            mime="application/pdf"
        )

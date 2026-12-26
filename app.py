
import streamlit as st
import json
import io
from datetime import datetime, timezone

from scanner.aws_scanner import scan_s3_bucket
from scanner.pdf_report import generate_pdf_report

BUCKET_NAME = "reshma-ai-security-lab-2026-222274634827-ap-south-1-an"

st.set_page_config(
    page_title="AI Cloud Security Analyzer",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 AI Cloud Security Analyzer")
st.write("Real AWS S3 Security Configuration Analyzer")

if st.button("Run AWS Security Scan"):

    with st.spinner("Scanning AWS S3 bucket..."):
        findings = scan_s3_bucket()

    high = sum(1 for f in findings if f["risk"] == "HIGH")
    medium = sum(1 for f in findings if f["risk"] == "MEDIUM")
    low = sum(1 for f in findings if f["risk"] == "LOW")

    st.subheader("Security Scan Results")

    col1, col2, col3 = st.columns(3)
    col1.metric("HIGH Risk", high)
    col2.metric("MEDIUM Risk", medium)
    col3.metric("LOW Risk", low)

    if not findings:
        st.success("No security issues detected!")

    for finding in findings:
        if finding["risk"] == "HIGH":
            st.error(finding["issue"])
        elif finding["risk"] == "MEDIUM":
            st.warning(finding["issue"])
        else:
            st.info(finding["issue"])

        st.write("Risk:", finding["risk"])
        st.write("Recommendation:", finding["recommendation"])

    # JSON Report
    report = {
        "project": "AI Cloud Security Analyzer",
        "bucket_name": BUCKET_NAME,
        "scan_date_utc": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "risk_summary": {
            "HIGH": high,
            "MEDIUM": medium,
            "LOW": low
        },
        "findings": findings
    }

    st.download_button(
        "Download JSON Report",
        data=json.dumps(report, indent=4),
        file_name="aws_security_report.json",
        mime="application/json"
    )

    # PDF Report
    pdf_buffer = io.BytesIO()

    generate_pdf_report(
        BUCKET_NAME,
        findings,
        pdf_buffer
    )

    st.download_button(
        "Download PDF Security Report",
        data=pdf_buffer.getvalue(),
        file_name="aws_security_report.pdf",
        mime="application/pdf"
    )

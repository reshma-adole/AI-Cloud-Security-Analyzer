
import boto3


BUCKET_NAME = "reshma-ai-security-lab-2026-222274634827-ap-south-1-an"
AWS_REGION = "ap-south-1"


def scan_s3_bucket():
    findings = []

    session = boto3.Session(region_name=AWS_REGION)
    s3 = session.client("s3")

    # 1. Check Public Access Block
    try:
        response = s3.get_public_access_block(
            Bucket=BUCKET_NAME
        )

        config = response["PublicAccessBlockConfiguration"]

        if not all([
            config.get("BlockPublicAcls", False),
            config.get("IgnorePublicAcls", False),
            config.get("BlockPublicPolicy", False),
            config.get("RestrictPublicBuckets", False)
        ]):
            findings.append({
                "risk": "HIGH",
                "issue": "S3 Public Access Protection Incomplete",
                "recommendation": "Enable all four S3 Block Public Access settings."
            })

    except Exception as error:
        findings.append({
            "risk": "HIGH",
            "issue": f"Unable to check Public Access: {error}",
            "recommendation": "Verify AWS permissions and bucket configuration."
        })

    # 2. Check Encryption
    try:
        response = s3.get_bucket_encryption(
            Bucket=BUCKET_NAME
        )

        rules = response["ServerSideEncryptionConfiguration"]["Rules"]

        if not rules:
            findings.append({
                "risk": "HIGH",
                "issue": "S3 Encryption Not Configured",
                "recommendation": "Enable server-side encryption."
            })

    except Exception as error:
        findings.append({
            "risk": "HIGH",
            "issue": f"Unable to check Encryption: {error}",
            "recommendation": "Verify AWS permissions and encryption configuration."
        })

    # 3. Check Versioning
    try:
        response = s3.get_bucket_versioning(
            Bucket=BUCKET_NAME
        )

        status = response.get("Status")

        if status != "Enabled":
            findings.append({
                "risk": "MEDIUM",
                "issue": "S3 Versioning Not Enabled",
                "recommendation": "Enable S3 bucket versioning if required by your recovery policy."
            })

    except Exception as error:
        findings.append({
            "risk": "MEDIUM",
            "issue": f"Unable to check Versioning: {error}",
            "recommendation": "Verify AWS permissions."
        })

    return findings

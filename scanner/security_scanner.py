def analyze_s3_security(bucket_config):

    findings = []

    if bucket_config["public_access"] is True:
        findings.append({
            "risk": "HIGH",
            "issue": "S3 Public Access Enabled",
            "recommendation": "Enable S3 Block Public Access."
        })

    if bucket_config["encryption"] is False:
        findings.append({
            "risk": "HIGH",
            "issue": "S3 Encryption Disabled",
            "recommendation": "Enable server-side encryption."
        })

    if bucket_config["versioning"] is False:
        findings.append({
            "risk": "MEDIUM",
            "issue": "S3 Versioning Disabled",
            "recommendation": "Enable S3 bucket versioning."
        })

    return findings
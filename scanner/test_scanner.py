from scanner.security_scanner import analyze_s3_security

bucket_config = {
    "public_access": True,
    "encryption": False,
    "versioning": False
}

results = analyze_s3_security(bucket_config)

print("AWS S3 Security Scan Results")
print("----------------------------")

for finding in results:
    print("Risk:", finding["risk"])
    print("Issue:", finding["issue"])
    print("Fix:", finding["recommendation"])
    print("----------------------------")
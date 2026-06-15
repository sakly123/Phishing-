# Sample emails to analyze
emails = [
    {
        "id": 1,
        "from": "Microsoft Support <support@logins-updates.com>",
        "subject": "FW: Urgent: Your Account Security Alert",
        "body": "URGENT: Your account will be locked in 30 minutes. Click here immediately to verify: http://microsoft.login-secure.com/verify"
    },
    {
        "id": 2,
        "from": "CEO Name <ceo.urgent@executive-update.com>",
        "subject": "IMMEDIATE ACTION REQUIRED: Transfer Authorization",
        "body": "This is STRICTLY CONFIDENTIAL. Process the attached wire transfer immediately. Do not discuss with anyone. Bypass standard procedure."
    },
    {
        "id": 3,
        "from": "sarah.lee@company.com",
        "subject": "Q3 Project Status Update - Non-Urgent",
        "body": "Hi Team, Please review the attached project status for Q3 at your earliest convenience. No immediate action is required. Thanks, Sarah."
    }
]

# Red flag keywords to look for
suspicious_keywords = [
    "urgent", "immediately", "verify", "click here", "locked",
    "confidential", "wire transfer", "bypass", "do not discuss",
    "action required", "suspended", "confirm your", "update your"
]

# Suspicious domains (the real domain is what matters, read right to left)
suspicious_domains = [
    "logins-updates.com", "login-secure.com", "executive-update.com",
    "secure-login.com", "account-verify.com"
]


def check_sender(email_from):
    flags = []
    # Check if display name doesn't match actual domain
    if "<" in email_from:
        display = email_from.split("<")[0].strip()
        domain = email_from.split("<")[1].replace(">", "").strip()
        # If display name suggests a big company but domain is not official
        big_brands = ["microsoft", "google", "paypal", "amazon", "apple", "ceo", "support"]
        for brand in big_brands:
            if brand in display.lower() and brand not in domain.lower():
                flags.append(f"Sender-Domain Mismatch: display='{display}' but domain='{domain}'")
    return flags


def check_links(body):
    flags = []
    words = body.lower().split()
    for word in words:
        if "http" in word:
            for bad_domain in suspicious_domains:
                if bad_domain in word:
                    flags.append(f"Suspicious URL detected: {word}")
    return flags


def check_keywords(text):
    flags = []
    text_lower = text.lower()
    for kw in suspicious_keywords:
        if kw in text_lower:
            flags.append(f"Suspicious keyword: '{kw}'")
    return flags


def analyze_email(email):
    print(f"\n{'='*55}")
    print(f"  EMAIL #{email['id']} ANALYSIS")
    print(f"{'='*55}")
    print(f"  From   : {email['from']}")
    print(f"  Subject: {email['subject']}")
    print(f"  Body   : {email['body'][:80]}...")

    all_flags = []
    all_flags += check_sender(email["from"])
    all_flags += check_links(email["body"])
    all_flags += check_keywords(email["subject"] + " " + email["body"])

    print(f"\n  Red Flags Found ({len(all_flags)}):")
    if all_flags:
        for flag in all_flags:
            print(f"    [!] {flag}")
    else:
        print("    [OK] No red flags detected.")

    # Verdict
    if len(all_flags) >= 4:
        verdict = "MALICIOUS -> Block & Escalate"
    elif len(all_flags) >= 1:
        verdict = "SUSPICIOUS -> Warn User"
    else:
        verdict = "SAFE -> Close"

    print(f"\n  Verdict: {verdict}")
    print(f"{'='*55}")


# Run analysis on all emails
print("\n  DecodeLabs | Project 3 - Phishing Awareness Analysis")
print("  Batch 2026\n")

for email in emails:
    analyze_email(email)

print("\n  [DONE] Triage complete. Apply: Pause -> Verify -> Report")
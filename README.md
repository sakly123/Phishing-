# Cyber Security — Project 3
## Phishing Awareness Analysis
**DecodeLabs | Industrial Training Kit | Batch 2026**

---

## What this project does

This script analyzes sample emails and detects phishing attempts automatically.
It checks for red flags like suspicious senders, malicious URLs, and dangerous keywords,
then gives a verdict: Safe, Suspicious, or Malicious.

---

## How to run

```bash
python3 phishing_analysis.py
```

No external libraries needed, just plain Python.

---

## How it works

The script has 3 detection functions:

- `check_sender()` — detects sender-domain mismatch (display name vs actual email)
- `check_links()` — scans the body for known suspicious domains
- `check_keywords()` — looks for phishing trigger words (urgent, verify, wire transfer...)

Then it counts the red flags and gives a triage verdict:

| Red Flags | Verdict |
|-----------|---------|
| 0 | SAFE → Close |
| 1–3 | SUSPICIOUS → Warn User |
| 4+ | MALICIOUS → Block & Escalate |

---

## Sample Output

```
EMAIL #1 ANALYSIS
From   : Microsoft Support <support@logins-updates.com>
Subject: FW: Urgent: Your Account Security Alert

Red Flags Found (7):
  [!] Sender-Domain Mismatch
  [!] Suspicious URL detected
  [!] Suspicious keyword: 'urgent'
  ...

Verdict: MALICIOUS -> Block & Escalate
```

---

## Key Skills Covered

- Threat analysis
- Phishing red flag identification
- Email triage logic (Safe / Suspicious / Malicious)
- Awareness of social engineering tactics (Urgency, Authority, Fear)

---

## Red Flags Detected

1. Sender-Domain Mismatch
2. Suspicious URLs / Typosquatting
3. Urgency keywords
4. Wire transfer / bypass requests
5. Secrecy demands ("do not discuss")
6. Fake forwarded chains (FW: prefix)

---

*DecodeLabs — www.decodelabs.tech*
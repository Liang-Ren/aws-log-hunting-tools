# aws-log-hunting-cli

This project is a **small threat hunting / log analysis CLI** in Python. It focuses on:

- **CloudTrail** – brute-force-ish login attempts, suspicious logins, rare / scripted user agents
- **AWS WAF logs** – noisy / blocked IPs, scanner-like user agents
- **VPC Flow Logs** – possible port scanners (many destination ports from one source IP)

---

## Features

### 1. CloudTrail analysis

Command: `analyze-cloudtrail`

Input format: **JSONL** file (one event per line, in CloudTrail Record format).

Detections:

- **Brute-force-ish IPs**
  - Many failed `ConsoleLogin` events from the same IP in a short window (default: ≥5 failures in 15 minutes)
- **Suspicious login pattern**
  - Multiple failed `ConsoleLogin` events followed by a success from the same user + IP within a time window (default: ≥3 failures in 30 minutes)
- **Suspicious / rare user agents**
  - User agents that are very rare in the dataset or contain script/scanner keywords (e.g. `curl`, `python-requests`, `bot`, `scanner`, `nmap`, `sqlmap`)

### 2. AWS WAF logs analysis

Command: `analyze-waf`

Input format: **JSONL** WAF logs (one event per line, similar to logs delivered to Kinesis/CloudWatch).

Detections:

- **Noisy / blocked IPs**
  - IPs with many `BLOCK` / `COUNT`-ed requests (default: ≥20)
- **Suspicious user agents**
  - Same UA logic as CloudTrail, using the `User-Agent` header in `httpRequest.headers`

### 3. VPC Flow Logs analysis

Command: `analyze-vpcflow`

Input format: plain-text **VPC Flow Logs**, default AWS flow log format (space-separated fields).

Detections:

- **Port-scan-like behavior**
  - Source IPs that hit many distinct destination ports, focusing on `REJECT` traffic (default: ≥10 distinct ports)

---

## Installation & Usage

### Install

```bash
cd aws-log-hunting-cli
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
```

### Usage examples

CloudTrail (JSONL):

```bash
python aws_log_hunting_cli.py analyze-cloudtrail cloudtrail.jsonl
```

AWS WAF logs (JSONL):

```bash
python aws_log_hunting_cli.py analyze-waf waf_logs.jsonl
```

VPC Flow Logs (plain text):

```bash
python aws_log_hunting_cli.py analyze-vpcflow vpc_flow.log
```

The CLI prints GitHub-style tables with suspicious IPs, user agents, and login patterns.

---

## Scenarios & Limitations

**Examples**

- Blue-team triage helper: quickly highlight suspicious IPs / UAs before deeper SIEM investigation
- Lab / training: generate some synthetic logs, run the tool, discuss which rules worked and which didn’t

**Limitations**

- Very simple, rule-based heuristics – no ML, no fancy correlation
- No real geo-IP – suspicious login detection is based on **pattern of failures + success**, not country
- Assumes logs are already collected locally as files (no direct S3/CloudWatch integration yet)

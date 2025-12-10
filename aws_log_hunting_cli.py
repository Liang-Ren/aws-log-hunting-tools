from __future__ import annotations
import argparse
from pathlib import Path
from typing import List
from tabulate import tabulate
from detectors import (
    SuspiciousIpFinding,
    SuspiciousLoginFinding,
    SuspiciousUaFinding,
    analyze_cloudtrail_for_bruteforce,
    analyze_cloudtrail_for_suspicious_logins,
    analyze_cloudtrail_for_suspicious_user_agents,
    analyze_vpc_flow_for_scanners,
    analyze_waf_for_bad_ips,
    analyze_waf_for_suspicious_user_agents,
)

def _print_ip_findings(title: str, findings: List[SuspiciousIpFinding]) -> None:
    print(f"\n=== {title} ===")
    if not findings:
        print("No findings.")
        return
    table = [[f.log_type, f.ip, f.reason, f.count] for f in findings]
    print(tabulate(table, headers=["log_type", "ip", "reason", "count"], tablefmt="github"))

def _print_ua_findings(title: str, findings: List[SuspiciousUaFinding]) -> None:
    print(f"\n=== {title} ===")
    if not findings:
        print("No findings.")
        return
    table = [[f.log_type, f.user_agent, f.reason, f.count] for f in findings]
    print(tabulate(table, headers=["log_type", "user_agent", "reason", "count"], tablefmt="github"))

def _print_login_findings(title: str, findings: List[SuspiciousLoginFinding]) -> None:
    print(f"\n=== {title} ===")
    if not findings:
        print("No findings.")
        return
    table = [
        [f.user, f.source_ip, f.first_failure, f.success_time, f.failure_count_before_success]
        for f in findings
    ]
    print(
        tabulate(
            table,
            headers=["user", "source_ip", "first_failure", "success_time", "failures_before_success"],
            tablefmt="github",
        )
    )

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Small AWS threat hunting / log analysis CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    ct = subparsers.add_parser(
        "analyze-cloudtrail",
        help="Analyze CloudTrail JSONL logs for brute force IPs, suspicious logins, and UAs",
    )
    ct.add_argument("file", type=Path, help="Path to CloudTrail JSONL file")
    waf = subparsers.add_parser(
        "analyze-waf",
        help="Analyze AWS WAF JSONL logs for noisy IPs and suspicious UAs",
    )
    waf.add_argument("file", type=Path, help="Path to WAF JSONL log file")
    vpc = subparsers.add_parser(
        "analyze-vpcflow",
        help="Analyze VPC Flow Logs (plain text) for port scan behavior",
    )
    vpc.add_argument("file", type=Path, help="Path to VPC Flow Logs text file")
    return parser.parse_args()

def main() -> None:
    args = parse_args()
    if args.command == "analyze-cloudtrail":
        path: Path = args.file
        ip_findings = analyze_cloudtrail_for_bruteforce(path)
        login_findings = analyze_cloudtrail_for_suspicious_logins(path)
        ua_findings = analyze_cloudtrail_for_suspicious_user_agents(path)

        _print_ip_findings("CloudTrail brute-force-ish IPs", ip_findings)
        _print_login_findings("CloudTrail suspicious login patterns", login_findings)
        _print_ua_findings("CloudTrail suspicious / rare user agents", ua_findings)
    elif args.command == "analyze-waf":
        path = args.file
        ip_findings = analyze_waf_for_bad_ips(path)
        ua_findings = analyze_waf_for_suspicious_user_agents(path)

        _print_ip_findings("WAF noisy / blocked IPs", ip_findings)
        _print_ua_findings("WAF suspicious user agents", ua_findings)
    elif args.command == "analyze-vpcflow":
        path = args.file
        ip_findings = analyze_vpc_flow_for_scanners(path)
        _print_ip_findings("VPC Flow potential port scanners", ip_findings)

if __name__ == "__main__":
    main()
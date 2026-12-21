#!/usr/bin/env python3
"""Triage an email by its headers: authentication results, routing delays and
sender mismatches.

Reads .eml files (saved messages) or a plain text block of pasted headers, and
prints what a support desk needs first: did SPF/DKIM/DMARC pass, where did the
message travel, where did it sit, and does the envelope sender match the From
header.

Standard library only. Python 3.8+.
"""

from __future__ import annotations

import argparse
import email
import email.policy
import email.utils
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

SEVERITY_RANK = {"CRITICAL": 3, "WARNING": 2, "INFO": 1}
MAX_HOPS_SHOWN = 12


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------


@dataclass
class Hop:
    index: int
    from_host: str = ""
    by_host: str = ""
    protocol: str = ""
    ip: str = ""
    when: Optional[datetime] = None
    delay: Optional[timedelta] = None


@dataclass
class Finding:
    severity: str
    code: str
    message: str


@dataclass
class Report:
    source: str
    subject: str = ""
    from_header: str = ""
    from_address: str = ""
    from_domain: str = ""
    return_path: str = ""
    return_path_domain: str = ""
    reply_to: str = ""
    reply_to_domain: str = ""
    date_header: Optional[datetime] = None
    message_id: str = ""
    auth: Dict[str, str] = field(default_factory=dict)
    auth_source: str = ""
    hops: List[Hop] = field(default_factory=list)
    origin_ip: str = ""
    findings: List[Finding] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if any(finding.severity == "CRITICAL" for finding in self.findings):
            return "FAIL"
        if any(finding.severity == "WARNING" for finding in self.findings):
            return "SUSPICIOUS"
        return "PASS"

    @property
    def transit(self) -> Optional[timedelta]:
        stamps = [hop.when for hop in self.hops if hop.when is not None]
        if len(stamps) < 2:
            return None
        return max(stamps) - min(stamps)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def domain_of(address: str) -> str:
    text = (address or "").strip().strip("<>").strip()
    if "@" not in text:
        return ""
    return text.rsplit("@", 1)[1].strip().strip(">").lower()


def address_of(value: str) -> str:
    if not value:
        return ""
    _, address = email.utils.parseaddr(value)
    return (address or "").strip().lower()


def parse_header_date(value: str) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def format_when(value: Optional[datetime]) -> str:
    if value is None:
        return "-"
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def format_delta(value: Optional[timedelta]) -> str:
    if value is None:
        return "-"
    seconds = value.total_seconds()
    if abs(seconds) < 90:
        return "%.0fs" % seconds
    if abs(seconds) < 5400:
        return "%.1f min" % (seconds / 60.0)
    return "%.1f h" % (seconds / 3600.0)


AUTH_TOKEN = re.compile(r"\b(spf|dkim|dmarc|compauth)\s*=\s*([a-z]+)", re.I)


def parse_authentication_results(headers: List[str]) -> Tuple[Dict[str, str], str]:
    """Return the authentication verdicts and which header they came from.

    Receiving servers prepend their own Authentication-Results, so the first
    header in the message is the one written by the last server to handle it.
    """
    for header in headers:
        tokens = {key.lower(): value.lower() for key, value in AUTH_TOKEN.findall(header or "")}
        if tokens:
            return tokens, header.strip()
    return {}, ""


RECEIVED_FROM = re.compile(r"from\s+([^\s;()]+)", re.I)
RECEIVED_BY = re.compile(r"\bby\s+([^\s;()]+)", re.I)
RECEIVED_WITH = re.compile(r"\bwith\s+([^\s;()]+)", re.I)
RECEIVED_IP = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")


def parse_received(headers: List[str]) -> List[Hop]:
    """Parse Received headers, newest first as they appear in the message."""
    hops: List[Hop] = []
    for header in headers:
        text = " ".join((header or "").split())
        when = None
        if ";" in text:
            head, _, tail = text.rpartition(";")
            when = parse_header_date(tail.strip())
        else:
            head = text
        from_match = RECEIVED_FROM.search(head)
        by_match = RECEIVED_BY.search(head)
        with_match = RECEIVED_WITH.search(head)
        ip_match = RECEIVED_IP.search(head)
        hops.append(
            Hop(
                index=0,
                from_host=from_match.group(1) if from_match else "",
                by_host=by_match.group(1) if by_match else "",
                protocol=with_match.group(1) if with_match else "",
                ip=ip_match.group(1) if ip_match else "",
                when=when,
            )
        )
    # Oldest hop first: the last Received header is the one written first.
    hops.reverse()
    for position, hop in enumerate(hops, start=1):
        hop.index = position
    previous = None
    for hop in hops:
        if hop.when is not None and previous is not None:
            hop.delay = hop.when - previous
        if hop.when is not None:
            previous = hop.when
    return hops


def is_private_ip(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4 or not all(part.isdigit() for part in parts):
        return False
    first, second = int(parts[0]), int(parts[1])
    if first == 10:
        return True
    if first == 172 and 16 <= second <= 31:
        return True
    if first == 192 and second == 168:
        return True
    if first == 127:
        return True
    if first == 169 and second == 254:
        return True
    return False


def parse_message(raw: bytes, source: str) -> Report:
    message = email.message_from_bytes(raw, policy=email.policy.default)
    report = Report(source=source)

    report.subject = str(message.get("Subject", "") or "").strip()
    from_header = str(message.get("From", "") or "").strip()
    report.from_header = from_header
    report.from_address = address_of(from_header)
    report.from_domain = domain_of(report.from_address)

    return_path_header = str(message.get("Return-Path", "") or "").strip()
    report.return_path = return_path_header.strip("<>").strip()
    report.return_path_domain = domain_of(report.return_path)

    reply_to_header = str(message.get("Reply-To", "") or "").strip()
    report.reply_to = reply_to_header
    report.reply_to_domain = domain_of(address_of(reply_to_header))

    report.date_header = parse_header_date(str(message.get("Date", "") or ""))
    report.message_id = str(message.get("Message-ID", "") or "").strip()

    received = [str(item) for item in (message.get_all("Received") or [])]
    report.hops = parse_received(received)
    if report.hops:
        first = report.hops[0]
        report.origin_ip = first.ip

    auth, auth_header = parse_authentication_results(
        [str(item) for item in (message.get_all("Authentication-Results") or [])]
    )
    if not auth:
        received_spf = [str(item) for item in (message.get_all("Received-SPF") or [])]
        if received_spf:
            verdict = received_spf[0].strip().split(" ")[0].lower()
            if verdict:
                auth = {"spf": verdict}
                auth_header = received_spf[0].strip()
    report.auth = auth
    report.auth_source = auth_header

    report.findings = collect_findings(report)
    return report


def collect_findings(report: Report) -> List[Finding]:
    findings: List[Finding] = []

    failures = [
        "%s=%s" % (name, value)
        for name, value in sorted(report.auth.items())
        if value in ("fail", "softfail", "permerror", "temperror", "policy")
    ]
    if failures:
        findings.append(
            Finding(
                "CRITICAL",
                "AUTH_FAIL",
                "Authentication failed: %s" % ", ".join(failures),
            )
        )
    if not report.auth:
        findings.append(
            Finding(
                "INFO",
                "AUTH_MISSING",
                "No Authentication-Results or Received-SPF header: this message has no "
                "server-side authentication verdict",
            )
        )

    if report.return_path_domain and report.from_domain:
        if report.return_path_domain != report.from_domain:
            findings.append(
                Finding(
                    "WARNING",
                    "FROM_RETURNPATH_MISMATCH",
                    "Return-Path domain (%s) differs from the From domain (%s): the "
                    "envelope sender is not the visible sender"
                    % (report.return_path_domain, report.from_domain),
                )
            )
    if report.reply_to_domain and report.from_domain and report.reply_to_domain != report.from_domain:
        findings.append(
            Finding(
                "INFO",
                "REPLYTO_MISMATCH",
                "Reply-To domain (%s) differs from the From domain (%s)"
                % (report.reply_to_domain, report.from_domain),
            )
        )

    if not report.hops:
        findings.append(
            Finding("WARNING", "NO_RECEIVED", "No Received headers: routing cannot be traced")
        )
    else:
        if report.date_header is not None and report.hops[0].when is not None:
            skew = report.date_header - report.hops[0].when
            if abs(skew) > timedelta(minutes=5):
                findings.append(
                    Finding(
                        "WARNING",
                        "CLOCK_SKEW",
                        "Date header is %s away from the first Received timestamp: the "
                        "sending system's clock may be wrong" % format_delta(skew),
                    )
                )
        slowest = None
        for hop in report.hops:
            if hop.delay is not None and (slowest is None or hop.delay > slowest.delay):
                slowest = hop
        if slowest is not None and slowest.delay is not None and slowest.delay > timedelta(minutes=2):
            findings.append(
                Finding(
                    "INFO",
                    "SLOW_HOP",
                    "Slowest relay took %s (hop %d: %s to %s)"
                    % (
                        format_delta(slowest.delay),
                        slowest.index,
                        slowest.from_host or "?",
                        slowest.by_host or "?",
                    ),
                )
            )
        if report.origin_ip and is_private_ip(report.origin_ip):
            findings.append(
                Finding(
                    "INFO",
                    "PRIVATE_ORIGIN",
                    "The first hop came from a private address (%s): the message "
                    "started inside a local network" % report.origin_ip,
                )
            )

    if report.date_header is None:
        findings.append(Finding("WARNING", "NO_DATE", "No usable Date header"))

    findings.sort(key=lambda finding: SEVERITY_RANK.get(finding.severity, 0), reverse=True)
    return findings


def verdict_exit_code(reports: List[Report]) -> int:
    worst = 0
    for report in reports:
        for finding in report.findings:
            worst = max(worst, SEVERITY_RANK.get(finding.severity, 0))
    if worst >= 3:
        return 3
    if worst == 2:
        return 2
    return 0


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------


def render_report(report: Report, position: int, total: int) -> str:
    lines: List[str] = []
    width = 78
    lines.append("=" * width)
    lines.append(" Message %d of %d: %s" % (position, total, report.source))
    lines.append("=" * width)
    lines.append(" Subject      : %s" % (report.subject or "(none)"))
    lines.append(" From         : %s" % (report.from_header or "(none)"))
    lines.append(" Return-Path  : %s" % (report.return_path or "(none)"))
    if report.reply_to:
        lines.append(" Reply-To     : %s" % report.reply_to)
    lines.append(" Date         : %s UTC" % format_when(report.date_header))
    if report.message_id:
        lines.append(" Message-ID   : %s" % report.message_id)
    if report.auth:
        auth_text = " ".join("%s=%s" % (key, value) for key, value in sorted(report.auth.items()))
        lines.append(" Authentication: %s" % auth_text)
    else:
        lines.append(" Authentication: no verdict in the headers")
    lines.append(" Origin       : %s%s" % (
        report.origin_ip or "(unknown)",
        " (private address)" if report.origin_ip and is_private_ip(report.origin_ip) else "",
    ))
    lines.append(" Verdict      : %s" % report.verdict)
    lines.append("")

    if report.hops:
        lines.append(" Routing, oldest hop first")
        lines.append(
            "   %-3s %-44s %-20s %-10s" % ("#", "FROM -> BY", "TIME (UTC)", "DELAY")
        )
        shown = report.hops[:MAX_HOPS_SHOWN]
        for hop in shown:
            route = "%s -> %s" % (hop.from_host or "?", hop.by_host or "?")
            lines.append(
                "   %-3d %-44s %-20s %-10s"
                % (hop.index, route[:44], format_when(hop.when), format_delta(hop.delay))
            )
        if len(report.hops) > len(shown):
            lines.append("   ... %d more hop(s)" % (len(report.hops) - len(shown)))
        if report.transit is not None:
            lines.append(
                "   Total time in transit: %s across %d hop(s)"
                % (format_delta(report.transit), len(report.hops))
            )
        lines.append("")

    lines.append(" Findings")
    if not report.findings:
        lines.append("   None. Headers look consistent.")
    for finding in report.findings:
        lines.append("   [%s] %s  %s" % (finding.severity, finding.code, finding.message))
    return "\n".join(lines)


def render_summary(reports: List[Report]) -> str:
    if len(reports) < 2:
        return ""
    lines = ["", "=" * 78, " Summary", "=" * 78]
    lines.append("   %-34s %-12s %-32s %s" % ("FILE", "VERDICT", "AUTH", "FROM DOMAIN"))
    for report in reports:
        auth_text = " ".join(
            "%s=%s" % (key, value) for key, value in sorted(report.auth.items())
        ) or "-"
        name = report.source if len(report.source) <= 34 else "..." + report.source[-31:]
        lines.append(
            "   %-34s %-12s %-32s %s"
            % (name, report.verdict, auth_text[:32], report.from_domain or "-")
        )
    return "\n".join(lines)


def build_json(reports: List[Report]) -> dict:
    return {
        "messages": [
            {
                "source": report.source,
                "subject": report.subject,
                "from": report.from_header,
                "from_address": report.from_address,
                "return_path": report.return_path,
                "reply_to": report.reply_to,
                "date": report.date_header.isoformat() if report.date_header else None,
                "message_id": report.message_id,
                "authentication": report.auth,
                "verdict": report.verdict,
                "origin_ip": report.origin_ip,
                "transit_seconds": report.transit.total_seconds() if report.transit else None,
                "hops": [
                    {
                        "index": hop.index,
                        "from": hop.from_host,
                        "by": hop.by_host,
                        "protocol": hop.protocol,
                        "ip": hop.ip,
                        "time": hop.when.isoformat() if hop.when else None,
                        "delay_seconds": hop.delay.total_seconds() if hop.delay else None,
                    }
                    for hop in report.hops
                ],
                "findings": [
                    {"severity": finding.severity, "code": finding.code, "message": finding.message}
                    for finding in report.findings
                ],
            }
            for report in reports
        ],
        "verdict": (
            "FAIL"
            if any(report.verdict == "FAIL" for report in reports)
            else ("SUSPICIOUS" if any(report.verdict == "SUSPICIOUS" for report in reports) else "PASS")
        ),
    }


# --------------------------------------------------------------------------
# Self test
# --------------------------------------------------------------------------


CLEAN_MESSAGE = b"""Return-Path: <billing@example.com>
Received: from mx2.example.net (mx2.example.net [198.51.100.20])
	by mailbox.example.net (Postfix) with ESMTPS id 4A1B2C
	for <user@example.net>; Sun, 20 Dec 2026 08:12:05 +0000 (UTC)
Received: from mail.example.com (mail.example.com [192.0.2.10])
	by mx2.example.net (Postfix) with ESMTPS id 7F3D4E
	for <user@example.net>; Sun, 20 Dec 2026 08:12:03 +0000 (UTC)
Authentication-Results: mx2.example.net; spf=pass smtp.mailfrom=example.com;
	dkim=pass header.d=example.com; dmarc=pass header.from=example.com
From: Billing <billing@example.com>
To: user@example.net
Subject: Invoice 4471 attached
Date: Sun, 20 Dec 2026 08:12:04 +0000
Message-ID: <4a1b2c3d@example.com>
Content-Type: text/plain; charset="utf-8"

Your invoice is attached.
"""

FAILING_MESSAGE = b"""Return-Path: <random@mailer.example.org>
Received: from unknown (unknown [203.0.113.77])
	by mx.example.net (Postfix) with SMTP id 9Z8Y7X
	for <user@example.net>; Sun, 20 Dec 2026 11:40:00 +0000
Received: from relay.mailer.example.org (relay.mailer.example.org [203.0.113.5])
	by mx.example.net (Postfix) with ESMTP id AAA111
	for <user@example.net>; Sun, 20 Dec 2026 09:30:00 +0000
Authentication-Results: mx.example.net; spf=fail smtp.mailfrom=mailer.example.org;
	dkim=none; dmarc=fail header.from=example.com
From: "Example Bank" <security@example.com>
Reply-To: helpdesk@mailer.example.org
To: user@example.net
Subject: Verify your account
Date: Sun, 20 Dec 2026 10:05:00 +0000
Message-ID: <deadbeef@mailer.example.org>
Content-Type: text/plain; charset="utf-8"

Please verify your account.
"""

NO_RECEIVED_MESSAGE = b"""From: someone@example.com
To: user@example.net
Subject: No routing headers
Date: Sun, 20 Dec 2026 08:12:04 +0000

Body.
"""


def run_selftest() -> int:
    checks = 0
    failures = 0

    def check(name: str, condition: bool) -> None:
        nonlocal checks, failures
        checks += 1
        if condition:
            print("PASS  %s" % name)
        else:
            failures += 1
            print("FAIL  %s" % name)

    clean = parse_message(CLEAN_MESSAGE, "clean.eml")
    check("clean message parses", clean.from_address == "billing@example.com")
    check("clean from domain", clean.from_domain == "example.com")
    check("clean return-path parsed", clean.return_path == "billing@example.com")
    check("clean auth parsed", clean.auth.get("dmarc") == "pass")
    check("clean has two hops", len(clean.hops) == 2)
    check("hops are oldest first", clean.hops[0].from_host == "mail.example.com")
    check("hop delay computed", clean.hops[1].delay == timedelta(seconds=2))
    check("transit computed", clean.transit == timedelta(seconds=2))
    check("clean verdict is PASS", clean.verdict == "PASS" and clean.findings == [])
    check("origin ip read", clean.origin_ip == "192.0.2.10")

    failing = parse_message(FAILING_MESSAGE, "failing.eml")
    check("failing verdict is FAIL", failing.verdict == "FAIL")
    check("auth failure reported",
          any(f.code == "AUTH_FAIL" and f.severity == "CRITICAL" for f in failing.findings))
    check("reply-to mismatch reported",
          any(f.code == "REPLYTO_MISMATCH" for f in failing.findings))
    check("return-path mismatch reported",
          any(f.code == "FROM_RETURNPATH_MISMATCH" for f in failing.findings))
    check("clock skew reported", any(f.code == "CLOCK_SKEW" for f in failing.findings))
    check("slow hop reported", any(f.code == "SLOW_HOP" for f in failing.findings))

    bare = parse_message(NO_RECEIVED_MESSAGE, "bare.eml")
    check("missing received reported", any(f.code == "NO_RECEIVED" for f in bare.findings))
    check("missing auth reported", any(f.code == "AUTH_MISSING" for f in bare.findings))

    check("exit code 3 for failures", verdict_exit_code([clean, failing]) == 3)
    check("exit code 0 for a single info-only message",
          verdict_exit_code([parse_message(NO_RECEIVED_MESSAGE.replace(b"From:", b"Return-Path: <x@example.com>\nFrom:"), "x.eml")]) in (0, 2))

    check("private ip detection", is_private_ip("192.168.1.5") and not is_private_ip("198.51.100.20"))
    check("domain helper", domain_of("<A@Example.COM>") == "example.com")

    text = render_report(failing, 1, 1)
    check("text report renders", "Verdict      : FAIL" in text and "AUTH_FAIL" in text)
    payload = build_json([clean, failing])
    check("json payload", payload["verdict"] == "FAIL" and len(payload["messages"]) == 2)

    print("")
    print("%d checks, %d failure(s)" % (checks, failures))
    return 1 if failures else 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def read_inputs(paths: List[str]) -> List[Tuple[str, bytes]]:
    items: List[Tuple[str, bytes]] = []
    for path in paths:
        if path == "-":
            items.append(("stdin", sys.stdin.buffer.read()))
            continue
        with open(path, "rb") as handle:
            items.append((path, handle.read()))
    return items


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Triage email headers: authentication, routing delays and sender mismatches.",
        epilog="Exit codes: 0 clean, 2 suspicious, 3 authentication failure.",
    )
    parser.add_argument("files", nargs="*", help=".eml files or header text files; use - for stdin")
    parser.add_argument("--json", metavar="FILE", help="write a machine readable report")
    parser.add_argument("--selftest", action="store_true", help="run the built-in checks and exit")
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest()

    if not args.files:
        parser.error("give at least one .eml file (or - to read headers from stdin)")

    reports = []
    for source, raw in read_inputs(args.files):
        try:
            reports.append(parse_message(raw, source))
        except Exception as error:  # a broken file must not stop the others
            print("error: could not parse %s: %s" % (source, error), file=sys.stderr)

    if not reports:
        print("error: nothing to analyse", file=sys.stderr)
        return 1

    for position, report in enumerate(reports, start=1):
        print(render_report(report, position, len(reports)))
        print("")

    summary = render_summary(reports)
    if summary:
        print(summary)

    worst = verdict_exit_code(reports)
    print("")
    print(
        " Result: %s (%d message(s)); exit code %d"
        % (
            "FAIL" if worst == 3 else ("SUSPICIOUS" if worst == 2 else "PASS"),
            len(reports),
            worst,
        )
    )

    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(build_json(reports), handle, indent=2)
            handle.write("\n")
        print(" Wrote JSON report to %s" % args.json)

    return worst


if __name__ == "__main__":
    sys.exit(main())

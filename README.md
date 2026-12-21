# mail-header-triage

One Python file that reads an email's headers and tells you what a support desk needs
first: did SPF, DKIM and DMARC pass, which server did the message pass through and where
did it sit, and does the envelope sender match the From address. Works on saved `.eml`
files and on headers pasted from Outlook, Gmail or any other client.

Standard library only, so it runs anywhere Python 3.8+ runs, including a helpdesk
laptop with no packages installed.

## The problem

"Did you get my email?" and "why did this message go to spam?" are two of the most
common support tickets. The answer is almost always in the headers, but reading a
`Received` chain by hand is slow and easy to get wrong: the hops are in reverse order,
the timestamps are in different time zones, and the authentication verdicts are buried
in a long `Authentication-Results` line written by whichever server handled the message
last.

This tool reads the headers once and prints the three things that matter, in order:
authentication verdicts, the routing table oldest hop first with the delay between
hops, and a short list of findings.

## What it reports

| Code | Severity | Meaning |
| --- | --- | --- |
| `AUTH_FAIL` | critical | SPF, DKIM or DMARC returned fail, softfail or permerror |
| `FROM_RETURNPATH_MISMATCH` | warning | The envelope sender domain differs from the visible From domain |
| `CLOCK_SKEW` | warning | The Date header is more than 5 minutes away from the first Received timestamp |
| `NO_RECEIVED` | warning | No Received headers, so the routing cannot be traced |
| `NO_DATE` | warning | No usable Date header |
| `AUTH_MISSING` | info | No Authentication-Results and no Received-SPF header |
| `REPLYTO_MISMATCH` | info | Reply-To domain differs from the From domain |
| `SLOW_HOP` | info | A single relay hop took more than 2 minutes |
| `PRIVATE_ORIGIN` | info | The first hop came from a private address, so the message started inside a local network |

Each message gets a verdict: `PASS`, `SUSPICIOUS` (warnings only) or `FAIL` (any
critical finding). Exit codes: `0` pass, `2` suspicious, `3` authentication failure.

## Requirements

Python 3.8 or newer. Nothing else.

## Quick start

Save the message as `.eml` from your mail client, or copy the headers:

- Outlook: **File > Properties** (or **Message > View source**) and copy everything
  above the first blank line.
- Gmail: **Show original**, then copy from `Delivered-To:` down to the last header.
- Thunderbird: **View > Message Source**.

```bash
# one saved message
python3 mail_header_triage.py sample-spoofed.eml

# several at once, with a summary table
python3 mail_header_triage.py sample-clean.eml sample-spoofed.eml sample-headers.txt

# headers pasted from a ticket, straight from the clipboard
pbpaste | python3 mail_header_triage.py -
```

On Windows, `python mail_header_triage.py sample-spoofed.eml` or
`Get-Clipboard | python mail_header_triage.py -`.

`--json report.json` writes the same data for a ticket system or a script.

## Example output

From the included sample files, first two messages:

```
==============================================================================
 Message 1 of 3: sample-clean.eml
==============================================================================
 Subject      : Invoice 4471 for December
 From         : Example Billing <billing@example.com>
 Return-Path  : billing@example.com
 Date         : 2026-12-20 08:12:00 UTC
 Message-ID   : <4a1b2c3d-77e1@example.com>
 Authentication: dkim=pass dmarc=pass spf=pass
 Origin       : 10.0.4.11 (private address)
 Verdict      : PASS

 Routing, oldest hop first
   #   FROM -> BY                                   TIME (UTC)           DELAY
   1   app.example.com -> relay.example.com         2026-12-20 08:12:01  -
   2   relay.example.com -> mx2.example.net         2026-12-20 08:12:02  1s
   3   mx2.example.net -> mailbox.example.net       2026-12-20 08:12:05  3s
   Total time in transit: 4s across 3 hop(s)

 Findings
   [INFO] PRIVATE_ORIGIN  The first hop came from a private address (10.0.4.11): the message started inside a local network

==============================================================================
 Message 2 of 3: sample-spoofed.eml
==============================================================================
 Subject      : Action required: verify your account within 24 hours
 From         : Example Bank Security <security@example.com>
 Return-Path  : bounce-8831@mailer.example.org
 Reply-To     : verify@mailer.example.org
 Date         : 2026-12-20 10:58:00 UTC
 Message-ID   : <8831.9f2@mailer.example.org>
 Authentication: dkim=none dmarc=fail spf=fail
 Origin       : 203.0.113.77
 Verdict      : FAIL

 Routing, oldest hop first
   #   FROM -> BY                                   TIME (UTC)           DELAY
   1   unknown -> mx.example.net                    2026-12-20 09:12:44  -
   2   mx.example.net -> mailbox.example.net        2026-12-20 11:40:12  2.5 h
   Total time in transit: 2.5 h across 2 hop(s)

 Findings
   [CRITICAL] AUTH_FAIL  Authentication failed: dmarc=fail, spf=fail
   [WARNING] FROM_RETURNPATH_MISMATCH  Return-Path domain (mailer.example.org) differs from the From domain (example.com): the envelope sender is not the visible sender
   [WARNING] CLOCK_SKEW  Date header is 1.8 h away from the first Received timestamp: the sending system's clock may be wrong
   [INFO] REPLYTO_MISMATCH  Reply-To domain (mailer.example.org) differs from the From domain (example.com)
   [INFO] SLOW_HOP  Slowest relay took 2.5 h (hop 2: mx.example.net to mailbox.example.net)
```

And the summary when you pass several files:

```
   FILE                               VERDICT      AUTH                             FROM DOMAIN
   sample-clean.eml                   PASS         dkim=pass dmarc=pass spf=pass    example.com
   sample-spoofed.eml                 FAIL         dkim=none dmarc=fail spf=fail    example.com
   sample-headers.txt                 PASS         spf=pass                         example.com

 Result: FAIL (3 message(s)); exit code 3
```

## How it reads the data

- `Received` headers are shown oldest hop first, which is the order the message
  travelled. The topmost `Received` header in a raw message is the last server to
  handle it, so the tool reverses them before printing.
- The delay shown against a hop is the time between that hop and the one before it.
  Missing or unparseable timestamps leave the delay blank rather than guessing.
- The authentication verdicts come from the first `Authentication-Results` header,
  which is the one written by the server closest to the recipient. If that header is
  missing, `Received-SPF` is used for the SPF verdict alone.
- All times are shown in UTC so a chain across time zones lines up.
- `From` and `Return-Path` are compared by domain only. A different local part on the
  same domain (a bounce address like `bounce-123@example.com`) is normal and not
  flagged.
- A message with no findings at all is unusual: most legitimate mail still gets a
  `PRIVATE_ORIGIN` or nothing at all. Use the verdict, not the absence of findings.

## Limitations

- It reads headers only. It does not fetch the message, follow links, scan attachments
  or decide whether the content is malicious.
- Authentication results are what the receiving server wrote. A server that does not
  add `Authentication-Results` gives you nothing to read, which is reported as
  `AUTH_MISSING` rather than treated as a pass.
- Header text pasted by hand can lose line folding; the tool handles the common case
  but a saved `.eml` is always more reliable.
- The 2-minute slow-hop threshold is a starting point, not a standard. Legitimate
  greylisting delays run into minutes; change the constant if your mail flow is slow
  by design.

## License

MIT. See `LICENSE`.

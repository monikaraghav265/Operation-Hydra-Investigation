#!/usr/bin/env python3
"""Operation Hydra - timeline builder and IP correlation (coursework, simulated data).

Merges four evidence sources into one sorted timeline (timeline/timeline.csv):
  email headers (results/email_analysis.csv), mailbox audit log,
  browser history of WS-ACC-07, and bank transactions/freeze actions.
It also cross-checks every e-mail origin IP against the mailbox audit log,
which links the phishing sender to the account takeover.
Usage: python scripts/build_timeline.py
"""
import csv
from collections import defaultdict
from email.utils import parsedate_to_datetime
from datetime import timedelta, timezone
from pathlib import Path

IST = timezone(timedelta(hours=5, minutes=30))
OFFICE_IP = "203.0.113.10"
ev = []

for r in csv.DictReader(open("results/email_analysis.csv")):
    t = parsedate_to_datetime(r["date"]).astimezone(IST).strftime("%Y-%m-%d %H:%M:%S")
    ev.append((t, "EMAIL", r["file"], f"{r['subject']} | from {r['from']} | origin {r['origin_ip']} | {r['verdict']}"))

audit_ips = defaultdict(list)
for r in csv.DictReader(open("evidence/mailbox_audit_log.csv")):
    if r["client_ip"] != OFFICE_IP:
        audit_ips[r["client_ip"]].append(r["operation"])
    tag = "AUDIT" if r["client_ip"] == OFFICE_IP else "AUDIT-ANOMALY"
    ev.append((r["timestamp_ist"], tag, r["operation"], f"{r['client_ip']} ({r['country_sim']}) {r['user_agent']} | {r['details']}"))

for r in csv.DictReader(open("evidence/browser_history_WS-ACC-07.csv")):
    tag = "BROWSER-PHISH" if "m365-secure-verify" in r["url"] else "BROWSER"
    ev.append((r["visit_time_ist"], tag, r["transition"], f"{r['title']} | {r['url']}"))

for r in csv.DictReader(open("evidence/transactions.csv")):
    ev.append((r["timestamp_ist"], "TXN", r["txn_id"], f"{r['from_account']} -> {r['to_account']} Rs {int(r['amount_inr']):,} {r['channel']} {r['reference']}"))
for r in csv.DictReader(open("evidence/bank_freeze_actions.csv")):
    ev.append((r["timestamp_ist"], "FREEZE", r["account_id"], r["action"]))

ev.sort()
Path("timeline").mkdir(exist_ok=True)
with open("timeline/timeline.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["timestamp_ist", "source", "item", "description"]); w.writerows(ev)

out = ["IP CORRELATION: e-mail origin IPs vs mailbox audit log", "=" * 60]
for r in csv.DictReader(open("results/email_analysis.csv")):
    ip = r["origin_ip"]; ops = audit_ips.get(ip, [])
    out.append(f"{r['file']:42} origin {ip:14} -> " + (f"MATCH: {len(ops)} audit events ({', '.join(sorted(set(ops)))})" if ops else "no mailbox activity"))
Path("results/ip_correlation.txt").write_text("\n".join(out) + "\n")
print("\n".join(out)); print(f"\n{len(ev)} events written to timeline/timeline.csv")

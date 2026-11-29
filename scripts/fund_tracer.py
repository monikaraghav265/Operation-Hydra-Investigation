#!/usr/bin/env python3
"""Operation Hydra - fund tracer (coursework, simulated data).

Follows money forward from the victim account through mule layers using
transactions.csv + accounts.csv, then reconciles where every rupee ended up:
exit points (crypto / cash / gift cards) or balances still sitting in mule
accounts at freeze time (recoverable).
Usage: python scripts/fund_tracer.py evidence results
"""
import csv, sys
from collections import defaultdict, deque
from pathlib import Path

def lakh(x): return f"Rs {x/1e5:,.2f} lakh"

def main(ev, out):
    ev, out = Path(ev), Path(out)
    acc = {r["account_id"]: r for r in csv.DictReader(open(ev / "accounts.csv"))}
    tx = sorted(csv.DictReader(open(ev / "transactions.csv")), key=lambda r: r["timestamp_ist"])
    victim = next(a for a, r in acc.items() if r["role"] == "victim")
    graph, bal = defaultdict(list), defaultdict(int)
    for t in tx:
        a = int(t["amount_inr"]); graph[t["from_account"]].append(t)
        bal[t["from_account"]] -= a; bal[t["to_account"]] += a
    # breadth-first walk = layer (hop) number of each account
    hop, q = {victim: 0}, deque([victim])
    while q:
        u = q.popleft()
        for t in graph[u]:
            v = t["to_account"]
            if v not in hop: hop[v] = hop[u] + 1; q.append(v)
    lines = ["OPERATION HYDRA - FUND TRACE (simulated data)", "=" * 60]
    stolen = -bal[victim]
    lines.append(f"Total debited from victim {victim}: {lakh(stolen)}\n")
    lines.append("Transfers by hop:")
    for t in tx:
        lines.append(f"  [hop {hop[t['from_account']]}->{hop[t['to_account']]}] {t['timestamp_ist']} "
                     f"{t['txn_id']} {t['from_account']:9} -> {t['to_account']:9} {lakh(int(t['amount_inr'])):>18} {t['channel']}")
    # fastest pass-through time per mule account
    first_in, first_out = {}, {}
    for t in tx:
        first_out.setdefault(t["from_account"], t["timestamp_ist"])
        first_in.setdefault(t["to_account"], t["timestamp_ist"])
    from datetime import datetime as D
    f = "%Y-%m-%d %H:%M:%S"
    lines.append("\nMule accounts (layering):")
    summary = []
    for a in sorted(hop, key=lambda x: hop[x]):
        r = acc[a]
        if r["role"].startswith("mule"):
            dwell = int((D.strptime(first_out[a], f) - D.strptime(first_in[a], f)).total_seconds() // 60)
            lines.append(f"  {a} hop {hop[a]} | {r['bank_sim']} | opened {r['opened_on']} | first in->out {dwell} min"
                         f" | balance left {lakh(bal[a])}\n      KYC: {r['kyc_observation']}")
            summary.append([a, r["role"], hop[a], r["opened_on"], dwell, bal[a], "frozen/recoverable"])
        elif r["role"].startswith("exit"):
            summary.append([a, r["role"], hop[a], "", "", bal[a], "exited (lost unless traced)"])
    exits = {a: bal[a] for a in hop if acc[a]["role"].startswith("exit")}
    held = {a: bal[a] for a in hop if acc[a]["role"].startswith("mule") and bal[a] > 0}
    lines.append("\nReconciliation:")
    for a, v in exits.items(): lines.append(f"  EXIT  {a:9} {lakh(v):>18}  ({v/stolen:.1%})")
    for a, v in held.items():  lines.append(f"  HELD  {a:9} {lakh(v):>18}  ({v/stolen:.1%})")
    total = sum(exits.values()) + sum(held.values())
    lines.append(f"  Sum = {lakh(total)}  -> {'RECONCILED' if total == stolen else 'MISMATCH'}")
    lines.append(f"  Recoverable via freeze: {lakh(sum(held.values()))} ({sum(held.values())/stolen:.1%})")
    common = defaultdict(set)
    for r in acc.values():
        if "leaked HR file" in r["kyc_observation"]: common["identity from leaked HR file"].add(r["account_id"])
        if "device fingerprint" in r["kyc_observation"]: common["shared device fingerprint"].add(r["account_id"])
    lines.append("\nAttribution links:")
    for k, v in common.items(): lines.append(f"  {k}: {', '.join(sorted(v))}")
    (out / "fund_trace.txt").write_text("\n".join(lines) + "\n")
    with open(out / "fund_flow_summary.csv", "w", newline="") as fh:
        w = csv.writer(fh); w.writerow(["account", "role", "hop", "opened_on", "minutes_in_to_out", "final_balance_inr", "status"]); w.writerows(summary)
    print("\n".join(lines))

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "evidence", sys.argv[2] if len(sys.argv) > 2 else "results")

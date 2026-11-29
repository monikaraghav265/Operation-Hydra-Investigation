#!/usr/bin/env python3
"""Operation Hydra - draws figures/attack_chain.png and figures/money_flow.png.
The money-flow figure is built from evidence/transactions.csv, so it always
matches the fund tracer output. Requires matplotlib."""
import csv
from collections import defaultdict
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

def box(ax, x, y, w, h, text, fc, ec="#333", fs=8.5, bold=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08", fc=fc, ec=ec, lw=1.2))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, wrap=True,
            fontweight="bold" if bold else "normal")

def arrow(ax, x1, y1, x2, y2, label="", color="#444", t=0.5):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="-|>", color=color, lw=1.4))
    if label:
        ax.text(x1 + (x2 - x1) * t, y1 + (y2 - y1) * t, label, ha="center", fontsize=7.5, color="#222",
                bbox=dict(fc="white", ec="none", pad=0.5))

# ---------- Figure 1: attack chain ----------
steps = [
    ("1. Recon & setup\n03-05 Oct\nLook-alike domains,\nphish kit on 198.51.100.23", "#e8eef7"),
    ("2. Credential phishing\n06 Oct 10:42\nFake M365 'password\nexpiry' mail (E01)", "#fde2e1"),
    ("3. Account takeover\n06 Oct 10:58\nLogin 192.0.2.88,\nlegacy auth, no MFA", "#fde2e1"),
    ("4. Persistence & recon\n06-07 Oct\nHidden forward rule,\nHR + vendor files stolen", "#fff1d6"),
    ("5. Vendor spoofing\n12 Oct 16:05\nLook-alike domain mail\nnew bank A/c (E02)", "#fff1d6"),
    ("6. MD impersonation\n13 Oct 11:15\nSpoofed From, DMARC\nfail, urgency (E03)", "#fff1d6"),
    ("7. Fraudulent RTGS\n13 & 16 Oct\nRs 48 L + Rs 38 L\nto mule M1", "#e2f2e4"),
    ("8. Layering & cash-out\n13-17 Oct\nMules -> crypto,\nATM, gift cards", "#e2f2e4"),
]
fig, ax = plt.subplots(figsize=(11, 4.6)); ax.set_xlim(0, 11); ax.set_ylim(0, 4.6); ax.axis("off")
w, h = 2.35, 1.45
pos = [(0.25 + i * 2.7, 2.75) for i in range(4)] + [(0.25 + (3 - i) * 2.7, 0.55) for i in range(4)]
for (t, c), (x, y) in zip(steps, pos): box(ax, x, y, w, h, t, c)
for i in range(3): arrow(ax, pos[i][0] + w, pos[i][1] + h / 2, pos[i + 1][0], pos[i + 1][1] + h / 2)
arrow(ax, pos[3][0] + w / 2, pos[3][1], pos[4][0] + w / 2, pos[4][1] + h)
for i in range(4, 7): arrow(ax, pos[i][0], pos[i][1] + h / 2, pos[i + 1][0] + w, pos[i + 1][1] + h / 2)
ax.text(5.5, 4.45, "Operation Hydra - multi-vector attack chain (simulated case)", ha="center", fontsize=11, fontweight="bold")
ax.text(5.5, 0.18, "Red = initial access   Amber = spoofing / social engineering   Green = financial fraud", ha="center", fontsize=8, color="#555")
fig.savefig("figures/attack_chain.png", dpi=200, bbox_inches="tight"); plt.close(fig)

# ---------- Figure 2: money flow ----------
flows = defaultdict(int); bal = defaultdict(int)
for r in csv.DictReader(open("evidence/transactions.csv")):
    a = int(r["amount_inr"]); flows[(r["from_account"], r["to_account"])] += a
    bal[r["from_account"]] -= a; bal[r["to_account"]] += a
P = {"VAE-0001": (0.3, 2.6), "M1-7731": (3.0, 2.6), "M2-5520": (5.8, 4.3), "M3-6814": (5.8, 2.6), "M4-9032": (5.8, 0.9),
     "ATM-CASH": (8.7, 4.3), "CX-HOT1": (8.7, 2.6), "GC-MERCH": (8.7, 0.9)}
lab = {"VAE-0001": "Victim\nVardhan Agro\nFictBank A", "M1-7731": "Mule tier-1\nM1-7731\n(fake 'Kesar')",
       "M2-5520": "Mule M2-5520", "M3-6814": "Mule M3-6814", "M4-9032": "Mule M4-9032\n(shell firm)",
       "CX-HOT1": "VDA exchange\n(crypto)", "ATM-CASH": "ATM cash", "GC-MERCH": "Gift cards"}
col = {"VAE-0001": "#dbe7f5", "CX-HOT1": "#f6d6d6", "ATM-CASH": "#f6d6d6", "GC-MERCH": "#f6d6d6"}
fig, ax = plt.subplots(figsize=(11, 5.6)); ax.set_xlim(0, 11); ax.set_ylim(0, 5.6); ax.axis("off")
bw, bh = 1.9, 0.95
for k, (x, y) in P.items():
    t = lab[k] + (f"\nfrozen Rs {bal[k]/1e5:.1f} L" if bal[k] > 0 and k.startswith("M") else "")
    if k in ("CX-HOT1", "ATM-CASH", "GC-MERCH"): t += f"\nRs {bal[k]/1e5:.1f} L"
    box(ax, x, y, bw, bh, t, col.get(k, "#fff1d6" if bal[k] == 0 else "#e2f2e4"), fs=8)
for (s, d), a in flows.items():
    (x1, y1), (x2, y2) = P[s], P[d]
    t = 0.3 if d in ("CX-HOT1", "ATM-CASH", "GC-MERCH") else 0.5
    arrow(ax, x1 + bw, y1 + bh / 2, x2, y2 + bh / 2, f"Rs {a/1e5:.1f} L", t=t)
ax.text(5.5, 5.45, "Fund trail of Rs 86 lakh (generated from transactions.csv)", ha="center", fontsize=11, fontweight="bold")
ax.text(5.5, 0.25, "Green = balance frozen on 20 Oct (recoverable Rs 35 L)   Amber = mule emptied before freeze   Red = exit points (Rs 51 L)", ha="center", fontsize=8, color="#555")
fig.savefig("figures/money_flow.png", dpi=200, bbox_inches="tight"); plt.close(fig)
print("figures written")

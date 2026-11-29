# Operation Hydra: Phishing, Spoofing & Financial Fraud Investigation

**Author:** Monika Raghav | **Roll No.:** 2301420010
**Course:** Cyber Crime and Digital Forensics, Unit 2: Types of Cyber Crimes

> **Simulated case.** The company (Vardhan Agro Exports Pvt. Ltd.), people, domains (`*.example`),
> IP addresses (RFC 5737 documentation ranges), bank accounts and transactions are all fictional
> and were created for this assignment.

## Case in one paragraph

A fake Microsoft 365 "password expiry" e-mail stole the password of an accounts executive. The attacker
logged in through legacy IMAP (no MFA), hid a forwarding rule in the mailbox, and stole HR KYC records and
the vendor bank list. Using a look-alike vendor domain and a spoofed e-mail in the Managing Director's name,
they convinced the executive to pay **Rs 86 lakh** to a mule account. The money was layered through four mule
accounts (two opened with identities from the stolen HR file) into crypto, ATM cash and gift cards.
**Rs 35 lakh (40.7%)** was frozen after the 1930 / NCRP complaint.

## Repository layout

| Path | Contents |
|---|---|
| `report/Operation_Hydra_Investigation_Report.pdf` | Full forensic report (6 key areas, MITRE ATT&CK, Indian law) |
| `evidence/emails/` | 3 malicious e-mails + 1 genuine baseline e-mail (`.eml` with full headers) |
| `evidence/mailbox_audit_log.csv` | Microsoft 365 audit events for the compromised mailbox |
| `evidence/browser_history_WS-ACC-07.csv` | Chrome history of the victim's workstation |
| `evidence/transactions.csv`, `accounts.csv`, `bank_freeze_actions.csv` | Bank trail, mule-account KYC notes, freeze actions |
| `evidence/chain_of_custody.csv` | Evidence register |
| `scripts/` | Python analysis scripts (see below) |
| `results/` | Script outputs (header analysis, IP correlation, fund trace) |
| `timeline/timeline.csv` | 53-event merged timeline from all sources |
| `iocs/iocs.csv` | Indicators of compromise |
| `figures/` | Attack-chain and money-flow diagrams |
| `SHA256SUMS.txt` | Hashes of every file for integrity checking |

## Run the analysis

Python 3.9+ is enough for the analysis scripts (standard library only). `make_figures.py` needs matplotlib.

```bash
pip install -r scripts/requirements.txt          # only for figures
python scripts/email_header_analyzer.py evidence/emails results/email_analysis.csv
python scripts/build_timeline.py                 # timeline + IP correlation
python scripts/fund_tracer.py evidence results   # money trail + reconciliation
python scripts/make_figures.py                   # redraw figures
```

## Key findings

1. **Phishing (E01):** link text shows `portal.office.com` but the real target is `m365-secure-verify.example`; sent from `192.0.2.88`.
2. **Spoofing:** E02 uses look-alike domain `kesar-logistics.example` (edit distance 1); E03 forges the MD's address (SPF softfail, DMARC fail, Reply-To diverted).
3. **Unauthorised access:** `192.0.2.88` logged into the mailbox about 6 minutes after the click, created a hidden forwarding rule and downloaded HR and vendor files; `192.0.2.131` deleted evidence.
4. **Correlation:** the IPs that sent the malicious e-mails are the same IPs found in the mailbox audit log.
5. **Fund trace:** Rs 86 L = 41.5 L crypto + 6.5 L cash + 3 L gift cards + 35 L frozen (reconciled by script).

## Verify integrity

```bash
sha256sum -c SHA256SUMS.txt                       # Linux / macOS / Git Bash
```
On Windows PowerShell: `Get-FileHash <file> -Algorithm SHA256`.

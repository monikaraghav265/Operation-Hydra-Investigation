#!/usr/bin/env python3
"""Operation Hydra - email header analyzer (coursework, simulated data).

Reads every .eml file in a folder and reports, for each message:
  * origin IP = the IP that connected to OUR mail server (trust boundary)
  * SPF / DKIM / DMARC verdicts from Authentication-Results
  * From vs Return-Path vs Reply-To domain mismatches
  * look-alike domains (edit distance to known-good domains)
  * links whose visible text differs from the real target (href)
  * SHA-256 of every attachment
Usage: python scripts/email_header_analyzer.py evidence/emails results/email_analysis.csv
"""
import csv, email, hashlib, ipaddress, re, sys
from email import policy
from pathlib import Path

OUR_MX = "mx1.vardhanagro.example"
KNOWN_GOOD = ["vardhanagro.example", "kesarlogistics.example", "office.com", "microsoft.com"]

RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]

def internal(ip):
    """True for LAN/loopback hops. Note: Python's is_private also marks the
    documentation ranges (192.0.2.x etc.) used in this simulated dataset, so we
    check RFC 1918 explicitly instead."""
    a = ipaddress.ip_address(ip)
    return any(a in n for n in RFC1918)

def dom(addr):
    m = re.search(r"@([\w.-]+)", addr or "")
    return m.group(1).lower() if m else ""

def lev(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]

def lookalike(d):
    for g in KNOWN_GOOD:
        if d != g and lev(d, g) <= 2:
            return g
    return ""

def origin_ip(received):
    """Return the public IP recorded by our own MX (first external hop)."""
    for h in received:                      # top-most header first
        h1 = " ".join(h.split())
        if f"by {OUR_MX}" in h1:
            for ip in re.findall(r"\[(\d+\.\d+\.\d+\.\d+)\]", h1):
                if not internal(ip):
                    return ip
    return ""

def all_ips(received):
    ips = []
    for h in received:
        ips += re.findall(r"(\d{1,3}(?:\.\d{1,3}){3})", h)
    return ips

def auth(res, key):
    m = re.search(key + r"=(\w+)", res or "")
    return m.group(1) if m else "missing"

def main(folder, out):
    rows = []
    for p in sorted(Path(folder).glob("*.eml")):
        msg = email.message_from_bytes(p.read_bytes(), policy=policy.default)
        rec = msg.get_all("Received", [])
        ar = " ".join(str(msg.get("Authentication-Results", "")).split())
        frm, rp, rt = str(msg.get("From", "")), str(msg.get("Return-Path", "")), str(msg.get("Reply-To", ""))
        fd, rpd, rtd = dom(frm), dom(rp), dom(rt)
        flags = []
        spf, dkim, dmarc = auth(ar, "spf"), auth(ar, "dkim"), auth(ar, "dmarc")
        if spf not in ("pass",): flags.append(f"SPF {spf}")
        if dkim != "pass": flags.append("no valid DKIM")
        if dmarc == "fail": flags.append("DMARC fail - From domain spoofed")
        if rpd and rpd != fd: flags.append(f"Return-Path domain {rpd} != From {fd}")
        if rtd and rtd != fd: flags.append(f"Reply-To diverted to {rtd}")
        la = lookalike(fd)
        if la: flags.append(f"look-alike of {la}")
        links, atts = [], []
        for part in msg.walk():
            ctype = part.get_content_type()
            if part.get_filename():
                h = hashlib.sha256(part.get_payload(decode=True)).hexdigest()
                atts.append(f"{part.get_filename()} sha256={h}")
            elif ctype == "text/html":
                for href, text in re.findall(r'href="([^"]+)"[^>]*>([^<]+)<', part.get_content()):
                    hd = re.sub(r"^https?://", "", href).split("/")[0]
                    td = re.sub(r"^https?://", "", text).split("/")[0]
                    links.append(href)
                    if td and hd != td:
                        flags.append(f"link text shows {td} but goes to {hd}")
        private = [i for i in all_ips(rec) if internal(i)]
        rows.append({
            "file": p.name, "date": msg.get("Date"), "subject": msg.get("Subject"),
            "from": frm, "return_path": rp, "reply_to": rt, "origin_ip": origin_ip(rec),
            "internal_hops_ignored": ";".join(sorted(set(private))),
            "spf": spf, "dkim": dkim, "dmarc": dmarc, "x_mailer": msg.get("X-Mailer", ""),
            "links": ";".join(links), "attachments": ";".join(atts),
            "verdict": "SUSPICIOUS" if flags else "CLEAN (baseline)", "flags": " | ".join(flags)})
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    for r in rows:
        print(f"\n== {r['file']}  [{r['verdict']}]")
        for k in ("from", "return_path", "reply_to", "origin_ip", "spf", "dkim", "dmarc", "x_mailer"):
            print(f"   {k:12}: {r[k]}")
        for fl in r["flags"].split(" | ") if r["flags"] else []:
            print(f"   ! {fl}")
        if r["attachments"]: print(f"   attachment : {r['attachments']}")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "evidence/emails",
         sys.argv[2] if len(sys.argv) > 2 else "results/email_analysis.csv")

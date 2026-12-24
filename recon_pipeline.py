#!/usr/bin/env python3
"""
Quick wrapper around Nmap to pull open services out of XML,
flag risky ports, and dump CSV/JSON/Markdown notes for triage.
Only use on lab VMs you own (ex: Metasploitable2 host-only).
"""

import argparse
import csv
import json
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

# Ports I usually double-check first during network VA
PORT_NOTES = {
    "21": ("High", "FTP open - check anon login, banner version, cleartext creds"),
    "22": ("Medium", "SSH open - check version, auth methods, root login"),
    "23": ("Critical", "Telnet open - cleartext admin, disable and use SSH"),
    "25": ("Medium", "SMTP open - check open relay / VRFY"),
    "53": ("Medium", "DNS open - try AXFR zone transfer"),
    "80": ("Medium", "HTTP open - check headers, dirs, outdated stack"),
    "139": ("High", "NetBIOS/SMB - check null session and shares"),
    "445": ("High", "SMB - check SMBv1, anonymous shares, signing"),
    "1524": ("Critical", "Bind shell/ingreslock port - common lab backdoor"),
    "2049": ("High", "NFS - check showmount -e"),
    "3306": ("High", "MySQL exposed - check bind address and weak creds"),
    "3389": ("High", "RDP exposed - check NLA and lockout/VPN"),
    "5432": ("High", "Postgres exposed - restrict access and check auth"),
    "5900": ("High", "VNC exposed - check weak password / encryption"),
    "6379": ("Critical", "Redis exposed - check if auth is disabled"),
    "8080": ("Medium", "Alt HTTP - look for admin panels like Tomcat"),
}


def run_nmap(target, xml_out, full_ports=False):
    nmap_path = shutil.which("nmap")
    if not nmap_path:
        sys.exit("nmap not found in PATH. Install it first or run with --parse-only.")

    cmd = [nmap_path, "-sV", "-sC", "-Pn", "-T4"]
    if full_ports:
        cmd.append("-p-")
    cmd += ["-oX", str(xml_out), target]

    print("Running:", " ".join(cmd))
    subprocess.run(cmd, check=True)


def parse_xml(xml_file):
    if not xml_file.exists():
        sys.exit(f"File not found: {xml_file}")

    root = ET.parse(xml_file).getroot()
    results = []

    for host in root.findall("host"):
        state = host.find("status")
        if state is not None and state.get("state") != "up":
            continue

        ip = "unknown"
        for addr in host.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                ip = addr.get("addr", "unknown")
                break

        for port in host.findall("./ports/port"):
            pstate = port.find("state")
            if pstate is None or pstate.get("state") != "open":
                continue

            port_num = port.get("portid", "")
            proto = port.get("protocol", "")

            svc = port.find("service")
            svc_name = svc.get("name", "") if svc is not None else ""
            prod = svc.get("product", "") if svc is not None else ""
            ver = svc.get("version", "") if svc is not None else ""
            extra = svc.get("extrainfo", "") if svc is not None else ""
            full_ver = " ".join(x for x in (prod, ver, extra) if x).strip() or "unknown"

            # Grab short NSE script lines if any ran
            scripts = []
            for s in port.findall("script"):
                out = (s.get("output") or "").replace("\n", " ").strip()
                if out:
                    scripts.append(f"{s.get('id', '')}: {out[:100]}")

            prio, note = PORT_NOTES.get(port_num, ("Review", "Check if this port needs to be open and verify version"))
            results.append({
                "ip": ip,
                "port": int(port_num) if port_num.isdigit() else port_num,
                "proto": proto,
                "service": svc_name,
                "version": full_ver,
                "priority": prio,
                "note": note,
                "nse": " | ".join(scripts),
            })

    results.sort(key=lambda x: (x["ip"], x["port"] if isinstance(x["port"], int) else 99999))
    return results


def save_reports(rows, out_dir, label):
    out_dir.mkdir(parents=True, exist_ok=True)
    cols = ["ip", "port", "proto", "service", "version", "priority", "note", "nse"]

    with open(out_dir / "services.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)

    (out_dir / "services.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")

    md = [
        f"# Recon notes - {label}",
        "",
        f"Generated on {datetime.now().strftime('%Y-%m-%d %H:%M')} ({len(rows)} open services)",
        "",
        "Priority tags here are just quick starting points. Always double-check against OpenVAS/Nessus and verify manually.",
        "",
        "| IP | Port | Proto | Service | Version | Priority | Notes |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        md.append(f"| {r['ip']} | {r['port']} | {r['proto']} | {r['service']} | {r['version']} | {r['priority']} | {r['note']} |")

    (out_dir / "report.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"Done. Found {len(rows)} open service(s). Saved outputs in {out_dir}")


def main():
    ap = argparse.ArgumentParser(description="Nmap XML parser & triage helper (lab use only)")
    grp = ap.add_mutually_exclusive_group(required=True)
    grp.add_argument("--target", help="Lab IP/hostname to scan")
    grp.add_argument("--parse-only", help="Existing Nmap XML file to parse")
    ap.add_argument("--full-ports", action="store_true", help="Pass -p- to scan all TCP ports")
    ap.add_argument("--out", default="scan_out", help="Folder for outputs (default: scan_out)")
    args = ap.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.parse_only:
        xml_path = Path(args.parse_only)
        label = xml_path.name
    else:
        xml_path = out_dir / "nmap_scan.xml"
        run_nmap(args.target, xml_path, args.full_ports)
        label = args.target

    rows = parse_xml(xml_path)
    save_reports(rows, out_dir, label)


if __name__ == "__main__":
    main()

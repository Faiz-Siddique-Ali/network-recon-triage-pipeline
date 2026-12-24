# Network Recon & Vulnerability Triage Script

Built this small Python script while learning network VA so I don't have to manually copy-paste Nmap results into spreadsheets every time. It wraps Nmap, reads the XML output, flags common risky ports I want to inspect first, and saves CSV, JSON, and Markdown notes.

Only run this on your own isolated lab VMs (I used a Host-Only setup with Metasploitable2).

## What's in here
- `recon_pipeline.py` - main script (Python 3 stdlib only, no pip installs needed)
- `samples/demo_nmap_sample.xml` - sample XML file for testing `--parse-only` (swap this out with a real lab scan)
- `report/VA_Triage_Report_Template.html` - clean report layout I fill in after checking OpenVAS/Nessus alerts and export to PDF

## How to run

Test parsing without scanning anything:
```bash
python recon_pipeline.py --parse-only samples/demo_nmap_sample.xml --out demo_out
```

Scan a local lab VM:
```bash
python recon_pipeline.py --target 192.168.56.101 --out scan_out
```

Scan all 65,535 TCP ports:
```bash
python recon_pipeline.py --target 192.168.56.101 --full-ports --out scan_out_full
```

## My triage flow
1. Run the script on the lab VM to get `services.csv`, `services.json`, and `report.md`.
2. Run OpenVAS or Nessus Essentials on the same IP.
3. Manually verify the top alerts instead of trusting scanner banners (check backported patches, reachability, safe PoCs).
4. Write down what's confirmed vs false positive in the report template and print to PDF.

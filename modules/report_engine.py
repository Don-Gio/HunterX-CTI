import json
from pathlib import Path

REPORT_DIR = Path("reports")
REPORT_DIR.mkdir(exist_ok=True)

def generate_json_report(url, vt_result, us_result, certs, passive_subdomains=[]):
    data = {
        "target": url,
        "virustotal": vt_result,
        "urlscan": us_result,
        "certificates": certs,
        "passive_subdomains": passive_subdomains
    }
    path = REPORT_DIR / f"{url.replace('://','_').replace('/','_')}_report.json"
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    return path

def generate_markdown_report(url, vt_result, us_result, certs, passive_subdomains=[]):
    path = REPORT_DIR / f"{url.replace('://','_').replace('/','_')}_report.md"
    with open(path, "w") as f:
        f.write(f"# Hunter X CTI Report : {url}\n\n")
        f.write("## VirusTotal\n```\n" + json.dumps(vt_result, indent=2) + "\n```\n\n")
        f.write("## URLScan.io\n```\n" + json.dumps(us_result, indent=2) + "\n```\n\n")
        f.write("## Certificates\n")
        for cert in certs:
            f.write(f"- {cert.get('name_value')} | {cert.get('issuer_name')} | {cert.get('not_before')}\n")
        f.write("\n## Passive DNS Subdomains\n")
        for sub in passive_subdomains:
            f.write(f"- {sub}\n")
    return path
#!/usr/bin/env python3
import argparse
import concurrent.futures
from rich.console import Console
from rich.table import Table
from modules.url_scan import scan_urlscan
from modules.virustotal_scan import scan_virustotal
from modules.cert_check import check_certificate
from modules.passive_dns import passive_dns_lookup, start_certstream_thread
from modules.report_engine import generate_json_report, generate_markdown_report

console = Console()

def analyze_target(url):
    console.rule(f"[bold cyan]Hunter X CTI : Analyse de {url}[/bold cyan]")

    results = {}

    # Multithreading pour accélérer les scans
    with concurrent.futures.ThreadPoolExecutor() as executor:
        future_vt = executor.submit(scan_virustotal, url)
        future_us = executor.submit(scan_urlscan, url)
        future_cert = executor.submit(check_certificate, url)
        future_dns = executor.submit(passive_dns_lookup, url)

        results['virustotal'] = future_vt.result()
        results['urlscan'] = future_us.result()
        results['certificates'] = future_cert.result()
        results['passive_subdomains'] = future_dns.result()

    # Affichage Rich
    console.print("[bold yellow]1️⃣ VirusTotal Scan[/bold yellow]")
    console.print(results['virustotal'])

    console.print("[bold yellow]2️⃣ URLScan.io Scan[/bold yellow]")
    console.print(results['urlscan'])

    console.print("[bold yellow]3️⃣ Analyse des certificats TLS[/bold yellow]")
    for cert in results['certificates']:
        console.print(f"- Émis pour : {cert.get('name_value')} | Émetteur : {cert.get('issuer_name')} | Date : {cert.get('not_before')}")

    console.print("[bold yellow]4️⃣ Passive DNS Subdomains[/bold yellow]")
    console.print(results['passive_subdomains'])

    # Lancement CertStream en arrière-plan pour détecter les sous-domaines éphémères
    def certstream_callback(subdomain):
        console.print(f"[bold magenta]⚡ Nouveau sous-domaine détecté : {subdomain}[/bold magenta]")

    start_certstream_thread(certstream_callback, filter_domain=url)

    # Génération des rapports
    generate_json_report(url, results['virustotal'], results['urlscan'], results['certificates'], results['passive_subdomains'])
    generate_markdown_report(url, results['virustotal'], results['urlscan'], results['certificates'], results['passive_subdomains'])

    console.print("[bold green]✅ Rapports JSON et Markdown générés avec succès ![/bold green]")

def main():
    parser = argparse.ArgumentParser(description="Hunter X CTI - Analyse proactive de liens mobiles et sous-domaines éphémères")
    parser.add_argument("url", help="URL cible à analyser")
    args = parser.parse_args()
    analyze_target(args.url)

if __name__ == "__main__":
    main()
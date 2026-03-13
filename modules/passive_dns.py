#!/usr/bin/env python3
import requests
import websocket
import json
import threading

CERTSTREAM_URL = "wss://certstream.calidog.io/"

def passive_dns_lookup(domain):
    """
    Recherche passive DNS via des API publiques (exemple: SecurityTrails)
    Remplace YOUR_API_KEY par ta clé.
    """
    API_KEY = "YOUR_SECURITYTRAILS_API_KEY"
    url = f"https://api.securitytrails.com/v1/domain/{domain}/subdomains"
    headers = {"APIKEY": API_KEY}
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            return [f"{sub}.{domain}" for sub in response.json().get("subdomains",[])]
    except Exception as e:
        return {"error": str(e)}
    return []

def certstream_listener(callback, filter_domain=None):
    """
    Écoute le flux CertStream pour détecter les nouveaux certificats
    """
    def on_message(ws, message):
        data = json.loads(message)
        if "data" in data and "leaf_cert" in data["data"]:
            domains = data["data"]["leaf_cert"].get("all_domains", [])
            for d in domains:
                if filter_domain and filter_domain in d:
                    callback(d)
                elif not filter_domain:
                    callback(d)

    ws = websocket.WebSocketApp(CERTSTREAM_URL, on_message=on_message)
    ws.run_forever()

def start_certstream_thread(callback, filter_domain=None):
    thread = threading.Thread(target=certstream_listener, args=(callback, filter_domain))
    thread.daemon = True
    thread.start()
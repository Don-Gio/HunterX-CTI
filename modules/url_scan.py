import requests
URLSCAN_API = "https://urlscan.io/api/v1/scan/"

def scan_urlscan(url):
    try:
        payload = {"url": url, "public": "on"}
        response = requests.post(URLSCAN_API, json=payload)
        return response.json() if response.status_code == 200 else {"error": "URLScan failed"}
    except Exception as e:
        return {"error": str(e)}
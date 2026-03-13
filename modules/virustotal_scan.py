import requests
VIRUSTOTAL_API = "YOUR_VIRUSTOTAL_API_KEY"

def scan_virustotal(url):
    try:
        headers = {"x-apikey": VIRUSTOTAL_API}
        response = requests.get(f"https://www.virustotal.com/api/v3/urls/{url}", headers=headers)
        return response.json() if response.status_code == 200 else {"error": "VT failed"}
    except Exception as e:
        return {"error": str(e)}
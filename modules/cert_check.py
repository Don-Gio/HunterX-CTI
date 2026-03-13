import requests

def check_certificate(url):
    domain = url.split("//")[-1].split("/")[0]
    try:
        response = requests.get(f"https://crt.sh/?q={domain}&output=json")
        if response.status_code == 200:
            certs = response.json()
            return sorted(certs, key=lambda x: x.get("not_before",""), reverse=True)[:5]
    except:
        return []
import requests
from logger import log_debug, log_error

# Header per simulare un browser ed evitare blocchi/rate-limiting
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NanobotSOC/3.0"
}

# -------------------------------
# ASN LOOKUP (ip-api.com)
# -------------------------------

def lookup_asn(ip):
    try:
        # Aumentato timeout a 10s per maggiore resilienza
        url = f"http://ip-api.com/json/{ip}?fields=status,country,isp,as,query"
        r = requests.get(url, headers=HEADERS, timeout=10)
        data = r.json()
        log_debug(f"[DEBUG] ASN lookup response: {data}")

        if data.get("status") != "success":
            return {
                "ip": ip,
                "asn": "Unknown",
                "isp": "Unknown",
                "country": "Unknown"
            }

        return {
            "ip": data.get("query"),
            "asn": data.get("as"),
            "isp": data.get("isp"),
            "country": data.get("country")
        }

    except Exception as e:
        log_error(f"Errore lookup ASN per {ip}: {e}")
        return {
            "ip": ip,
            "asn": "Unknown",
            "isp": "Unknown",
            "country": "Unknown"
        }


# -------------------------------
# WHOIS (IP + DOMINIO)
# -------------------------------

def lookup_whois(value):
    try:
        # WHOIS IP → RIPEstat
        if value.count(".") == 3:
            url = f"https://stat.ripe.net/data/whois/data.json?resource={value}"
            # Aumentato timeout a 30s perché RIPE NCC è spesso congestionato
            r = requests.get(url, headers=HEADERS, timeout=30)
            r.raise_for_status()
            data = r.json()

            records = data.get("data", {}).get("records", [])
            text_parts = []

            for block in records:
                for entry in block:
                    k = entry.get('key')
                    v = entry.get('value')
                    if k and v:
                        text_parts.append(f"{k}: {v}")

            text = "\n".join(text_parts)
            log_debug(f"[DEBUG] WHOIS IP response length: {len(text)}")
            
            return text if text.strip() else f"Nessun record WHOIS trovato per {value}."

        # WHOIS dominio → freeaiapi
        if "." not in value:
            return "Dominio non valido."

        # Gestione domini complessi (es. .com.br, .co.uk)
        parts = value.split(".")
        if len(parts) >= 2:
            name = parts[0]
            suffix = ".".join(parts[1:])
            url = f"https://whois.freeaiapi.xyz/?name={name}&suffix={suffix}"
            r = requests.get(url, headers=HEADERS, timeout=20)
            text = r.text

            log_debug(f"[DEBUG] WHOIS domain response length: {len(text)}")
            return text
        else:
            return "Formato dominio non supportato."

    except Exception as e:
        log_error(f"Errore WHOIS per {value}: {e}")
        # Ritorno l'errore stringato per debug lato Telegram
        return f"ERRORE_CONNESSIONE: {str(e)}"


# -------------------------------
# IOC DETECTION (ip / domain / hash)
# -------------------------------

def detect_ioc(ioc):
    if not ioc:
        return "unknown"
        
    ioc = ioc.strip()

    # IP check semplice
    if ioc.count(".") == 3:
        # Verifica se sono tutti numeri (grossolana ma veloce)
        if all(c.isdigit() or c == "." for c in ioc):
            return "ip"

    # Domain check
    if "." in ioc and " " not in ioc:
        return "domain"

    # Hash check (md5/sha1/sha256)
    if len(ioc) in [32, 40, 64] and all(c in "0123456789abcdefABCDEF" for c in ioc):
        return "hash"

    return "unknown"

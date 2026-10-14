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
        import os
        import geoip2.database
        
        db_path = "/usr/share/GeoIP/GeoLite2-ASN.mmdb"
        if not os.path.exists(db_path):
            db_path = "/opt/nanobot/data/GeoLite2-ASN.mmdb"
            
        asn_str = "Unknown"
        isp_str = "Unknown"
        country_str = "Unknown"

        # 1. Lookup ASN
        with geoip2.database.Reader(db_path) as reader:
            try:
                response = reader.asn(ip)
                if response:
                    asn_num = response.autonomous_system_number
                    org = response.autonomous_system_organization
                    if asn_num and org:
                        asn_str = f"AS{asn_num} {org}"
                        isp_str = org
            except Exception:
                pass

        # 2. Lookup Country (usando il DB City o Country locale se disponibile)
        city_db_path = "/usr/share/GeoIP/GeoLite2-City.mmdb"
        if not os.path.exists(city_db_path):
            city_db_path = "/opt/nanobot/data/GeoLite2-City.mmdb"

        with geoip2.database.Reader(city_db_path) as reader:
            try:
                response = reader.city(ip)
                if response and response.country and response.country.name:
                    country_str = response.country.name
            except Exception:
                pass

        log_debug(f"[DEBUG] Local MaxMind ASN/Country lookup for {ip}: {asn_str} / {country_str}")

        return {
            "ip": ip,
            "asn": asn_str,
            "isp": isp_str,
            "country": country_str
        }

    except Exception as e:
        log_error(f"Errore lookup ASN locale per {ip}: {e}")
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

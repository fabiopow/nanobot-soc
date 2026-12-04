import nmap
import logging
import json
import os
import subprocess
import requests
import time
from modules.secret_loader import get_secret
from modules.wazuh_audit_helper import get_wazuh_vulnerabilities, is_private_ip

# Configurazione Percorsi e API
EVE_PATH = "/var/log/suricata/eve.json"
# API Key AbuseIPDB integrata come da tua richiesta
ABUSEIPDB_API_KEY = get_secret("ABUSEIPDB")

# Cache globale per la Threat Intelligence (URLHaus)
threat_cache = {
    "domains": set(),
    "last_updated": 0
}

# Cache per AbuseIPDB per risparmiare crediti API
ip_threat_cache = {}

class LANScanner:
    def __init__(self):
        try:
            self.nm = nmap.PortScanner()
        except nmap.PortScannerError:
            logging.error("❌ Nmap non trovato nel PATH di sistema.")
        except:
            logging.error("❌ Errore imprevisto nell'inizializzazione di Nmap.")

    def scan_host(self, target):
        """Esegue uno scan informativo (Versioni, OS, Porte)."""
        try:
            logging.info(f"🛰️ [SCANNER] Avvio mappatura attiva su: {target}")
            self.nm.scan(target, arguments='-sV -O -T4 -F')

            if target not in self.nm.all_hosts():
                return None

            h = self.nm[target]
            res = {
                "status": h.state(),
                "os": "Non rilevato",
                "vendor": "Generico",
                "ports": []
            }

            if h.get('osmatch'):
                res["os"] = h['osmatch'][0]['name']

            if h.get('vendor'):
                res["vendor"] = list(h['vendor'].values())[0]

            for proto in h.all_protocols():
                for port in sorted(h[proto].keys()):
                    s = h[proto][port]
                    res["ports"].append({
                        "p": port,
                        "n": s['name'],
                        "v": f"{s['product']} {s['version']}".strip(),
                        "st": s['state']
                    })
            return res
        except Exception as e:
            logging.error(f"❌ [SCANNER] Fallimento su {target}: {e}")
            return {"error": str(e)}

# --- UTILITY DI INTELLIGENCE & LOOKUP ---

def update_threat_feed():
    """Scarica l'ultima lista di domini malevoli da URLHaus."""
    now = time.time()
    if now - threat_cache["last_updated"] < 86400 and threat_cache["domains"]:
        return

    logging.info("🌐 [THREAT-INT] Aggiornamento feed URLHaus in corso...")
    try:
        url = "https://urlhaus.abuse.ch/downloads/text/"
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            domains = {
                line.strip() for line in response.text.splitlines()
                if line.strip() and not line.startswith("#")
            }
            threat_cache["domains"] = domains
            threat_cache["last_updated"] = now
            logging.info(f"✅ [THREAT-INT] Feed aggiornato: {len(domains)} domini caricati.")
    except Exception as e:
        logging.error(f"❌ Impossibile scaricare il feed: {e}")

def check_ip_reputation(ip_address):
    """Verifica la reputazione di un IP esterno tramite AbuseIPDB."""
    if ip_address.startswith(("192.168.", "10.", "172.16.")) or ip_address == "127.0.0.1":
        return None # Salta silenziosamente per IP interni

    if ip_address in ip_threat_cache:
        return ip_threat_cache[ip_address]

    url = 'https://api.abuseipdb.com/api/v2/check'
    querystring = {'ipAddress': ip_address, 'maxAgeInDays': '90'}
    headers = {'Accept': 'application/json', 'Key': ABUSEIPDB_API_KEY}

    try:
        response = requests.get(url, headers=headers, params=querystring, timeout=5)
        if response.status_code == 200:
            data = response.json()['data']
            score = data['abuseConfidenceScore']
            
            # Formattiamo il messaggio in ogni caso per gli IP esterni
            if score >= 50:
                result = f"🚨 **ABUSE CONFIDENCE: {score}%** (ALTO RISCHIO)\n🏢 Info: {data.get('usageType', 'N/D')}"
            else:
                result = f"✅ **ABUSE CONFIDENCE: {score}%** (IP Affidabile)"
            
            ip_threat_cache[ip_address] = result
            return result
        return f"⚠️ Errore API AbuseIPDB (Status: {response.status_code})"
    except Exception as e:
        return f"⚠️ Errore connessione AbuseIPDB: {e}"

def get_mac_vendor(mac):
    """Interroga un'API pubblica per trovare il produttore dal MAC address."""
    if not mac or mac == "N/D":
        return "MAC non disponibile"

    try:
        response = requests.get(f"https://api.macvendors.com/{mac}", timeout=3)
        if response.status_code == 200:
            return response.text
        return "Produttore non in database"
    except Exception:
        return "Errore Lookup"

def scanner_handler(parts):
    if len(parts) < 2:
        return "⚠️ Uso: `/netmap <IP>`"

    target = parts[1]
    scanner = LANScanner()
    data = scanner.scan_host(target)

    if not data:
        return f"❌ **{target}** non risponde (Host Down o Firewall)."

    if "error" in data:
        return f"⚠️ Errore durante lo scan: `{data['error']}`"

    msg = f"🛰️ **MAPPA RETE: {target}**\n━━━━━━━━━━━━━━━━━━\n"
    msg += f"📊 Stato: `{'🟢 Online' if data['status'] == 'up' else '🔴 Offline'}`\n"
    msg += f"🏢 Vendor: `{data['vendor']}`\n"
    msg += f"🖥️ OS: `{data['os']}`\n\n"

    if data['ports']:
        msg += "🔌 **Servizi Rilevati:**\n"
        for p in data['ports']:
            ver = f" → _{p['v']}_" if p['v'] else ""
            msg += f"• `PORT {p['p']}/{p['n']}`: {p['st']}{ver}\n"
    else:
        msg += "🔒 Nessun servizio pubblico rilevato nelle top 100 porte."
    return msg

def get_dns_history(ip):
    """Analizza i log di Suricata per estrarre gli ultimi domini visitati."""
    queries = []
    if not os.path.exists(EVE_PATH): return "Log Suricata non trovati."

    try:
        raw_logs = subprocess.check_output(['tail', '-n', '20000', EVE_PATH]).decode('utf-8')
        for line in raw_logs.splitlines():
            try:
                event = json.loads(line)
                if event.get("src_ip") == ip and event.get("event_type") == "dns":
                    query = event["dns"].get("rrname")
                    if query and query not in queries:
                        queries.append(query)
                if len(queries) >= 5: break
            except Exception as e: continue
        
        if not queries: return f"❓ Nessun traffico DNS recente trovato per `{ip}`."
        return f"🌐 **DNS HISTORY: {ip}**\n" + "\n".join([f"• `{d}`" for d in queries])
    except Exception as e:
        return f"❌ Errore lettura log: {e}"

def get_passive_fingerprint(ip):
    """Tenta di identificare il dispositivo analizzando i pattern DNS."""
    discovered_domains = set()
    if not os.path.exists(EVE_PATH): return "Sconosciuto"

    try:
        raw_logs = subprocess.check_output(['tail', '-n', '10000', EVE_PATH]).decode('utf-8')
        for line in raw_logs.splitlines():
            try:
                event = json.loads(line)
                if event.get("src_ip") == ip and event.get("event_type") == "dns":
                    query = event["dns"].get("rrname")
                    if query: discovered_domains.add(query.lower())
            except: continue

        patterns = {
            "Apple Device (iPhone/Mac)": ["apple.com", "icloud.com", "mzstatic.com", "itunes.com"],
            "Amazon Alexa/Echo": ["amazon.com", "alexa.com", "amazon-adsystem.com"],
            "Google/Android": ["google.com", "android.com", "gstatic.com", "googleapis.com"],
            "Microsoft Windows": ["microsoft.com", "windows.com", "bing.com"],
            "Tuya Smart Home": ["tuya.com", "tinytube.net", "akamaized.net"],
            "Xiaomi/Mi-Home": ["mi.com", "xiaomi.com", "miui.com"],
            "Samsung Device": ["samsung.com", "samsungcloud.com"],
            "Security/Monitoring Node (Elastic)": ["elastic.co", "telemetry.elastic.co"],
            "Development/Bot Node": ["api.telegram.org", "github.com"]
        }

        for device_type, keywords in patterns.items():
            if any(any(k in d for k in keywords) for d in discovered_domains):
                return device_type
        return "Sconosciuto"
    except: return "Sconosciuto"

def audit_handler(parts):
    """
    Esegue un audit di sicurezza completo: 
    Reputazione IP (AbuseIPDB) + Vulnerabilità (Nmap Vulners) + Log Malicious (Suricata).
    """
    if len(parts) < 2: 
        return "⚠️ Uso: `/audit <IP>`"
    
    target = parts[1]
    nm = nmap.PortScanner()
    
    # 1. Analisi Reputazione (AbuseIPDB)
    # Ora restituirà sempre un valore per IP esterni (es. "Abuse Confidence: 0%")
    rep_msg = check_ip_reputation(target)
    
    report = f"🛡️ **SECURITY AUDIT: {target}**\n━━━━━━━━━━━━━━━━━━\n"
    if rep_msg: 
        report += f"{rep_msg}\n\n"
    wazuh_report = ""
    if is_private_ip(target):
        wazuh_report = get_wazuh_vulnerabilities(target)
        if wazuh_report: report += wazuh_report + "\n"
    try:
        # 2. Scansione Vulnerabilità CVE
        logging.info(f"🛡️ [AUDIT] Ricerca vulnerabilità su {target}...")
        nm.scan(target, arguments='-sV --script vulners -T4')
        
        if target not in nm.all_hosts():
            # Se l'host non risponde a Nmap, mostriamo comunque la reputazione se disponibile
            return report + f"❌ Host {target} non risponde alla scansione attiva (Down o Firewall)."

        h_data = nm[target]
        found_vulns = False
        
        for proto in h_data.all_protocols():
            for port in sorted(h_data[proto].keys()):
                svc = h_data[proto][port]
                if 'script' in svc and 'vulners' in svc['script']:
                    found_vulns = True
                    raw_vulns = svc['script']['vulners']
                    # Tagliamo l'output per non intasare la chat (max 8 righe di vulnerabilità)
                    clean_vulns = "\n".join(raw_vulns.split('\n')[:8])
                    report += f"⚠️ **PORTA {port} ({svc['name']})**\n`{clean_vulns}`\n\n"

        # 3. Analisi Comportamentale (Threat Intel dai log Suricata)
        malicious = check_malicious_activity(target)
        if malicious: 
            report += f"{malicious}\n"

        # 4. Verdetto Finale se pulito
        if not wazuh_report and not found_vulns and not malicious:
            report += "✅ Nessuna vulnerabilità CVE nota o attività malevola rilevata nei log."
        
        return report

    except Exception as e:
        logging.error(f"❌ Errore critico durante audit su {target}: {e}")
        return report + f"❌ Errore tecnico durante l'audit: {e}"

def check_dns_bypass(ip):
    known_public_dns = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9"]
    try:
        raw_logs = subprocess.check_output(['tail', '-n', '5000', EVE_PATH]).decode('utf-8')
        for line in raw_logs.splitlines():
            event = json.loads(line)
            if event.get("src_ip") == ip:
                dest_ip = event.get("dest_ip")
                if event.get("dest_port") == 53 and dest_ip in known_public_dns:
                    return f"⚠️ BYPASS RILEVATO ({dest_ip})"
        return None
    except: return None

def check_malicious_activity(ip):
    update_threat_feed()
    threats_detected = []
    try:
        raw_logs = subprocess.check_output(['tail', '-n', '5000', EVE_PATH]).decode('utf-8')
        for line in raw_logs.splitlines():
            event = json.loads(line)
            if event.get("src_ip") == ip:
                target = ""
                if event.get("event_type") == "dns":
                    target = event["dns"].get("rrname", "").lower().rstrip('.')
                elif event.get("event_type") in ["http", "tls"]:
                    target = (event.get("tls", {}).get("sni", "") or event.get("http", {}).get("hostname", "")).lower()
                
                if target and target in threat_cache["domains"]:
                    threats_detected.append(target)

        if threats_detected:
            return f"🚨 ALERT: Malware Host Rilevato! ({', '.join(list(set(threats_detected)))})"
        return None
    except: return None

def quick_scan_enriched(parts):
    nm = nmap.PortScanner()
    subnet = parts[1] if len(parts) > 1 else "192.168.1.0/24"
    nm.scan(hosts=subnet, arguments='-sn -PR')
    results = []
    for host in nm.all_hosts():
        if nm[host].state() == 'up':
            mac = nm[host]['addresses'].get('mac', 'N/D')
            vendor = list(nm[host]['vendor'].values())[0] if nm[host].get('vendor') else "Sconosciuto"
            if vendor == "Sconosciuto":
                pf = get_passive_fingerprint(host)
                vendor = f"🔍 {pf}" if pf != "Sconosciuto" else f"🏷️ {get_mac_vendor(mac)}"
            
            bypass = check_dns_bypass(host)
            b_note = f"\n      └─ {bypass}" if bypass else ""
            results.append(f"• `{host}` → **{vendor}** (MAC: `{mac}`){b_note}")

    return f"🛰️ **DISCOVERY RETE EVOLUTA ({len(results)} Host)**\n━━━━━━━━━━━━━━━━━━\n" + "\n".join(results)

def hunter_handler(parts):
    # Esegue una scansione veloce E CONTROLLA se ci sono attività malevole note
    nm = nmap.PortScanner()
    nm.scan(hosts="192.168.1.0/24", arguments='-sn -PR')
    results = []
    
    for host in nm.all_hosts():
        if nm[host].state() == 'up':
            malicious = check_malicious_activity(host) # Usa la funzione che hai già!
            if malicious:
                results.append(f"🚨 **{host}** -> {malicious}")
            else:
                # Opzionale: mostriamo solo chi ha comportamenti anomali
                continue
                
    if not results:
        return "✅ **HUNTER ENGINE**: Nessuna attività malevola rilevata al momento."
    
    return "🕵️ **HUNTER ALERT: MINACCE RILEVATE**\n" + "\n".join(results)

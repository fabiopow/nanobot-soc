import math
import json
import logging
import base64
import requests
from datetime import datetime
from collections import Counter
from elasticsearch import Elasticsearch
from modules.secret_loader import get_secret

# --- CONFIGURAZIONE ---
SUSPICIOUS_TLD = {".top", ".xyz", ".gq", ".tk", ".ml", ".pw", ".click", ".monster", ".icu"}
ENTROPY_THRESHOLD = 3.8
LENGTH_THRESHOLD = 45

# Whitelist basata su KEYWORD (Se il dominio contiene la parola, viene scartato)
WHITELIST_KEYWORDS = {
    # Infrastruttura Google
    "google", "gstatic", "googleapis", "google-analytics", "googlevideo",
    
    # Infrastruttura Microsoft & Windows
    "microsoft", "windows", "office", "sharepoint", "live.com", "live.net", 
    "azure", "visualstudio", "sfx.ms", "digicert", "msedge",
    
    # Cloud & CDN (Filtra con cautela)
    "akamai", "amazon", "aws", "cloudfront", "fastly.net", "cloudflare",
    
    # Apple & Mobile
    "apple", "icloud", "mzstatic",
    
    # Dev & Tools
    "github", "githubusercontent", "metamask", "mozilla", "sentry.io", 
    "elastic.co", "docker.com", "crowdsec.net",
    
    # Social & Apps
    "telegram.org", "whatsapp", "facebook", "fbcdn", "instagram",
    
    # Browser Extensions & Noise
    "adblockplus", "poperblocker", "trafficmanager.net"
}


def load_dns_whitelist():
    """Carica i domini sicuri dalla whitelist JSON dinamica."""
    try:
        with open("/opt/nanobot/config/domains_whitelist.json", "r") as f:
            data = json.load(f)
            return set(data.get("safe_domains", []))
    except Exception:
        return set()

DNS_WHITELIST = load_dns_whitelist()

BASELINE_FILE = "/opt/nanobot/data/dns_baseline.json"
VT_API_KEY = get_secret("VIRUSTOTAL") 

# --- CONNESSIONE ELASTICSEARCH ---
import config # Importiamo l'intero modulo config
INDEX_NAME = config.ES_INDEX # Ora ES_INDEX è accessibile tramite l'oggetto config

auth_str = f"{config.ES_USER}:{config.ES_PASS}"
auth_base64 = base64.b64encode(auth_str.encode()).decode()

es = Elasticsearch(
    config.ES_HOST,
    headers={"Authorization": f"Basic {auth_base64}"},
    verify_certs=False,
    ssl_show_warn=False
)

# ----------------- UTILITY -----------------

def calculate_entropy(domain: str) -> float:
    if not domain: return 0.0
    domain = domain.lower().strip(".")
    prob = [float(domain.count(c)) / len(domain) for c in dict.fromkeys(list(domain))]
    entropy = - sum([p * math.log(p) / math.log(2.0) for p in prob])
    return round(entropy, 2)

def check_virustotal(domain: str) -> str:
    if not VT_API_KEY: return "🔍 [OSINT] No API Key"
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        response = requests.get(url, headers=headers, timeout=5)
        if response.status_code == 200:
            stats = response.json()['data']['attributes']['last_analysis_stats']
            mal = stats.get('malicious', 0)
            if mal > 0: return f"🛑 VT: {mal} MALICIOUS!"
            return "✅ VT: Clean"
        return "❔ VT: Mai visto"
    except: return "⚠️ VT: Timeout"

def load_baseline():
    try:
        with open(BASELINE_FILE, "r") as f: return set(json.load(f))
    except: return set()

def save_baseline(baseline_set):
    try:
        with open(BASELINE_FILE, "w") as f:
            json.dump(sorted(list(baseline_set)), f)
        return True
    except Exception as e:
        logging.error(f"[DNS] Errore salvataggio: {e}")
        return False

def compute_dns_risk_score(reasons, vt_result) -> int:
    score = 0
    txt = " ".join(reasons) + " " + (vt_result or "")
    if "High entropy" in txt: score += 25
    if "Suspicious TLD" in txt: score += 20
    if "Length anomaly" in txt: score += 15
    if "New domain" in txt: score += 10
    if "MALICIOUS" in txt: score += 30
    return min(score, 100)

def build_tld_histogram(suspicious_domains: dict) -> str:
    tlds = ["." + d.split(".")[-1] for d in suspicious_domains.keys() if "." in d]
    if not tlds: return ""
    counter = Counter(tlds).most_common(5)
    max_count = counter[0][1]
    lines = ["\n📊 **TLD Sospetti (Top 5):**"]
    for tld, count in counter:
        bar = "█" * int((count / max_count) * 10 or 1)
        lines.append(f"  `{tld:<6}` {bar} ({count})")
    return "\n".join(lines)

# ----------------- CORE FUNCTIONS -----------------

# --- DNS ADVANCED INTELLIGENCE (v5.0) ---

def build_dns_threat_persona(domain: str, vt_result: str, entropy: float) -> str:
    """Genera il profilo psicologico del dominio sospetto."""
    persona = []
    suspicious_tlds = [".xyz", ".top", ".monster", ".click", ".pw", ".space"]
    
    if any(domain.endswith(tld) for tld in suspicious_tlds):
        persona.append("Hosting Low-Cost (Potenziale DGA/Burner)")
    elif domain.endswith(".io"):
        persona.append("Infrastructure/DevOps Asset")
    elif ".ddns." in domain or ".duckdns." in domain:
        persona.append("Dynamic DNS (Possibile C2)")

    if entropy > 4.5:
        persona.append("Cifratura/Encoding rilevato (High Entropy)")
    elif entropy > 3.8:
        persona.append("Nomenclatura non convenzionale")

    if vt_result and "MALICIOUS" in vt_result.upper():
        persona.append("Blacklisted (Confirmed Threat)")
    
    return " | ".join(persona) if persona else "Generic/Unknown Asset"

def detect_dns_beaconing(timestamps: list) -> str:
    """Rileva pattern di persistenza temporale (Beaconing)."""
    if len(timestamps) < 5: return ""
    try:
        parsed_ts = []
        for t in timestamps:
            clean_ts = t.split(".")[0].replace("Z", "").replace("T", " ")
            parsed_ts.append(datetime.fromisoformat(clean_ts).timestamp())
        
        ts = sorted(parsed_ts)
        intervals = [ts[i+1] - ts[i] for i in range(len(ts)-1)]
        avg = sum(intervals) / len(intervals)
        if avg == 0: return ""
        
        std_dev = math.sqrt(sum((x - avg) ** 2 for x in intervals) / len(intervals))
        jitter = std_dev / avg

        if avg < 600 and jitter < 0.20:
            return f"⏱️ Beaconing: ~ogni {int(avg)}s (Jitter: {jitter:.1%})"
    except:
        pass
    return ""

def build_dns_story(domain: str, src: str, reasons: list, vt: str, timestamps: list) -> str:
    """Genera la narrativa SOC-grade finale (Story Mode)."""
    entropy = calculate_entropy(domain)
    persona = build_dns_threat_persona(domain, vt, entropy)
    beacon = detect_dns_beaconing(timestamps)
    
    mitre_techniques = []
    if entropy > 4.2: mitre_techniques.append("T1568.002 (DGA)")
    if beacon: mitre_techniques.append("T1071.004 (DNS Beaconing)")
    if "Suspicious TLD" in str(reasons): mitre_techniques.append("T1583.003 (Malicious Domain)")

    story = f"📖 **DNS STORY MODE: {domain}**\n"
    story += "--- --- --- --- ---\n"
    story += f"👤 **Host Sorgente:** `{src}`\n"
    story += f"🎭 **Threat Persona:** *{persona}*\n\n"
    
    story += "🚨 **Indicatori di Compromissione:**\n"
    for r in reasons: story += f" • {r}\n"
    if beacon: story += f" • {beacon}\n"
    
    if mitre_techniques:
        story += "\n🎯 **MITRE ATT&CK Framework:**\n"
        for tech in mitre_techniques:
            story += f" └ `{tech}`\n"

    story += "\n📊 **Dettagli Tecnici:**\n"
    story += f" - Shannon Entropy: `{entropy}`\n"
    story += f" - OSINT Status: `{vt if vt else 'Clean/Unknown'}`\n"
    
    return story

def analyze_suspicious_dns(limit=3000):
    """Analizza i log DNS e restituisce un report OSINT-enriched + Risk Score."""
    baseline = load_baseline()
    suspicious = {}

    query = {
        "size": limit,
        "query": {
            "bool": {
                "must": [
                    {"term": {"app_proto": "dns"}}
                ]
            }
        },
        "_source": ["dns.query", "src_ip", "@timestamp"]
    }

    try:
        res = es.search(index=INDEX_NAME, body=query)
        hits = res.get("hits", {}).get("hits", [])
    except Exception as e:
        return f"❌ Errore ES: {e}"

    for h in hits:
        # Recupera l'intero oggetto dns dal log
        dns_obj = h.get("_source", {}).get("dns", {})

        # Estrai la lista di query (se presente)
        queries = dns_obj.get("query", [])

        # Se non ci sono query nel log DNS, saltiamo il record
        if not queries:
            continue

        # Prendiamo la prima query della lista
        first_query = queries[0]

        # Recuperiamo il nome del dominio
        domain = first_query.get("rrname", "").lower().strip(".")

        # Verifica che il dominio sia valido
        if not domain:
            continue

        src = h["_source"].get("src_ip")

        # --- FILTRI DI ESCLUSIONE (PULIZIA RUMORE) ---
        # 1. Salta i domini in Whitelist (Keyword)
        if any(k in domain for k in WHITELIST_KEYWORDS): 
            continue

        # 2. Salta il rumore tecnico: Reverse DNS (.arpa) e Service Records (_)
        if domain.endswith(".arpa") or domain.startswith("_"):
            continue

        reasons = []
        ent = calculate_entropy(domain)

        # --- ANALISI EURISTICA ---
        if ent > ENTROPY_THRESHOLD:
            reasons.append(f"High entropy ({ent})")
        if any(domain.endswith(t) for t in SUSPICIOUS_TLD):
            reasons.append("Suspicious TLD")
        if len(domain) > LENGTH_THRESHOLD:
            reasons.append(f"Length anomaly ({len(domain)})")
        if domain not in baseline:
            reasons.append("New domain")

        if reasons:
            if domain not in suspicious:
                suspicious[domain] = {
                    "count": 0, 
                    "src": set(), 
                    "reasons": set(), 
                    "vt": None,
                    "ts": []  # <--- Fondamentale per il Beaconing
                }
            suspicious[domain]["count"] += 1
            suspicious[domain]["src"].add(src)
            suspicious[domain]["reasons"].update(reasons)
            # Salviamo il timestamp per l'analisi temporale
            suspicious[domain]["ts"].append(h["_source"].get("@timestamp"))

    # --- GENERAZIONE REPORT ---
    report = "🧪 **SOC DNS ANALYZER V5 (Hybrid Mode)**\n--- --- --- --- ---\n"

    # Ordiniamo per gravità (numero motivi) e volume (hits)
    sorted_items = sorted(suspicious.items(), key=lambda x: (len(x[1]['reasons']), x[1]['count']), reverse=True)[:10]

    for domain, data in sorted_items:
        # Arricchimento VirusTotal (Solo per casi sospetti o TLD specifici)
        if ".xyz" in domain or len(data['reasons']) >= 2:
            data['vt'] = check_virustotal(domain)

        score = compute_dns_risk_score(data['reasons'], data['vt'])
        
        # --- LOGICA DI SELEZIONE OUTPUT ---
        if score > 75:
            # STORY MODE: Per minacce serie (Score > 50)
            report += build_dns_story(
                domain=domain,
                src=list(data['src'])[0] if data['src'] else "Unknown",
                reasons=list(data['reasons']),
                vt=data['vt'],
                timestamps=data['ts']
            ) + "\n\n"
        else:
            # COMPACT MODE: Per anomalie lievi o informative
            severity = "🟡" if score > 30 else "⚪"
            reasons_short = " | ".join(data['reasons'])
            vt_mini = f" | 🛡️ {data['vt']}" if data['vt'] else ""
            
            report += f"{severity} `{domain}` (Score: **{score}**)\n"
            source_ip = list(data['src'])[0] if data['src'] else "Unknown"
            report += f"  └ 👤 `{source_ip}` | 📈 Hits: `{data['count']}`\n"
            report += f"  └ ⚠️ {reasons_short}{vt_mini}\n\n"

    # Sezione statistiche finali
    report += build_tld_histogram(suspicious)
    report += f"\n\n📊 Totale anomalie filtrate: **{len(suspicious)}**"

    return report

def learn_current_baseline(limit=5000):
    """Impara la baseline DNS filtrando automaticamente il rumore e le potenziali minacce."""
    query = {
        "size": limit,
        "query": {"term": {"event_type.keyword": "dns"}},
        "_source": ["dns.rrname"]
    }

    try:
        res = es.search(index=INDEX_NAME, body=query)
        hits = res.get("hits", {}).get("hits", [])
    except Exception as e:
        return f"❌ Errore durante l'apprendimento: {e}"

    new_domains = set()
    for h in hits:
        dns_data = h.get("_source", {}).get("dns", {})
        if not dns_data or "rrname" not in dns_data: continue
        
        d = dns_data["rrname"].lower().strip(".")

        # Filtri di Sicurezza (Criteri per NON aggiungere alla baseline)
        if d.startswith("_"): continue                  # Skip SRV records
        if d.endswith(".arpa"): continue                # Skip Reverse DNS
        if any(d.endswith(t) for t in SUSPICIOUS_TLD): continue 
        if calculate_entropy(d) > ENTROPY_THRESHOLD: continue
        if len(d) > LENGTH_THRESHOLD: continue

        new_domains.add(d)

    baseline = load_baseline()
    before = len(baseline)
    baseline.update(new_domains)

    if save_baseline(baseline):
        return f"✅ Baseline aggiornata! Aggiunti **{len(baseline)-before}** nuovi domini sicuri."
    return "❌ Errore nel salvataggio della baseline."

def reset_dns_baseline():
    """Svuota completamente la baseline."""
    try:
        if save_baseline(set()):
            return "🗑️ Baseline resettata con successo. Ora il bot è di nuovo 'paranoico'."
        return "❌ Errore durante il reset della baseline."
    except Exception as e:
        return f"❌ Errore: {e}"

def get_baseline_stats():
    """Restituisce statistiche rapide sulla baseline."""
    baseline = load_baseline()
    if not baseline:
        return "📊 La baseline è attualmente vuota."
    
    # Calcolo estensioni comuni
    tlds = [f".{d.split('.')[-1]}" for d in baseline if "." in d]
    top_tlds = Counter(tlds).most_common(3)
    tld_str = ", ".join([f"{t[0]} ({t[1]})" for t in top_tlds])
    
    return ("📊 **DNS Baseline Stats**\n"
            "--- --- --- --- ---\n"
            f"✅ Domini memorizzati: **{len(baseline)}**\n"
            f"🌐 TLD dominanti: {tld_str}")

def show_baseline_samples(limit=20):
    """Mostra gli ultimi domini aggiunti o un campione casuale."""
    baseline = sorted(list(load_baseline()))
    if not baseline:
        return "📭 Baseline vuota."
    
    samples = baseline[-limit:] # Prende gli ultimi in ordine alfabetico
    lista = "\n".join([f"• `{d}`" for d in samples])
    return f"📋 **Campione Baseline (ultimi {limit}):**\n{lista}"

def check_dns_alerts_for_watchdog():
    """
    Esegue l'analisi e restituisce una lista di stringhe (le DNS Stories)
    solo per i domini che superano lo Score critico di 50.
    """
    baseline = load_baseline()
    suspicious = {}

    query = {
        "size": 1000,  # Un sottoinsieme più snello per i controlli periodici
        "query": {
            "bool": {
                "must": [
                    {"term": {"event_type.keyword": "dns"}},
                    {"term": {"dns.type.keyword": "query"}}
                ]
            }
        },
        "_source": ["dns.rrname", "src_ip", "@timestamp"]
    }

    try:
        res = es.search(index=INDEX_NAME, body=query)
        hits = res.get("hits", {}).get("hits", [])
    except:
        return []

    for h in hits:
        dns_data = h.get("_source", {}).get("dns", {})
        if not dns_data or "rrname" not in dns_data: continue

        domain = dns_data["rrname"].lower().strip(".")
        src = h["_source"].get("src_ip")

        if any(k in domain for k in WHITELIST_KEYWORDS): continue
        # Controllo whitelist DNS esplicita (ignora dominio esatto o suoi sottodomini)
        if domain in DNS_WHITELIST or any(domain.endswith("." + wd) for wd in DNS_WHITELIST):
            continue
        if domain.endswith(".arpa") or domain.startswith("_"): continue

        reasons = []
        ent = calculate_entropy(domain)

        if ent > ENTROPY_THRESHOLD: reasons.append(f"High entropy ({ent})")
        if any(domain.endswith(t) for t in SUSPICIOUS_TLD): reasons.append("Suspicious TLD")
        if len(domain) > LENGTH_THRESHOLD: reasons.append(f"Length anomaly ({len(domain)})")
        if domain not in baseline: reasons.append("New domain")

        if reasons:
            if domain not in suspicious:
                suspicious[domain] = {"src": set(), "reasons": set(), "vt": None, "ts": []}
            suspicious[domain]["src"].add(src)
            suspicious[domain]["reasons"].update(reasons)
            suspicious[domain]["ts"].append(h["_source"].get("@timestamp"))

    alerts_triggered = []
    
    # Processiamo solo i top critici rilevati in questa sessione
    for domain, data in suspicious.items():
        if len(data['reasons']) >= 2 or any(t in domain for t in [".xyz", ".top"]):
            data['vt'] = check_virustotal(domain)

        score = compute_dns_risk_score(data['reasons'], data['vt'])

        # Se supera la baseline Zero-Trust ed è considerato una minaccia reale
        if score > 50:
            story = build_dns_story(
                domain=domain,
                src=list(data['src'])[0] if data['src'] else "Unknown",
                reasons=list(data['reasons']),
                vt=data['vt'],
                timestamps=data['ts']
            )
            alerts_triggered.append((domain, story))

    return alerts_triggered

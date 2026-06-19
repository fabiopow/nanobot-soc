import requests
import subprocess
from collections import Counter
from logger import log_debug, log_error
from modules.asn import asn_lookup
from modules.geoip import get_params, geoip_lookup

# IP da ignorare nelle statistiche Suricata (Telegram)
IGNORE_IPS = ["149.154.166.110", "149.154.167.91", "149.154.167.92"]

def safe_geoip(ip):
    """
    VERSIONE LOCAL-FIRST (V4.1)
    --------------------------
    Recupera i dati dai DB MaxMind locali e include Regione e Maps URL.
    """
    try:
        geo = get_params(ip)

        # Mapping completo per includere i nuovi parametri
        return {
            "status": "success",
            "country": geo.get("country", "Unknown"),
            "countryCode": geo.get("code", "UN"),
            "region": geo.get("region", "N/A"), # <--- AGGIUNTO
            "city": geo.get("city", "Unknown"),
            "isp": geo.get("isp", "Unknown"),
            "flag": geo.get("flag", "🏳️"),
            "maps_url": geo.get("maps_url")     # <--- AGGIUNTO
        }
    except Exception as e:
        log_error(f"[ANALYSIS] Errore GeoIP Locale: {e}")
        return {}

# ---------------------------------------------------------
# REVERSE DNS (resiliente)
# ---------------------------------------------------------

def safe_rdns(ip):
    try:
        import socket
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None

# ---------------------------------------------------------
# MINI SCAN PORTE (resiliente)
# ---------------------------------------------------------

def safe_port_scan(ip, ports=None):
    if ports is None:
        ports = [22, 23, 80, 443, 3389, 5900]

    results = {}

    try:
        import socket
        socket.setdefaulttimeout(0.4)

        for p in ports:
            try:
                s = socket.socket()
                r = s.connect_ex((ip, p))
                results[str(p)] = "open" if r == 0 else "closed"
                s.close()
            except Exception:
                results[str(p)] = "error"

    except Exception as e:
        log_error(f"[ANALYSIS] Errore scan porte: {e}")

    return results

# ---------------------------------------------------------
# REPUTATION (resiliente, placeholder)
# ---------------------------------------------------------

def safe_reputation(ip):
    try:
        return {
            "score": 0,
            "reasons": ["reputation non disponibile (modalità resiliente)"]
        }
    except Exception as e:
        log_error(f"[ANALYSIS] Errore reputation: {e}")
        return {"score": 0, "reasons": ["errore reputation"]}

# ---------------------------------------------------------
# WHOIS (resiliente)
# ---------------------------------------------------------

def safe_whois(ip):
    try:
        url = f"https://stat.ripe.net/data/whois/data.json?resource={ip}"
        r = requests.get(url, timeout=10)
        data = r.json()

        records = data.get("data", {}).get("records", [])
        text = ""

        for block in records:
            for entry in block:
                text += f"{entry.get('key')}: {entry.get('value')}\n"

        return text if text else "Nessun WHOIS trovato."

    except Exception as e:
        log_error(f"[ANALYSIS] Errore WHOIS: {e}")
        return "WHOIS non disponibile."

# ---------------------------------------------------------
# SURICATA FAST (v4.2 - Protocol & Self-Aware)
# ---------------------------------------------------------
def safe_suricata(ip):
    """
    VERSIONE ENTERPRISE — ZERO jq, ZERO RAM SPIKE
    ------------------------------------------------
    - [NEW] Filtra Self-Traffic, Loopback e infrastruttura Telegram.
    - Lettura streaming di eve.json con protezione Anti-NoneType.
    - Estrazione granulare category + severity per Threat Scoring.
    """

    import json
    import gzip

    path = "/var/log/suricata/eve.json"
    categories = []
    severities = []
    
    # Whitelist interna per evitare rumore nei grafici/score
    IGNORE_DESTINATIONS = ["149.154.166.110", "149.154.167.91", "149.154.167.92"]

    try:
        # Apertura file (supporto .gz se i log sono ruotati)
        if path.endswith(".gz"):
            opener = lambda p: gzip.open(p, "rt", encoding="utf-8", errors="ignore")
        else:
            opener = lambda p: open(p, "r", encoding="utf-8", errors="ignore")

        with opener(path) as f:
            for line in f:
                try:
                    ev = json.loads(line)
                except:
                    continue

                src = ev.get("src_ip")
                dst = ev.get("dest_ip")

                # 1. Filtro base: l'IP deve essere coinvolto
                if src != ip and dst != ip:
                    continue

                # 2. FILTRO RUMORE (Self-Traffic & Loopback)
                # Salta se l'host parla con se stesso o su interfaccia locale
                if src == dst or dst == "127.0.0.1" or src == "127.0.0.1" or dst == "::1":
                    continue

                # 3. FILTRO TELEGRAM
                # Salta se la destinazione è un server Telegram noto
                if dst in IGNORE_DESTINATIONS:
                    continue

                # --- ESTRAZIONE ALERT ---
                alert = ev.get("alert", {})
                if not alert:
                    continue

                cat = alert.get("category")
                sev = alert.get("severity")

                if cat:
                    categories.append(cat)

                if isinstance(sev, (int, float)):
                    severities.append(sev)

    except Exception as e:
        log_error(f"[ANALYSIS] Errore safe_suricata streaming: {e}")
        return {
            "events": 0,
            "events_normalized": 0,
            "categories": {},
            "severity_avg": 0
        }

    total_events = len(categories)
    # Normalizzazione per il calcolo del Threat Score (cap a 5000)
    total_norm = min(total_events, 5000)

    # Calcolo percentuali categorie
    from collections import Counter
    counter = Counter(categories)
    perc = {
        cat: round((count / total_events) * 100, 2)
        for cat, count in counter.items()
        if total_events > 0
    }

    # Filtriamo categorie trascurabili (<1%) per pulizia output
    perc_filtered = {k: v for k, v in perc.items() if v >= 1}

    sev_avg = round(sum(severities) / len(severities), 2) if severities else 0

    return {
        "events": total_events,
        "events_normalized": total_norm,
        "categories": perc_filtered,
        "severity_avg": sev_avg
    }

# ---------------------------------------------------------
# THREAT SCORE
# ---------------------------------------------------------
def compute_threat_score(rep_score, suri_norm, sev_avg, open_ports, categories):
    score = 0
    score += (rep_score * 0.40)
    score += ((suri_norm / 5000) * 100) * 0.25
    score += ((sev_avg / 3) * 100) * 0.20
    score += min(open_ports, 6) * (100/6) * 0.10

    bad_cats = ["MALWARE", "EXPLOIT", "SCAN"]
    cat_score = sum(categories.get(c, 0) for c in bad_cats)
    score += min(cat_score, 100) * 0.05

    return int(min(max(score, 0), 100))

def compute_verdict(score):
    if score < 20:
        return "CLEAN"
    elif score < 60:
        return "SUSPICIOUS"
    else:
        return "MALICIOUS"

# ---------------------------------------------------------
# B6 + B7 — NARRATIVA DINAMICA (ANALISTA SENIOR)
# ---------------------------------------------------------

def build_profile(score, suri, rep_reasons, asn=None):
    parts = []

    # 1. Valutazione generale
    if score < 20:
        parts.append(
            "Il profilo di rischio appare complessivamente basso. "
            "Non emergono segnali che suggeriscano attività malevole attiva."
        )
    elif score < 60:
        parts.append(
            "Il profilo di rischio è moderato. Sono presenti alcuni elementi "
            "che meritano attenzione, ma non indicano necessariamente un attacco in corso."
        )
    else:
        parts.append(
            "Il profilo di rischio è elevato. Gli indicatori osservati sono coerenti "
            "con attività potenzialmente malevole o automatizzazioni aggressive."
        )

    # 2. Suricata
    events = suri.get("events", 0)
    sev = suri.get("severity_avg", 0)
    cats = suri.get("categories", {})

    if events == 0:
        parts.append(
            "Non risultano eventi Suricata correlati all'IP. "
            "Questo riduce significativamente la probabilità di attività ostile diretta."
        )
    else:
        parts.append(
            f"Sono stati rilevati {events} eventi Suricata, "
            f"con severità media pari a {sev}."
        )

        if "SCAN" in cats:
            parts.append(
                "La presenza di categorie legate allo scanning suggerisce attività "
                "automatizzata o ricognizione di rete."
            )
        if "EXPLOIT" in cats:
            parts.append(
                "Sono presenti categorie exploit, un indicatore che merita attenzione "
                "in quanto potenzialmente associato a tentativi di compromissione."
            )
        if "MALWARE" in cats:
            parts.append(
                "La presenza di categorie malware è un segnale rilevante e va considerato "
                "con priorità elevata."
            )
        if events > 200:
            parts.append(
                "Il volume degli eventi è insolitamente elevato, un comportamento "
                "compatibile con automazione aggressiva o attività distribuita."
            )

    # 3. ASN + indicatori infrastrutturali
    if asn:
        infra = asn.get("infrastructure", "")
        indicators = asn.get("infra_indicators", [])

        if infra == "CLOUD":
            parts.append(
                "L'IP appartiene a un'infrastruttura cloud, dove il traffico può essere "
                "distribuito e variabile senza implicazioni malevole dirette."
            )
        elif infra == "CDN":
            parts.append(
                "L'IP risulta associato a una CDN. Gli edge node aggregano traffico "
                "eterogeneo, rendendo meno affidabile la correlazione diretta."
            )
        elif infra == "RESIDENTIAL":
            parts.append(
                "L'IP proviene da un ASN residenziale. In presenza di categorie exploit "
                "o malware, questo aumenta la probabilità di compromissione dell'host."
            )
        elif infra == "HOSTING":
            parts.append(
                "L'IP appartiene a un provider hosting, contesto comune per automazioni "
                "e attività di scanning."
            )

        if indicators:
            parts.append(
                "Indicatori infrastrutturali rilevati: " + "; ".join(indicators) + "."
            )

    # 4. Reputation
    if rep_reasons:
        parts.append("Note di reputation: " + "; ".join(rep_reasons) + ".")

    # 5. Conclusione
    parts.append(
        "La valutazione finale combina indicatori tecnici, contesto infrastrutturale "
        "e comportamento osservato, offrendo una lettura bilanciata del rischio."
    )

    return " ".join(parts)

# ---------------------------------------------------------
# FULL ANALYSIS (Versione Ottimizzata V4.0)
# ---------------------------------------------------------
def full_analysis(ip, include_scan=False):
    result = {}

    # 1) GeoIP Locale (Base di dati per tutto il report)
    try:
        result["geoip"] = safe_geoip(ip)
    except Exception as e:
        log_error(f"[ANALYSIS] Errore geoip: {e}")
        result["geoip"] = {}

    # 2) Reverse DNS
    try:
        result["rdns"] = safe_rdns(ip)
    except Exception as e:
        log_error(f"[ANALYSIS] Errore rdns: {e}")
        result["rdns"] = None

    # 3) Reputation
    try:
        rep = safe_reputation(ip)
        result["reputation"] = rep
    except Exception as e:
        log_error(f"[ANALYSIS] Errore reputation: {e}")
        rep = {"score": 0, "reasons": ["errore reputation"]}
        result["reputation"] = rep

    # 4) WHOIS
    try:
        result["whois"] = safe_whois(ip)
    except Exception as e:
        log_error(f"[ANALYSIS] Errore whois: {e}")
        result["whois"] = "WHOIS non disponibile."

    # 5) ASN (Integrazione intelligente)
    try:
        asn_data = asn_lookup(ip)
        if not asn_data or asn_data.get("asn") == "N/D":
            geo = result["geoip"]
            result["asn"] = {
                "asn": "N/D",
                "org": geo.get("isp", "Unknown"), # Usa 'org' per coerenza con asn_lookup
                "infrastructure": "ISP / CONSUMER",
                "country_asn": geo.get("countryCode", "N/A"),
                "infra_indicators": []
            }
        else:
            result["asn"] = asn_data
    except Exception as e:
        log_error(f"[ANALYSIS] Errore ASN: {e}")
        result["asn"] = {"infrastructure": "UNKNOWN", "infra_indicators": []}

    # 6) Port Scan
    scan = {}
    if include_scan:
        try:
            scan = safe_port_scan(ip)
            result["scan"] = scan
        except Exception as e:
            log_error(f"[ANALYSIS] Errore scan porte: {e}")
            result["scan"] = {}
    else:
        result["scan"] = {}

    # 7) Suricata
    try:
        suri = safe_suricata(ip)
        result["suricata"] = suri
    except Exception as e:
        log_error(f"[ANALYSIS] Errore suricata: {e}")
        result["suricata"] = {"events": 0}

    # Calcolo Score e Verdetto
    rep_score = rep.get("score", 0)
    rep_reasons = rep.get("reasons", []) or []
    suri_norm = result["suricata"].get("events_normalized", 0)
    sev_avg = result["suricata"].get("severity_avg", 0)
    categories = result["suricata"].get("categories", {})

    open_ports = sum(1 for v in scan.values() if v == "open")

    score = compute_threat_score(rep_score, suri_norm, sev_avg, open_ports, categories)
    verdict = compute_verdict(score)

    # Narrativa dinamica con ASN (ora pulito dai dati locali)
    profile = build_profile(score, result["suricata"], rep_reasons, result.get("asn"))

    result["score"] = score
    result["verdict"] = verdict
    result["profile"] = profile

    return result

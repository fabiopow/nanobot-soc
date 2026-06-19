import requests
from logger import log_debug, log_error
from modules.analysis import full_analysis
from modules.intelligence import load_events
from modules.risk_score import calculate_risk
from modules.suri_classifier import classify_signature
from collections import Counter
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
# ---------------------------------------------------------
# THREAT INTEL ESTERNA (VERSIONE RESILIENTE)
# ---------------------------------------------------------

def check_blocklist_de(ip):
    """
    blocklist.de è instabile → disabilitato.
    Ritorna sempre "non listato" senza fare richieste esterne.
    """
    return {
        "listed": False,
        "source": "blocklist.de",
        "details": "disabilitato (instabile)"
    }

def check_torproject(ip):
    """Versione Hardened con Output Standardizzato"""
    url = "https://check.torproject.org/exit-addresses"
    session = requests.Session()
    retries = Retry(total=1, backoff_factor=0.1, status_forcelist=[500, 502, 503, 504])
    session.mount('https://', HTTPAdapter(max_retries=retries))

    try:
        response = session.get(url, timeout=(2, 5))
        if response.status_code == 200:
            if ip in response.text:
                return {"listed": True, "source": "torproject", "details": "Tor Exit Node"}
            # Se il sito risponde ma l'IP non c'è:
            return {"listed": False, "source": "torproject", "details": None}
    except Exception:
        # Se il sito è giù o scatta il timeout:
        return {"listed": False, "source": "torproject", "details": "errore timeout/connessione"}
    
    # Fallback finale se lo status_code non è 200
    return {"listed": False, "source": "torproject", "details": None}

def check_abuseipdb(ip):
    """Placeholder per coerenza strutturale"""
    return {
        "listed": False, 
        "source": "abuseipdb", 
        "details": "non configurato (richiede API key)"
    }

# ---------------------------------------------------------
# MITRE ATT&CK
# ---------------------------------------------------------

MITRE_MAP = {
    "ssh": "T1110 Brute Force",
    "brute": "T1110 Brute Force",
    "scan": "T1046 Network Service Scanning",
    "portscan": "T1046 Network Service Scanning",
    "sql": "T1190 Exploit Public-Facing Application",
    "xss": "T1190 Exploit Public-Facing Application",
    "rce": "T1190 Exploit Public-Facing Application",
    "dos": "T1499 Endpoint Denial of Service",
    "ddos": "T1499 Endpoint Denial of Service",
}

def map_mitre(signature):
    if not signature:
        return None
    sig = signature.lower()
    for key, tech in MITRE_MAP.items():
        if key in sig:
            return tech
    return None


# ---------------------------------------------------------
# HELPER ESTETICI / ANALITICI (HYBRID ENTERPRISE+CYBERPUNK)
# ---------------------------------------------------------

def ascii_bar(value, max_value, width=10):
    if max_value <= 0:
        return "░" * width
    ratio = max(0.0, min(1.0, value / max_value))
    filled = int(round(ratio * width))
    return "█" * filled + "░" * (width - filled)


def build_mitre_heatmap(mitre_list):
    if not mitre_list:
        return ["Nessuna tecnica MITRE mappata."]
    top = mitre_list[:6]
    max_count = max(c for _, c in top) if top else 1
    lines = []
    for tech, count in top:
        bar = ascii_bar(count, max_count, width=10)
        lines.append(f"- {tech}: {bar} ({count})")
    return lines


def compute_confidence(score, total_events, mitre_list):
    # Heuristica semplice ma leggibile
    base = 40
    if total_events > 1000:
        base += 20
    elif total_events > 200:
        base += 10

    if mitre_list:
        base += 15

    if score >= 80:
        base += 15
    elif score >= 50:
        base += 5

    conf = max(0, min(100, base))
    if conf >= 80:
        label = "ALTA"
    elif conf >= 50:
        label = "MEDIA"
    else:
        label = "BASSA"

    return conf, label


def build_infra_fingerprint(asn_data):
    if not asn_data or not isinstance(asn_data, dict):
        return "Infrastruttura non determinata."

    infra = asn_data.get("infrastructure") or "UNKNOWN"
    indicators = asn_data.get("infra_indicators") or []

    mapping = {
        "CLOUD": "Cloud provider (traffico variabile, multi‑tenant).",
        "CDN": "Content Delivery Network (edge node con traffico eterogeneo).",
        "RESIDENTIAL": "Rete residenziale (probabile endpoint utente finale).",
        "HOSTING": "Provider hosting (comune per automazioni e scanning).",
        "UNKNOWN": "Infrastruttura non classificata.",
    }

    base = mapping.get(infra, "Infrastruttura non classificata.")
    if indicators:
        return base + " Indicatori: " + ", ".join(indicators) + "."
    return base

def detect_bursts(timeline_grouped):
    if not timeline_grouped:
        return "Nessun burst evidente nel periodo osservato."

    buckets = Counter()
    for entry in timeline_grouped:
        # Recuperiamo il timestamp in modo sicuro dal dizionario
        ts = entry.get('ts')
        if not ts:
            continue
        
        # Bucket per minuto: YYYY-MM-DDTHH:MM
        key = ts[:16]
        buckets[key] += 1

    if not buckets:
        return "Nessun burst evidente nel periodo osservato."

    counts = list(buckets.values())
    max_c = max(counts)
    sorted_c = sorted(counts)
    mid = len(sorted_c) // 2
    median = sorted_c[mid] if sorted_c else 0

    if median == 0:
        median = 1

    if max_c >= median * 3 and max_c >= 10:
        # Trova il bucket più intenso
        hot_bucket = max(buckets.items(), key=lambda x: x[1])[0]
        return (
            f"Burst rilevato intorno a {hot_bucket}: "
            f"picco di {max_c} eventi in un minuto (≈{int((max_c/median)*100)}% sopra il baseline)."
        )

    return "Distribuzione temporale relativamente uniforme, nessun burst marcato."

def compute_anomaly_score(class_counts, patterns):
    total = sum(class_counts.values()) if class_counts else 0
    if total == 0:
        return 0

    suspicious = class_counts.get("suspicious", 0)
    threat = class_counts.get("threat", 0)
    critical = class_counts.get("critical", 0)

    alert_ratio = (suspicious + threat + critical) / total
    distinct_sigs = len(patterns)

    score = 0
    if alert_ratio > 0.5:
        score += 50
    elif alert_ratio > 0.2:
        score += 30
    elif alert_ratio > 0.05:
        score += 10

    if distinct_sigs > 50:
        score += 30
    elif distinct_sigs > 20:
        score += 15
    elif distinct_sigs > 5:
        score += 5

    return int(max(0, min(100, score)))

def build_mini_timeline_ascii(timeline_grouped, limit=10):
    if not timeline_grouped:
        return ["Nessuna attività temporale significativa rilevata."]

    lines = []
    counts = []
    parsed = []
    
    for entry in timeline_grouped[:limit]:
        # Estrazione sicura dal dizionario
        ts = entry.get('ts', '00:00:00')
        sig = entry.get('info', 'N/A')
        cls = entry.get('cls', 'noise')
        
        count = 1
        sig_clean = sig
        
        if "×" in sig:
            try:
                parts = sig.rsplit("×", 1)
                count = int(parts[1].strip())
                sig_clean = parts[0].strip()
            except Exception:
                sig_clean = sig
        
        counts.append(count)
        parsed.append((ts, sig_clean, cls, count))

    max_c = max(counts) if counts else 1

    for ts, sig_clean, cls, count in parsed:
        bar = ascii_bar(count, max_c, width=8)
        # estrai solo HH:MM
        tlabel = ts[11:16] if ts else "??:??"
        lines.append(f"- [{tlabel}] {bar} {cls.upper()} — {sig_clean}")

    return lines

def build_osint_narrative(data, score, level, anomaly_score, burst_msg, conf_label):
    parts = []

    geo = data.get("geoip") or {}
    rdns = data.get("rdns")
    rep = data.get("reputation") or {}
    asn = data.get("asn") or {}

    country = geo.get("country")
    city = geo.get("city")
    isp = geo.get("isp")

    if country or city:
        loc = []
        if city:
            loc.append(city)
        if country:
            loc.append(country)
        parts.append(f"Il nodo appare geolocalizzato in {', '.join(loc)}.")
    else:
        parts.append("La geolocalizzazione non fornisce indicazioni significative.")

    if isp:
        parts.append(f"L'ISP riportato è {isp}, utile per contestualizzare il tipo di infrastruttura.")

    if rdns:
        parts.append(f"Il reverse DNS ({rdns}) suggerisce un contesto infrastrutturale specifico.")
    else:
        parts.append("Nessuna informazione significativa dal reverse DNS.")

    infra_line = build_infra_fingerprint(asn)
    parts.append(infra_line)

    rep_score = rep.get("score", 0)
    reasons = rep.get("reasons") or []
    if rep_score > 0 or reasons:
        parts.append(
            f"La reputation aggregata indica un punteggio di {rep_score}/100; note: "
            + "; ".join(reasons) + "."
        )
    else:
        parts.append("Non emergono indicatori di reputation negativi dai feed consultati.")

    parts.append(
        f"In termini di comportamento, l'anomaly score è valutato a {anomaly_score}/100, "
        f"mentre la fiducia complessiva nella valutazione è {conf_label}."
    )

    parts.append(burst_msg)

    parts.append(
        "Nel complesso, la lettura OSINT integra contesto infrastrutturale, reputation e pattern "
        "di traffico, offrendo una visione bilanciata del rischio."
    )

    return parts

# ---------------------------------------------------------
# TIMELINE MIGLIORATA (VERSATILE E RESILIENTE)
# ---------------------------------------------------------
def build_timeline_and_patterns(ip):
    import sys
    import inspect
    print(f"[DEBUG] Modulo intel_advanced caricato da: {__file__}")
    print(f"[DEBUG] Moduli caricati: {'intel_advanced' in sys.modules}")
    print(f"[DEBUG] build_timeline_and_patterns chiamata. File: {inspect.getfile(build_timeline_and_patterns)}")

    events = load_events(ip_filter=ip)
    if not events:
        return [], {}, {}, {}

    timeline_raw = []
    class_counts = {"noise": 0, "suspicious": 0, "threat": 0, "critical": 0}
    signature_counts = {}
    mitre_counts = {}

    for e in events:
        # Controllo che 'e' sia un dizionario valido prima di procedere
        if not isinstance(e, dict):
            continue

        if e.get("src_ip") == ip or e.get("dest_ip") == ip:
            ts = e.get("timestamp") or e.get("event_timestamp") or "00:00:00"
            
            # Recupero sicuro della signature
            alert_data = e.get("alert")
            if not isinstance(alert_data, dict):
                alert_data = {}
            
            raw_sig = e.get("signature") or alert_data.get("signature") or e.get("info") or "unknown"
            sig = str(raw_sig)
            
            # Classificazione sicura
            cls = classify_signature(sig)
            
            # Aggiornamento contatori
            class_counts[cls] = class_counts.get(cls, 0) + 1
            
            # Salvataggio come dizionario pulito
            timeline_raw.append({'ts': ts, 'info': sig, 'cls': cls})

            signature_counts[sig] = signature_counts.get(sig, 0) + 1
            mitre = map_mitre(sig)
            if mitre:
                mitre_counts[mitre] = mitre_counts.get(mitre, 0) + 1

    # Ordinamento temporale
    timeline_raw.sort(key=lambda x: x.get('ts', '00:00:00'))

    timeline_grouped = []
    last_sig = None
    last_cls = None
    count = 0
    first_ts = None

    for entry in timeline_raw:
        # PROTEZIONE TOTALE: leggiamo con default sicuro
        sig = entry.get('info', 'unknown')
        cls = entry.get('cls', 'noise')
        ts = entry.get('ts', '00:00:00')

        if sig == last_sig and cls == last_cls:
            count += 1
        else:
            if last_sig is not None:
                timeline_grouped.append({
                    'ts': first_ts,
                    'proto': 'FLOW',
                    'dest': ip,
                    'info': f"{last_sig} × {count}" if count > 1 else last_sig,
                    'sig': last_sig,
                    'cls': last_cls,
                    'count': count
                })
            last_sig = sig
            last_cls = cls
            count = 1
            first_ts = ts

    if last_sig is not None:
        timeline_grouped.append({
            'ts': first_ts,
            'proto': 'FLOW',
            'dest': ip,
            'info': f"{last_sig} × {count}" if count > 1 else last_sig,
            'sig': last_sig,
            'cls': last_cls,
            'count': count
        })

    return timeline_grouped[:50], sorted(signature_counts.items(), key=lambda x: x[1], reverse=True), sorted(mitre_counts.items(), key=lambda x: x[1], reverse=True), class_counts

def normalize_timeline(timeline):
    """
    Funzione pass-through sicura.
    Poiché build_timeline_and_patterns ora restituisce dizionari,
    questa funzione funge da validatore.
    """
    if not isinstance(timeline, list):
        return []
    # Assicuriamo che ogni elemento sia un dizionario
    return [t if isinstance(t, dict) else {} for t in timeline]

# ---------------------------------------------------------
# REPORT COMPLETO (VERSIONE ENTERPRISE+HYBRID)
# ---------------------------------------------------------
def build_intel_report(ip, external_score=0):
    # ANALISI BASE
    try:
        data = full_analysis(ip, include_scan=True)
    except Exception as e:
        log_error(f"[INTEL] Errore full_analysis: {e}")
        data = {}

    # RISK SCORE
    try:
        risk = calculate_risk(ip, external_score=external_score)
    except Exception as e:
        log_error(f"[INTEL] Errore risk_score: {e}")
        risk = {"score": 0, "level": "N/A", "reasons": ["errore risk_score"]}

    score = 0
    level = "N/A"
    reasons = []

    if isinstance(risk, dict):
        score = risk.get("score", 0)
        level = risk.get("level", "N/A")
        raw_reasons = risk.get("reasons", [])
        reasons = raw_reasons if isinstance(raw_reasons, list) else [str(raw_reasons)]

    # TIMELINE + PATTERN
    try:
        timeline_dict, patterns, mitre_list, class_counts = build_timeline_and_patterns(ip)
        # La timeline ora è una lista di tuple (ts, info, cls)
        timeline = normalize_timeline(timeline_dict)
    except Exception as e:
        log_error(f"[INTEL] Errore timeline: {e}")
        timeline, patterns, mitre_list, class_counts = [], [], [], {}

    total_events = sum(class_counts.values()) if class_counts else 0
    noise = class_counts.get("noise", 0)
    suspicious = class_counts.get("suspicious", 0)
    threat = class_counts.get("threat", 0)
    critical = class_counts.get("critical", 0)

    # Analisi severità
    alert_ratio = (suspicious + threat + critical) / total_events if total_events > 0 else 0
    if alert_ratio > 0.5: severity_msg = "Volume di eventi sospetti/critici molto elevato."
    elif alert_ratio > 0.2: severity_msg = "Presenza significativa di eventi sospetti."
    elif alert_ratio > 0.05: severity_msg = "Eventi sospetti presenti ma non dominanti."
    else: severity_msg = "Traffico generalmente benigno."

    mitre_summary = ", ".join(f"{m} × {c}" for m, c in mitre_list[:5]) if mitre_list else "Nessuna tecnica MITRE mappata."
    top_patterns = ", ".join(f"{sig} × {cnt}" for sig, cnt in patterns[:5]) if patterns else "Nessuna signature dominante."
    anomaly_score = compute_anomaly_score(class_counts, patterns)
    burst_msg = detect_bursts(timeline)
    conf_value, conf_label = compute_confidence(score, total_events, mitre_list)
    mitre_heatmap_lines = build_mitre_heatmap(mitre_list)
    
    # --- FIX CRASH: Mini-timeline ASCII ---
    # Passiamo la timeline che ora è una lista di tuple
    mini_timeline_lines = build_mini_timeline_ascii(timeline, limit=10)

    # Narrative SOC-grade
    narrative = [
        f"Analisi severità: {severity_msg}",
        f"Distribuzione classi: noise={noise}, suspicious={suspicious}, threat={threat}, critical={critical}.",
        f"Pattern principali: {top_patterns}",
        f"Tecniche MITRE osservate: {mitre_summary}",
        f"Anomaly score: {anomaly_score}/100.",
        f"Confidence complessiva: {conf_value}/100 ({conf_label}).",
        f"Burst detection: {burst_msg}"
    ]

    threat_msg = "Probabile attività anomala." if score >= 70 else "Possibile attività rumorosa." if score >= 40 else "Bassa probabilità di attività malevola."
    narrative.append(f"Valutazione minaccia complessiva: {threat_msg} (risk score {score}/100, livello {level}).")

# COSTRUZIONE REPORT
    lines = [f"🧠 *INTELLIGENCE REPORT — `{ip}`*", "", "🔥 *Risk Score*", f"- Score: *{score}/100*", f"- Livello: *{level}*", f"- Confidence: *{conf_value}/100* ({conf_label})"]
    if reasons:
        lines.append("- Motivi:")
        for r in reasons: lines.append(f"  • {r}")

    lines.extend(["", "📊 *Suricata / Pattern Intelligence*", f"- Eventi totali: `{total_events}`", f"- Pattern: {top_patterns}", f"- MITRE: {mitre_summary}"])

    lines.append("")
    lines.append("🔥 *MITRE Heatmap*")
    lines.extend(mitre_heatmap_lines)

    if timeline:
        lines.append("")
        lines.append("🕒 *Micro‑Timeline Rappresentativa*")
        for entry in timeline[:10]:
            # Accesso sicuro tramite dizionario, eliminando l'unpacking di tuple
            ts = entry.get('ts', '00:00:00')
            info = entry.get('info', 'N/A')
            cls = entry.get('cls', 'noise')
            lines.append(f"- `{ts}` | {cls.upper()} | {info}")

        lines.append("")
        lines.extend(["🕒 *Mini‑Timeline ASCII*", *mini_timeline_lines])

    lines.extend(["", "🧠 *Narrativa SOC‑grade*", *[f"- {n}" for n in narrative]])
    lines.extend(["", "🌐 *OSINT Narrative*", *[f"- {n}" for n in build_osint_narrative(data, score, level, anomaly_score, burst_msg, conf_label)]])

    return "\n".join(lines)

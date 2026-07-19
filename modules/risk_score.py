from modules.intelligence import load_events
from modules.suri_classifier import classify_signature
from logger import log_error
from modules.profile import calculate_dns_anomaly

# IP di Telegram da non conteggiare nel Risk Score
IGNORE_DESTINATIONS = ["149.154.166.110", "149.154.167.91", "149.154.167.92"]

from modules import threat_logger
from modules.adaptive_learning import get_feedback_for_vectors

def is_local_tor_exit(ip):
    # Se l'IP non è una stringa valida (es. è un int, None o vuoto), non è un Tor Node
    if not isinstance(ip, str) or not ip:
        return False
    
    try:
        with open("/opt/nanobot/data/tor_exit_nodes.txt") as f:
            # Leggiamo il contenuto e controlliamo se l'IP è presente come riga
            content = f.read()
            return ip in content
    except Exception as e:
        log_error(f"[RiskScore] Errore lettura Tor Exit list: {e}")
        return False

def calculate_risk(ip=None, external_score=0, pid=None):
    """
    Risk Score v4.3 — Optimized XDR Engine con Adaptive Learning (Fase 5.1)
    """
    score = 0
    reasons = []
    
    # Recupera feedback per questo IP (Fase 5.1)
    from modules.adaptive_learning import get_feedback_for_ip
    ip_feedbacks = get_feedback_for_ip(ip) if ip else []
    feedback_reduction = sum(fb['effective_weight'] for fb in ip_feedbacks)
    feedback_reduction = min(feedback_reduction, 0.7)  # Max 70% di riduzione

    # 1. MEMORY FORENSICS (PID)
    if pid:
        try:
            from modules.mem_hunter import scan_memory_process
            mem_alerts = scan_memory_process(pid)
            if mem_alerts:
                mem_contribution = 0
                for alert in mem_alerts:
                    if "RWX" in alert or "LD_PRELOAD" in alert or "Shellcode" in alert:
                        mem_contribution += 60
                    elif "Suspicious" in alert or "Unsafe" in alert:
                        mem_contribution += 40
                    else:
                        mem_contribution += 25
                    reasons.append(f"🧠 Memoria: {alert}")
                score += mem_contribution
        except Exception as e:
            log_error(f"[RiskScore] Errore mem_hunter su PID {pid}: {e}")

    if not ip:
        return _finalize_risk("LOCAL_PROC", score, reasons)

    # 2. CARICAMENTO DATI UNIFICATO
    try:
        events = load_events(ip_filter=ip, include_flows=True)
    except Exception as e:
        log_error(f"[RiskScore] Errore load_events su {ip}: {e}")
        events = []

    # 3. PERSONA ENGINE v10.1
    if events:
        try:
            ratio, persona_status, persona_reasons = calculate_dns_anomaly(events)
            p_status_u = persona_status.upper()
            if "STEALTH" in p_status_u: score += 60
            elif "CRITICO" in p_status_u: score += 50
            elif "DIRECT_IP" in p_status_u: score += 40
            elif "LOW_COVERAGE" in p_status_u: score += 25
            elif "HIGH" in p_status_u or ratio > 0.80: score += 15

            if persona_reasons:
                reasons.append(f"🧠 Persona: {persona_status} ({persona_reasons[0]})")
            else:
                reasons.append(f"🧠 Persona: {persona_status}")
        except Exception as e:
            log_error(f"[RiskScore] Errore Persona Engine: {e}")

    # 4. SURICATA CLASSIFICATION
    total_events = 0
    for e in events:
        if e.get("dest_ip") in IGNORE_DESTINATIONS:
            continue
        total_events += 1
        sig = e.get("signature") or (e.get("alert") or {}).get("signature") or "unknown"
        try:
            cls = classify_signature(sig)
            if cls == "suspicious": score += 2
            elif cls == "threat": score += 5
            elif cls == "critical": score += 10
        except: continue

    if total_events > 0:
        reasons.append(f"🌐 Rete: {total_events} eventi analizzati")

    # 5. THREAT INTEL LOCALE
    if is_local_tor_exit(ip):
        score += 10
        reasons.append("🚩 Intel: Tor Exit Node rilevato")

    # 6. OSINT FUSION
    if external_score > 0:
        score += int(external_score * 0.8)
        reasons.append(f"🔍 OSINT: Score esterno {external_score}/100")

    # 7. CRITICAL FLOOR
    if any("STEALTH" in r or "CRITICO" in r or "Shellcode" in r for r in reasons):
        score = max(score, 85)

    return _finalize_risk(ip, score, reasons)

def _finalize_risk(target, score, reasons):
    # Applica riduzione feedback (Fase 5.1)
    from modules.adaptive_learning import get_feedback_for_ip
    ip_feedbacks = get_feedback_for_ip(target) if target else []
    feedback_reduction = sum(fb['effective_weight'] for fb in ip_feedbacks)
    feedback_reduction = min(feedback_reduction, 0.7)  # Max 70% di riduzione
    
    if feedback_reduction > 0:
        original_score = score
        score = int(score * (1 - feedback_reduction))
        reasons.append(f"🧠 Adaptive Learning: -{int(feedback_reduction*100)}% (feedback operatori)")
    
    # 3. Aggiungi Threat Intelligence Esterna (Fase 5.3 - Import locale per evitare circular import)
    if target:
        try:
            from modules.intel_extended import ti_abuseipdb, ti_greynoise
            
            # AbuseIPDB Lookup
            abuse_data = ti_abuseipdb(target)
            if abuse_data.get("ok"):
                score_val = abuse_data.get("score", 0)
                if score_val >= 80:
                    score += 30
                    reasons.append(f"🔥 AbuseIPDB: Alto rischio ({score_val}%)")
                elif score_val >= 50:
                    score += 15
                    reasons.append(f"⚠️ AbuseIPDB: Rischio medio ({score_val}%)")
            
            # GreyNoise Lookup
            gn_data = ti_greynoise(target)
            if gn_data.get("ok"):
                classification = gn_data.get("classification", "unknown")
                name = gn_data.get("name", "Unknown")
                if classification == "malicious":
                    score += 40
                    reasons.append(f"☠️ GreyNoise: Attore malevolo noto ({name})")
                elif classification == "benign":
                    score = max(0, score - 10)  # Riduci il rischio se è un servizio legittimo
                    reasons.append(f"✅ GreyNoise: Servizio legittimo ({name})")
                elif classification == "noise":
                    reasons.append(f"📡 GreyNoise: Scanner di massa noto ({name})")
        except Exception as e:
            pass  # Fallback silenzioso per non bloccare il flusso se le API falliscono
    
    score = max(0, min(100, score))  # Clamp finale tra 0 e 100
    
    # 3. Aggiungi Threat Intelligence Esterna (Fase 5.3 - Riutilizzo moduli esistenti)
    if target:
        try:
            # AbuseIPDB Lookup
            abuse_data = ti_abuseipdb(target)
            if abuse_data.get("ok"):
                score_val = abuse_data.get("score", 0)
                if score_val >= 80:
                    score += 30
                    reasons.append(f"🔥 AbuseIPDB: Alto rischio ({score_val}%)")
                elif score_val >= 50:
                    score += 15
                    reasons.append(f"⚠️ AbuseIPDB: Rischio medio ({score_val}%)")
            
            # GreyNoise Lookup
            gn_data = ti_greynoise(target)
            if gn_data.get("ok"):
                classification = gn_data.get("classification", "unknown")
                name = gn_data.get("name", "Unknown")
                if classification == "malicious":
                    score += 40
                    reasons.append(f"☠️ GreyNoise: Attore malevolo noto ({name})")
                elif classification == "benign":
                    score = max(0, score - 10)  # Riduci il rischio se è un servizio legittimo
                    reasons.append(f"✅ GreyNoise: Servizio legittimo ({name})")
                elif classification == "noise":
                    reasons.append(f"📡 GreyNoise: Scanner di massa noto ({name})")
        except Exception as e:
            pass  # Fallback silenzioso per non bloccare il flusso se le API falliscono
    
    score = max(0, min(100, score))  # Clamp finale tra 0 e 100
    
    score = min(100, score)
    if score >= 90: level = "CRITICO"
    elif score >= 70: level = "ALTO"
    elif score >= 40: level = "MEDIO"
    elif score >= 10: level = "BASSO"
    else: level = "NESSUNO"

    # 🛰️ INTEGRAZIONE THREAT ACTOR MAP (FASE 6.2)
    # Loggiamo solo eventi con risk >= 60 (MEDIUM o superiore)
    if score >= 60 and target and target not in ["LOCAL_PROC", ""]:
        try:
            # Determina il tipo di evento basato sui motivi
            event_type = "RISK_ENGINE"
            if any("Tor" in r or "TOR" in r for r in reasons):
                event_type = "TOR_EXIT_NODE"
            elif any("Persona" in r for r in reasons):
                event_type = "PERSONA_ANOMALY"
            
            threat_logger.log_threat_event({
                "ip": target,
                "type": event_type,
                "risk": score,
                "details": " | ".join(reasons[:3])  # Prime 3 ragioni
            })
        except Exception as e:
            log_error(f"[RiskScore] Errore logging su Threat Logger: {e}")

    return {
        "target": target,
        "score": score,
        "level": level,
        "reasons": reasons,
    }

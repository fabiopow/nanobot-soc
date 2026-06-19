import logging
import sys
from modules.fusion.fusion_core import fuse_event
from modules.fusion.fusion_models import create_fused_event
from modules.intel.intel_ja3 import check_ja3_reputation, load_ja3_blacklist

# Configurazione logger
logger = logging.getLogger("nanobot")

# Inizializzazione Intelligence all'avvio del modulo
try:
    load_ja3_blacklist()
except Exception as e:
    logger.error(f"⚠️ Errore inizializzazione JA3 Intelligence: {e}")

def process_tls_event(event):
    """
    [V2.0 XDR-Aware] Analizza evento TLS/QUIC, arricchisce con Intelligence JA3/JA3S
    e genera un FusedEvent standardizzato.
    """
    tls_data = event.get("tls", {})
    quic_data = event.get("quic", {})

    # 1. Estrazione Fingerprints
    ja3 = tls_data.get("ja3") or quic_data.get("ja3")
    ja3s = tls_data.get("ja3s") or quic_data.get("ja3s")
    sni = tls_data.get("sni") or event.get("dns", {}).get("rrname", "unknown")

    # --- FILTRO ANTIRUMORE (Silenzia Telegram) ---
    if sni and ("telegram.org" in sni or "api.telegram.org" in sni):
        return None  # Esci immediatamente, il sistema non elaborerà né loggherà questo evento

    # Gestione caso in cui Suricata restituisca un oggetto invece di una stringa
    if isinstance(ja3, dict): ja3 = ja3.get("hash")
    if isinstance(ja3s, dict): ja3s = ja3s.get("hash")

    # Se non abbiamo né JA3 né SNI, l'evento non è utile per la fusion XDR
    if not ja3 and (sni == "unknown" or sni is None):
        return None

    # 2. 🔥 INTELLIGENCE LOOKUP (JA3 & JA3S)
    # Analisi Client (JA3)
    rep_c, malware_c = check_ja3_reputation(ja3)
    score_c = 90 if rep_c == "malicious" else 20 if rep_c == "unknown" else 0

    # Analisi Server (JA3S)
    rep_s, malware_s = check_ja3_reputation(ja3s)
    score_s = 90 if rep_s == "malicious" else 20 if rep_s == "unknown" else 0

    # 3. 🔥 FUSIONE PROCESSO ↔ FLUSSO
    fusion_result = fuse_event(event)
    proc_data = fusion_result.get("process")

    # 4. PREPARAZIONE BLOCCHI PER FUSEDEVENT v2.0
    process_info = {
        "pid": proc_data.get("pid") if proc_data else None,
        "name": proc_data.get("name") if proc_data else "kernel/unknown",
        "path": proc_data.get("exe") if proc_data else None,
        "hash": proc_data.get("hash") if proc_data else None,
        "cmdline": proc_data.get("cmdline") if proc_data else None
    }

    network_info = {
        "proto": event.get("proto", "TCP"),
        "src": event.get("src_ip"),
        "dst": event.get("dest_ip"),
        "dst_port": event.get("dest_port"),
        "sni": sni,
        "tls_version": tls_data.get("version"),
        "quic_flag": True if quic_data else False
    }

    fp_status = "full" if (ja3 and ja3s) else "partial" if ja3 else "missing"
    fingerprints = {
        "ja3": ja3,
        "ja3s": ja3s,
        "status": fp_status,
        "anomaly_score": 0.0 
    }

    intel_info = {
        "ja3_reputation": rep_c,
        "ja3_malware_family": malware_c,
        "ja3_threat_score": score_c,
        "ja3s_reputation": rep_s,
        "ja3s_malware_family": malware_s,
        "ja3s_threat_score": score_s,
        "threat_level": "HIGH" if (rep_c == "malicious" or rep_s == "malicious") else "LOW"
    }

    # 5. GENERAZIONE FUSEDEVENT
    fused = create_fused_event(
        process=process_info,
        network=network_info,
        fingerprints=fingerprints,
        intel=intel_info
    )

    # 6. LOGGING & CRITICAL ALERTS
    if fused["intel"]["threat_level"] == "HIGH":
        malware_tag = malware_c or malware_s
        msg = f"🚨 [XDR-ALERT] {process_info['name']} (PID {process_info['pid']}) -> MALICIOUS TLS ({malware_tag}) | SNI: {sni}"
        logger.warning(msg)
        print(msg, flush=True) # Questo è giusto tenerlo perché è un'emergenza
    else:
        # Se non è MALICIOUS, declassiamo il log a DEBUG
        # In questo modo, a meno che non imposti il logger in modalità debug, non vedrai nulla
        if proc_data:
            msg = f"🧬 [TLS FUSION] {process_info['name']} (PID {process_info['pid']}) -> SNI: {sni}"
            logger.debug(msg)

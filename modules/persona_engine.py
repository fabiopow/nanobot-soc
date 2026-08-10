"""
Persona Engine v2.0 - Centralized Behavioral Profile Manager
Fonte unica di verità per il calcolo del Persona Status.
Usato da: /profile, /hunt, /correlate_ip, /persona_*, /incident
"""

import os
import json
import logging
from datetime import datetime
from collections import defaultdict

logger = logging.getLogger("nanobot")

CACHE_DIR = "/opt/nanobot/cache"

# Whitelist DNS trusted hubs (vendor noti)
TRUSTED_DNS_HUBS = [
    "akamai", "skycdn", "microsoft", "office", "google", "github",
    "windowsupdate", "live.com", "powerhouse", "ddns.net", "amazonaws",
    "cloudfront", "digicert", "sectigo", "cloudflare", "apple", "mozilla"
]

# 🔒 Persona Engine safety controls
PERSONA_COOLDOWN = {}
PERSONA_COOLDOWN_SECONDS = 5  # evita ricalcoli continui per lo stesso IP

EVENT_CACHE = {}
EVENT_CACHE_TIME = {}

DSR_CACHE = {}   # Drift / Stability / Risk cache
DSR_TIME = {}

EV_COOLDOWN = {}  # Evolution Engine cooldown (per IP)
EV_COOLDOWN_SECONDS = 60


def is_private_ip(ip):
    """Check if IP is private (RFC 1918)."""
    if not ip:
        return True
    return (
        ip.startswith("192.168.") or
        ip.startswith("10.") or
        ip.startswith("172.") or
        ip.startswith("127.") or
        ip.startswith("169.254.") or
        ip == "::1" or ip.startswith("fe80:")
    )


def calculate_persona_status(events, ip_filter=None):
    """
    [PERSONA ENGINE v2.0] Calcolo unificato del Persona Status.

    Logica:
    1. Conta DNS, payload (TLS/HTTP/QUIC), destinazioni WAN uniche
    2. Se unique_wan_dest > 3 E dns_count == 0 → 🔴 STEALTH_C2
    3. Se dns_ratio < 0.1 E payload > 50 → 🟠 LOW_COVERAGE
    4. Altrimenti → 🟢 NOMINALE
    """
    if not events:
        return 0.0, "🟢 NOMINALE", ["NO_DATA"]

    dns_count = 0
    payload_count = 0
    unique_wan_dest = set()
    reasons = []

    for e in events:
        if not isinstance(e, dict):
            continue

        src_ip = e.get("src_ip") or ""
        dst_ip = e.get("dest_ip") or ""
        event_type = str(e.get("event_type") or "").lower()
        app_proto = str(e.get("app_proto") or "").lower()

        # Filtra eventi per IP se specificato
        if ip_filter and src_ip != ip_filter and dst_ip != ip_filter:
            continue

        # Conta DNS (escludendo rumore locale)
        if event_type == "dns" or app_proto == "dns" or e.get("dest_port") == 53:
            dns_data = e.get("dns")
            if dns_data:
                d_obj = dns_data[0] if isinstance(dns_data, list) and dns_data else dns_data
                if isinstance(d_obj, dict):
                    query = str(d_obj.get('rrname') or d_obj.get('query') or "").lower()
                    if any(x in query for x in ["in-addr.arpa", ".local", ".lan", ".home"]):
                        continue
                    if any(trusted in query for trusted in TRUSTED_DNS_HUBS):
                        continue
            dns_count += 1

        # Conta payload (TLS, HTTP, QUIC, SSH, FTP, RDP, SMB)
        elif app_proto in ["tls", "http", "quic", "http3", "ssh", "ftp", "rdp", "smb"]:
            payload_count += 1
            if dst_ip and not is_private_ip(dst_ip):
                unique_wan_dest.add(dst_ip)

    total = dns_count + payload_count
    if total < 10:
        return 0.0, "🟢 NOMINALE", ["LOW_VOLUME"]

    dns_ratio = round(dns_count / max(total, 1), 2)

    # Caso A: STEALTH_C2
    if len(unique_wan_dest) > 3 and dns_count == 0:
        return 0.0, "🔴 STEALTH_C2", ["DIRECT_IP_COMMUNICATION"]

    # Caso B: LOW_COVERAGE
    if dns_ratio < 0.1 and payload_count > 50:
        return dns_ratio, "🟠 LOW_COVERAGE", ["LOW_DNS_TO_FLOW_COVERAGE"]

    # Caso C: NOMINALE
    return dns_ratio, "🟢 NOMINALE", []


def load_persona_cache(ip):
    """
    Carica il profilo Persona completo per un IP.
    Combina dati dalla cache locale con analisi live.
    """

    # 🔒 Filtro IP invalido (evita alert 0.0.0.0)
    if not ip or ip in ("0.0.0.0", "0", "", None):
        logger.debug(f"[PERSONA_ENGINE] Ignorato IP invalido: {ip!r}")
        return None

    # 🛑 Cooldown per IP (evita loop continuo e freeze)
    now_ts = datetime.now().timestamp()
    last_ts = PERSONA_COOLDOWN.get(ip, 0.0)
    if now_ts - last_ts < PERSONA_COOLDOWN_SECONDS:
        cache_file = os.path.join(CACHE_DIR, f"last_profile_{ip}.json")
        if os.path.exists(cache_file):
            try:
                with open(cache_file, 'r') as f:
                    cached_profile = json.load(f)
                    logger.debug(f"[PERSONA_ENGINE] Cooldown attivo per {ip}, uso profilo cache.")
                    return cached_profile
            except Exception as cache_err:
                logger.error(f"[PERSONA_ENGINE] Errore lettura cache per {ip} in cooldown: {cache_err}")
        # Se non c'è cache, non ricalcoliamo comunque per evitare overload
        logger.debug(f"[PERSONA_ENGINE] Cooldown attivo per {ip} ma nessuna cache disponibile.")
        return None

    PERSONA_COOLDOWN[ip] = now_ts

    try:
        import random
        if random.random() < 0.01:
            from modules.persona_evolution import cleanup_old_history
            cleanup_old_history(max_days=30)

        # 1. Carica dati grezzi dalla cache
        cache_file = os.path.join(CACHE_DIR, f"last_profile_{ip}.json")
        raw_data = {}

        if os.path.exists(cache_file):
            try:
                with open(cache_file, 'r') as f:
                    raw_data = json.load(f)
            except Exception as read_err:
                logger.error(f"[PERSONA_ENGINE] Errore lettura cache per {ip}: {read_err}")
                raw_data = {}

        # 2. Ottieni profilo comportamentale live (con caching eventi)
        from modules.intelligence import load_events

        ev_last_ts = EVENT_CACHE_TIME.get(ip, 0.0)
        if ip in EVENT_CACHE and now_ts - ev_last_ts < 10:
            events = EVENT_CACHE[ip]
            logger.debug(f"[PERSONA_ENGINE] Uso eventi cache per {ip} (<=10s).")
        else:
            events = load_events(ip_filter=ip, include_flows=True, hours=1)
            EVENT_CACHE[ip] = events
            EVENT_CACHE_TIME[ip] = now_ts
            logger.debug(f"[PERSONA_ENGINE] Caricati eventi live per {ip} (1h).")

        dns_ratio, persona_status, reasons = calculate_persona_status(events, ip_filter=ip)

        # 3. Ottieni asset label
        try:
            from modules.assets import get_asset_role
            asset_label = get_asset_role(ip) or "Standard Host"
        except Exception:
            asset_label = "Standard Host"

        # 4. Calcola score
        score = 85 if "STEALTH" in persona_status else 45 if "LOW_COVERAGE" in persona_status else 10

        # 5. Persona Evolution Engine (throttled)
        try:
            from modules.persona_evolution import (
                record_persona_state, load_persona_history,
                check_critical_shift, _normalize_status
            )

            last_history = load_persona_history(ip, max_days=1)
            should_record = (
                not last_history
                or _normalize_status(last_history[-1]["persona_status"]) != _normalize_status(persona_status)
            )

            ev_last = EV_COOLDOWN.get(ip, 0.0)
            if should_record and (now_ts - ev_last > EV_COOLDOWN_SECONDS):
                EV_COOLDOWN[ip] = now_ts
                record_persona_state(ip, persona_status, dns_ratio, score)
                shift_alert = check_critical_shift(ip)
                if shift_alert:
                    logger.warning(f"[PERSONA_EVOLUTION] {shift_alert}")
                    try:
                        from modules.telegram_alert import send_alert
                        send_alert(shift_alert)
                    except Exception as alert_err:
                        logger.error(f"[PERSONA_EVOLUTION] Invio alert Telegram fallito: {alert_err}")
            else:
                logger.debug(f"[PERSONA_EVOLUTION] Throttle attivo per {ip}, niente record/shift.")
        except Exception as e:
            logger.error(f"[PERSONA_EVOLUTION] Errore integrazione evolution engine per {ip}: {e}")

        # 6. Behavioral Delta Engine
        try:
            prev = {
                "dns_ratio": raw_data.get("dns_ratio", 0),
                "tls_entropy": raw_data.get("tls_entropy", 0),
                "unique_domains": raw_data.get("unique_domains", 0),
                "protocol_mix": raw_data.get("protocol_mix", {}),
                "ja3": raw_data.get("ja3"),
                "ja3s": raw_data.get("ja3s"),
                "tags": raw_data.get("tags", [])
            }

            curr = {
                "dns_ratio": dns_ratio,
                "tls_entropy": raw_data.get("tls_entropy", 0),
                "unique_domains": raw_data.get("unique_domains", 0),
                "protocol_mix": raw_data.get("protocol_mix", {}),
                "ja3": raw_data.get("ja3"),
                "ja3s": raw_data.get("ja3s"),
                "tags": raw_data.get("tags", [])
            }

            if raw_data:
                from modules.persona_engine_delta import record_delta
                record_delta(ip, prev, curr)
        except Exception as delta_err:
            logger.error(f"[DELTA] Errore Delta Engine per {ip}: {delta_err}")

        # 7–9. Drift, Stability, Risk (caching combinato)
        drift = None
        psi = None
        risk = None

        try:
            dsr_last_ts = DSR_TIME.get(ip, 0.0)
            if ip in DSR_CACHE and now_ts - dsr_last_ts < 120:
                drift, psi, risk = DSR_CACHE[ip]
                logger.debug(f"[PERSONA_ENGINE] Uso Drift/Stability/Risk cache per {ip} (<=120s).")
            else:
                from modules.persona_drift_engine import calculate_drift_for_ip
                from modules.persona_stability import calculate_stability
                from modules.persona_risk_projection import calculate_risk

                drift = calculate_drift_for_ip(ip, hours=24)
                logger.debug(f"[DRIFT] Drift calcolato per {ip}: {drift}")

                psi = calculate_stability(ip, hours=24)
                logger.debug(f"[STABILITY] PSI per {ip}: {psi}")

                risk = calculate_risk(ip)
                logger.debug(f"[RISK] Risk Projection per {ip}: {risk}")

                DSR_CACHE[ip] = (drift, psi, risk)
                DSR_TIME[ip] = now_ts
                
                # HOOK: Trigger behavioral auto-investigate se soglie superate
                try:
                    from modules.auto_investigate.trigger import check_behavioral_trigger
                    check_behavioral_trigger(ip, drift, psi, risk)
                except Exception as hook_err:
                    logger.warning(f"[PERSONA_ENGINE] Hook behavioral trigger fallito per {ip}: {hook_err}")
        except Exception as dsr_err:
            logger.error(f"[PERSONA_ENGINE] Errore Drift/Stability/Risk per {ip}: {dsr_err}")
            # manteniamo drift/psi/risk come None se fallisce

        # 10. Costruisci profilo completo
        profile = {
            "ip": ip,
            "persona": persona_status,
            "persona_status": persona_status,
            "score": score,
            "dns_ratio": dns_ratio,
            "asset_label": asset_label,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "reasons": reasons,
            "persona_reasons": reasons,
            "dns_count": raw_data.get("dns_count", 0),
            "bytes_out": raw_data.get("bytes_out", 0),
            "ports": raw_data.get("ports", []),
            "baseline_z": raw_data.get("baseline_z", 0),
            "risk": risk,
            "drift": drift if drift is not None else raw_data.get("drift", None),
            "psi": psi if psi is not None else raw_data.get("psi", None)
        }

        # Salva profilo in cache per uso durante il cooldown
        try:
            save_persona_cache(ip, profile)
        except Exception as save_err:
            logger.error(f"[PERSONA_ENGINE] Errore salvataggio cache profilo per {ip}: {save_err}")

        return profile

    except Exception as e:
        logger.error(f"[PERSONA_ENGINE] Errore caricamento profilo per {ip}: {e}")
        return None


def save_persona_cache(ip, data):
    """Salva dati grezzi nella cache."""
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
        cache_file = os.path.join(CACHE_DIR, f"last_profile_{ip}.json")
        with open(cache_file, 'w') as f:
            json.dump(data, f)
        return True
    except Exception as e:
        logger.error(f"[PERSONA_ENGINE] Errore salvataggio cache per {ip}: {e}")
        return False


def get_all_personas():
    """Restituisce tutti i profili Persona salvati."""
    personas = {}
    try:
        if not os.path.exists(CACHE_DIR):
            return personas

        for filename in os.listdir(CACHE_DIR):
            if filename.startswith("last_profile_") and filename.endswith(".json"):
                ip = filename.replace("last_profile_", "").replace(".json", "")
                profile = load_persona_cache(ip)
                if profile:
                    personas[ip] = profile

        return personas
    except Exception as e:
        logger.error(f"[PERSONA_ENGINE] Errore caricamento tutte le personas: {e}")
        return personas


def reset_persona(ip):
    """Resetta il profilo Persona per un IP."""
    try:
        cache_file = os.path.join(CACHE_DIR, f"last_profile_{ip}.json")
        if os.path.exists(cache_file):
            os.remove(cache_file)
            logger.info(f"[PERSONA_ENGINE] Reset profilo per {ip}")
            return True
        return False
    except Exception as e:
        logger.error(f"[PERSONA_ENGINE] Errore reset profilo per {ip}: {e}")
        return False

# /opt/nanobot/modules/intelligence.py
# ---------------------------------------------------------
# INTELLIGENCE — VERSIONE ENTERPRISE V5.4 (STABLE)
# ---------------------------------------------------------
# Sincronizzato con Dispatcher Engine v3.1
# Fix: Protezione Type-Check su ip_filter e prevenzione injection dict
import logging
import glob
import json
import subprocess
import ipaddress
import os
from collections import Counter
from functools import lru_cache
from datetime import datetime, timedelta

# Importazione moduli di arricchimento interni
from modules.asn import asn_lookup as real_asn_lookup
from modules.geoip import geoip_lookup as real_geoip_lookup


def load_events(ip_filter=None, include_flows=False, hours=24, minutes=None, limit=None, **kwargs):
    """
    [V5.5 ENTERPRISE - FIXED] Caricamento bilanciato con supporto granularità minuti,
    correzione dei flag di sbarramento e filtraggio preventivo del rumore (QUIC).
    """
    logger = logging.getLogger("nanobot")
    events = []

    # Alziamo il tetto massimo per sessioni deep hunting
    MAX_EVENTS = 60000 if ip_filter or include_flows else 30000
    force_all = True if (ip_filter or include_flows) else False

    # --- Sanitizzazione IP Filter ---
    if ip_filter and not isinstance(ip_filter, str):
        if isinstance(ip_filter, dict):
            ip_filter = ip_filter.get('text') or ip_filter.get('ip')
        else:
            ip_filter = str(ip_filter)

    if ip_filter and (ip_filter.lower() in ["none", "all", "local", "any"] or not ip_filter.strip()):
        ip_filter = None

    # --- Calcolo soglie temporali (Ancorato su UTC per Suricata) ---
    now = datetime.utcnow()
    if minutes:
        time_threshold = now - timedelta(minutes=int(minutes))
    else:
        time_threshold = now - timedelta(hours=hours)

    today_str = now.strftime('%Y-%m-%d')

    raw_files = glob.glob("/var/log/suricata/eve.json*")
    current_file = "/var/log/suricata/eve.json"
    other_files = sorted([f for f in raw_files if f != current_file], reverse=True)

    eve_files = [current_file] if os.path.exists(current_file) else []

    # Se cerchiamo roba molto recente (es. < 60m), ottimizziamo evitando i ruotati
    history_limit = 0 if (minutes and int(minutes) < 60) else (5 if (ip_filter or include_flows) else 1)
    eve_files.extend(other_files[:history_limit])

    for path in eve_files:
        if len(events) >= MAX_EVENTS:
            break

        try:
            # --- Lettura sicura e limitata, senza grep bloccante ---
            try:
                # OTTIMIZZAZIONE CRITICA: se abbiamo un ip_filter, usiamo grep/zgrep per evitare
                # di caricare in memoria centinaia di MB di log inutili, causando blocchi.
                if ip_filter:
                    if not path.endswith(".gz"):
                        # FIX CRITICO: No grep su file attivi. Usiamo tail + filtro Python per evitare blocco I/O disco.
                        cmd = ["tail", "-n", "5000", path]
                        output = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=10)
                        lines = [line for line in output.splitlines() if ip_filter in line][-2000:]
                        output = "\n".join(lines)
                    else:
                        cmd = ["zgrep", "-E", f'"src_ip":"{ip_filter}"|"dest_ip":"{ip_filter}"', path]
                        output = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=15)
                        lines = output.splitlines()[-2000:]
                        output = "\n".join(lines)
                else:
                    if not path.endswith(".gz"):
                        output = subprocess.check_output(
                            ["tail", "-n", "2000", path],
                            text=True,
                            stderr=subprocess.DEVNULL,
                            timeout=10
                        )
                    else:
                        output = subprocess.check_output(
                            ["zcat", path],
                            text=True,
                            stderr=subprocess.DEVNULL,
                            timeout=10
                        )
                    lines = output.splitlines()
            except subprocess.TimeoutExpired:
                print(f"[DEBUG] CRITICO: Timeout su file {path}, saltato.")
                continue
            except subprocess.CalledProcessError:
                lines = []

            # Parsing inverso (dai più recenti ai più vecchi) per efficienza temporale
            for line in reversed(lines):
                if len(events) >= MAX_EVENTS:
                    break
                try:
                    ev = json.loads(line)
                    if not isinstance(ev, dict):
                        continue

                    # --- Filtro Temporale Granulare ---
                    ts_str = ev.get("timestamp") or ev.get("@timestamp")
                    if ts_str:
                        clean_ts = ts_str.split(".")[0].replace("Z", "").replace("T", " ")
                        ev_time = datetime.strptime(clean_ts, "%Y-%m-%d %H:%M:%S")

                        # Se l'evento è fuori soglia (più vecchio), usciamo o saltiamo
                        if ev_time < time_threshold:
                            if not ip_filter:
                                break  # Stop se analizziamo il flusso generico cronologico
                            else:
                                continue  # Continua a cercare l'IP specifico nel resto del file

                    # --- Validazione Tipo Evento ---
                    etype = ev.get("event_type") or ev.get("type")

                    # CORREZIONE CRITICA: Se stiamo cercando alert generici (no ip_filter),
                    # accettiamo anche 'anomaly', 'tls', 'quic' se contengono dati di rilievo legati ad alert
                    if not force_all and etype not in ["alert", "anomaly", "tls", "quic"]:
                        continue

                    # --- Filtro IP Preventivo ---
                    src = ev.get("src_ip")
                    dst = ev.get("dest_ip")
                    if ip_filter and src != ip_filter and dst != ip_filter:
                        continue

                    # --- Filtro Anti-Rumore (Silenziamento QUIC Flood) ---
                    alert_obj = ev.get("alert") if isinstance(ev.get("alert"), dict) else {}
                    signature = alert_obj.get("signature") or ev.get("signature")

                    if signature and "QUIC failed decrypt" in signature:
                        continue
                    if ev.get("anomaly", {}).get("event") == "failed_decrypt":
                        continue

                    # --- Generazione Signature di Fallback se assente ---
                    if not signature:
                        p_label = str(ev.get("app_proto") or etype or "flow").upper()
                        signature = f"{p_label} to {dst or 'external'}"

                    # --- Pack ed export dell'evento normalizzato ---
                    events.append({
                        "timestamp": ts_str,
                        "info": signature,
                        "event_type": etype,
                        "app_proto": ev.get("app_proto"),
                        "src_port": ev.get("flow", {}).get("src_port") or ev.get("packet", {}).get("src_port"),
                        "dst_port": ev.get("flow", {}).get("dst_port") or ev.get("packet", {}).get("dst_port"),
                        "src_ip": src,
                        "dest_ip": dst,
                        "signature": signature,
                        "alert": alert_obj,
                        "dns": ev.get("dns") if isinstance(ev.get("dns"), dict) else {},
                        "tls": ev.get("tls") if isinstance(ev.get("tls"), dict) else {},
                        "http": ev.get("http") if isinstance(ev.get("http"), dict) else {},
                        "flow": ev.get("flow") if isinstance(ev.get("flow"), dict) else {},
                        "dest_port": ev.get("dest_port"),
                        "proto": ev.get("proto")
                    })
                except:
                    continue
        except Exception as e:
            logger.debug(f"Salto file {path}: {e}")
            continue

    return events


# --- STATISTICHE E TOP LISTS ---
def get_stats(events):
    return {
        "total_events": len(events),
        "alerts": sum(1 for e in events if e.get("event_type") == "alert"),
        "flows": sum(1 for e in events if e.get("event_type") == "flow"),
    }


def top_signature(events):
    counter = Counter(e.get("signature") for e in events if e.get("signature"))
    return counter.most_common(5)


def top_ip(events):
    counter = Counter()
    for e in events:
        if e.get("src_ip"):
            counter[e["src_ip"]] += 1
        if e.get("dest_ip"):
            counter[e["dest_ip"]] += 1
    return counter.most_common(5)


# --- CACHED ENRICHMENT ENGINE ---

@lru_cache(maxsize=2048)
def _asn_cached(ip):
    try:
        if not ip or ":" in ip:
            return "Unknown"
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback:
            return "Local"
        res = real_asn_lookup(ip)
        return res if res else "Unknown"
    except:
        return "Unknown"


@lru_cache(maxsize=2048)
def _geoip_cached(ip):
    try:
        if not ip or ":" in ip:
            return "Unknown"
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback:
            return "Local"
        res = real_geoip_lookup(ip)
        return res if res else "Unknown"
    except:
        return "Unknown"


def top_asn(events):
    counter = Counter()
    for e in events:
        if e.get("src_ip"):
            counter[_asn_cached(e["src_ip"])] += 1
        if e.get("dest_ip"):
            counter[_asn_cached(e["dest_ip"])] += 1
    return counter.most_common(5)


def top_country(events):
    counter = Counter()
    for e in events:
        if e.get("src_ip"):
            counter[_geoip_cached(e["src_ip"])] += 1
        if e.get("dest_ip"):
            counter[_geoip_cached(e["dest_ip"])] += 1
    return counter.most_common(5)


def format_top_list(title, items):
    if not items:
        return f"📊 *{title}*\nNessun dato."
    lines = [f"📊 *{title}*\n"]
    for idx, (val, count) in enumerate(items, 1):
        lines.append(f"{idx}) `{val}` — {count} eventi")
    return "\n".join(lines)

#!/usr/bin/env python3
# /opt/nanobot/main_xdr.py

import sys
from modules.secret_loader import get_telegram_token, get_telegram_chat_id
import os
import time
import yaml
import json
import logging
import logging.handlers
import traceback
# Aggiunge la directory radice al path per permettere l'import dei moduli
sys.path.append("/opt/nanobot")

# Import dai tuoi moduli
from modules.telegram_alert import send_alert
from modules.sensors.socket_shifter import build_socket_table
from modules.sensors.mem_hunter import scan_memory_processes
from modules.fusion.fusion_engine import correlate_flows_with_processes
from modules.intel.tls_parser import parse_tls_events
from modules.intel.dns_analyzer import analyze_dns_query
from modules.remediation import auto_remediate
from modules.intel.intel_ja3 import load_ja3_blacklist

# ---------------------------------------------------------
# 1. CARICAMENTO CONFIGURAZIONE
# ---------------------------------------------------------
CONFIG_PATH = "/opt/nanobot/nanobot_config.yaml"

def load_config():
    try:
        with open(CONFIG_PATH, "r") as f:
            return yaml.safe_load(f)
    except Exception as e:
        print(f"❌ Errore nel caricamento del file di configurazione: {e}")
        sys.exit(1)

CONFIG = load_config()

EVE_PATH = CONFIG["paths"]["suricata_eve"]
SCAN_INTERVAL = CONFIG["engine"]["scan_interval"]
MEM_INTERVAL = CONFIG["engine"]["mem_hunter_interval"]
RISK_THRESHOLD = CONFIG["engine"]["risk_threshold_kill"]

FEATURES = CONFIG.get("features", {})
ENABLE_TLS = FEATURES.get("enable_tls_fusion", True)
ENABLE_DNS = FEATURES.get("enable_dns_fusion", True)
ENABLE_MEM = FEATURES.get("enable_mem_hunter", True)
ENABLE_AUTO_KILL = FEATURES.get("enable_auto_kill", True)

# ---------------------------------------------------------
# 2. SETUP LOGGING
# ---------------------------------------------------------
logger = logging.getLogger("nanobot")
logger.setLevel(getattr(logging, CONFIG["logging"]["level"]))
formatter = logging.Formatter("[%(asctime)s] %(levelname)s [%(name)s]: %(message)s")

console_h = logging.StreamHandler()
console_h.setFormatter(formatter)
logger.addHandler(console_h)

file_h = logging.handlers.RotatingFileHandler(
    CONFIG["logging"]["file"], maxBytes=5_000_000, backupCount=5
)
file_h.setFormatter(formatter)
logger.addHandler(file_h)

# ---------------------------------------------------------
# 3. GENERATORE TAIL
# ---------------------------------------------------------
def follow_eve(path):
    try:
        with open(path, "r") as f:
            # Vai alla fine del file
            f.seek(0, 2)
            
            while True:
                line = f.readline()
                
                # Se non c'è una riga nuova, aspetta
                if not line:
                    time.sleep(0.5) 
                    continue
                
                # Prova a parsare la riga
                try:
                    event = json.loads(line)
                    yield event
                except json.JSONDecodeError:
                    continue
                    
    except FileNotFoundError:
        logger.error(f"File non trovato: {path}.")
        return

# ---------------------------------------------------------
# 4. MAIN LOOP
# ---------------------------------------------------------
def main():
    logger.info("🚀 Nanobot XDR v14 - Sistema di Difesa Attivo.")
    logger.info(f"Target: {EVE_PATH} | Auto-Kill: {ENABLE_AUTO_KILL}")

    # Inizializza il database JA3 all'avvio
    try:
        load_ja3_blacklist()
    except Exception as e:
        logger.error(f"⚠️ Errore nel caricamento del database JA3: {e}. Il bot continuerà senza intelligence JA3.")

    last_mem_scan = 0
    last_socket_refresh = 0
    last_heartbeat = 0

    socket_table = {}
    process_list = []
    mem_results = []

    # Avvio dello stream eve.json
    eve_stream = follow_eve(EVE_PATH)
    if eve_stream is None:
        logger.critical("❌ Impossibile avviare il loop XDR: eve.json non disponibile o inaccessibile.")
        return

    try:
        for event in eve_stream:
            # Protezione: se l'evento è vuoto, facciamo una pausa più lunga
            if not event:
                time.sleep(0.1)
                continue

            now = time.time()

            # Heartbeat informativo ogni 60 secondi
            if now - last_heartbeat > 60:
                logger.info("💓 Heartbeat: Nanobot operativo.")
                last_heartbeat = now

                # A) Aggiornamento Tabelle (Socket + Memoria)
                # Eseguiamo solo se l'intervallo è scaduto, indipendentemente dagli eventi
                if now - last_socket_refresh > SCAN_INTERVAL:
                    socket_table, process_list = build_socket_table()
                    last_socket_refresh = now
                
                if ENABLE_MEM and (now - last_mem_scan > MEM_INTERVAL):
                    mem_results = scan_memory_processes()
                    last_mem_scan = now

            # C) Iniezione dati memoria nei processi
            if ENABLE_MEM and mem_results:
                mem_index = {m["pid"]: m for m in mem_results if "pid" in m}
                for p in process_list:
                    mp = mem_index.get(p.get("pid"))
                    if mp:
                        p.update(mp)

            # D) Analisi Eventi Specifici (TLS/DNS)
            etype = event.get("event_type", "")
            tls_list = parse_tls_events([event]) if ENABLE_TLS and etype == "tls" else []
            dns_list = []
            if ENABLE_DNS and etype == "dns":
                qname = event.get("dns", {}).get("rrname")
                if qname:
                    dns_list.append(analyze_dns_query(qname))

            # E) FUSION ENGINE (Correlazione ottimizzata)
            # Correliamo solo se l'evento è un TLS, DNS, o un Flow rilevante
            if etype in ["tls", "dns", "flow"]:
                fused = correlate_flows_with_processes(
                    process_list=process_list,
                    flow_list=[event],
                    tls_list=tls_list,
                    dns_list=dns_list,
                )
            else:
                # Per tutti gli altri eventi (es. stats, alert generici), saltiamo la correlazione
                fused = []

            # F) VERDETTO E RISPOSTA
            for fe in fused:
                risk = fe.get("risk_score") or fe.get("risk") or 0

                if risk >= RISK_THRESHOLD:
                    proc_name = fe.get('proc_name', 'Unknown')
                    pid = fe.get('pid', 'N/A')
                    exe_path = fe.get('exe', 'N/A')
                    dest = f"{fe.get('dest_ip', 'N/A')}:{fe.get('dest_port', 'N/A')}"

                    logger.warning(f"⚠️ MINACCIA RILEVATA! Risk: {risk} su PID {pid}")

                    # --- ESECUZIONE AUTO-KILL ---
                    status_action = "OSSERVATO (Kill Disattivato)"
                    if ENABLE_AUTO_KILL:
                        terminated = auto_remediate(process_list, risk_threshold=RISK_THRESHOLD)
                        if terminated:
                            is_dead = any(str(t.get('pid')) == str(pid) for t in terminated)
                            status_action = "🔴 NEUTRALIZZATO (Processo Killato)" if is_dead else "🟡 AZIONE ESEGUITA"
                            for t in terminated:
                                logger.error(f"🔥 PROCESSO NEUTRALIZZATO: {t.get('exe')} (PID: {t.get('pid')})")
                        else:
                            status_action = "❌ FALLITO (Errore durante il Kill)"

                    # --- GENERAZIONE E INVIO REPORT TELEGRAM ---
                    try:
                        report = (
                            "🚨 *NANOBOT XDR INCIDENT REPORT*\n"
                            "━━━━━━━━━━━━━━━━━━━━\n"
                            f"👤 *Processo:* `{proc_name}`\n"
                            f"🆔 *PID:* `{pid}`\n"
                            f"📂 *Path:* `{exe_path}`\n"
                            f"🎯 *Destinazione:* `{dest}`\n"
                            f"📊 *Risk Score:* `{risk}/100`\n"
                            f"🛡️ *Azione:* {status_action}\n"
                            "━━━━━━━━━━━━━━━━━━━━\n"
                            f"⏰ *Timestamp:* {time.strftime('%Y-%m-%d %H:%M:%S')}"
                        )
                        send_alert(report)
                        logger.info(f"✅ Report inviato a Telegram per PID {pid}")
                    except Exception as e:
                        logger.error(f"❌ Errore durante l'invio dell'alert Telegram: {e}")
            
            # --- PAUSA DI SICUREZZA ---
            time.sleep(0.01)

    except Exception as e:
        logger.critical(f"💥 Errore fatale nel loop principale: {e}")
        traceback.print_exc()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n🛑 Arresto Nanobot richiesto (CTRL+C).")
    except Exception as e:
        print(f"💥 Errore fatale all'avvio: {e}")
        traceback.print_exc()


def get_telegram_config():
    """Carica configurazione Telegram da secret_loader invece che da YAML"""
    return {
        "token": get_telegram_token(),
        "admin_id": int(get_telegram_chat_id())
    }

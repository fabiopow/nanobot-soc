import json
import sqlite3
import os
from datetime import datetime, timedelta

# --- CONFIGURAZIONE ---
EVE_PATH = "/var/log/suricata/eve.json"
DB_PATH = "/opt/nanobot/data/baseline.db"
LOOKBACK_DAYS = 7  # Quanti giorni di storia analizzare per la media

def setup_db():
    """Inizializza il database SQLite se non esiste."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    # Tabella per le medie orarie per IP e Protocollo
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS ip_stats (
            ip TEXT,
            proto TEXT,
            avg_hourly REAL,
            event_count INTEGER,
            last_update TIMESTAMP,
            PRIMARY KEY (ip, proto)
        )
    ''')
    conn.commit()
    return conn

def update_baseline():
    print(f"[{datetime.now()}] Avvio ricalcolo baseline...")
    
    # Inizializziamo l'aggregatore
    # Struttura: stats[ip][proto] = count
    stats = {}
    time_limit = datetime.now() - timedelta(days=LOOKBACK_DAYS)
    
    if not os.path.exists(EVE_PATH):
        print(f"Errore: {EVE_PATH} non trovato.")
        return

    # 1. Parsing in streaming del file JSON
    with open(EVE_PATH, 'r') as f:
        for line in f:
            try:
                event = json.loads(line)
                # Filtro temporale (formato Suricata: 2026-04-03T...)
                ts_str = event.get("timestamp", "").split(".")[0]
                ts = datetime.strptime(ts_str, "%Y-%m-%dT%H:%M:%S")
                
                if ts < time_limit:
                    continue
                
                ip = event.get("src_ip")
                proto = event.get("app_proto", event.get("event_type", "other"))
                
                if ip:
                    if ip not in stats: stats[ip] = {}
                    stats[ip][proto] = stats[ip].get(proto, 0) + 1
            except (json.JSONDecodeError, ValueError):
                continue

    # 2. Calcolo Medie e Salvataggio
    conn = setup_db()
    cursor = conn.cursor()
    
    total_hours = LOOKBACK_DAYS * 24
    
    for ip, protos in stats.items():
        for proto, count in protos.items():
            avg_hourly = count / total_hours
            
            cursor.execute('''
                INSERT INTO ip_stats (ip, proto, avg_hourly, event_count, last_update)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(ip, proto) DO UPDATE SET
                    avg_hourly = excluded.avg_hourly,
                    event_count = excluded.event_count,
                    last_update = excluded.last_update
            ''', (ip, proto, avg_hourly, count, datetime.now()))
    
    conn.commit()
    conn.close()
    print(f"[{datetime.now()}] Baseline aggiornata con successo.")

if __name__ == "__main__":
    update_baseline()

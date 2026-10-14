import requests
import sqlite3
import os
import json
from datetime import datetime, timedelta

DB_PATH = "/opt/nanobot/data/nanobot_soc.db"
OLD_JSON_PATH = "/opt/nanobot/data/bans.json"

def init_db():
    """Inizializza il DB e migra i dati dal vecchio JSON se esiste."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # 1. Creazione Tabella
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS bans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME,
            ip TEXT UNIQUE,
            score INTEGER,
            reason TEXT,
            status TEXT DEFAULT 'ACTIVE'
        )
    ''')
    conn.commit()

    # 2. LOGICA DI MIGRAZIONE (Corretta per gestire liste)
    if os.path.exists(OLD_JSON_PATH):
        try:
            with open(OLD_JSON_PATH, 'r') as f:
                old_bans = json.load(f)
            
            # Caso A: Il file è una LISTA (Tuo caso attuale)
            if isinstance(old_bans, list):
                for entry in old_bans:
                    ip = entry.get('ip')
                    if not ip: continue
                    ts = entry.get('timestamp', datetime.now().isoformat())
                    sc = entry.get('violations', entry.get('score', 0))
                    rs = entry.get('reason', 'Migrated from JSON')

                    cursor.execute('''
                        INSERT OR IGNORE INTO bans (timestamp, ip, score, reason, status)
                        VALUES (?, ?, ?, ?, 'ACTIVE')
                    ''', (ts, ip, sc, rs))
            
            # Caso B: Il file è un DIZIONARIO (Sicurezza extra)
            elif isinstance(old_bans, dict):
                for ip, data in old_bans.items():
                    ts = data.get('timestamp', datetime.now().isoformat())
                    sc = data.get('score', 0)
                    rs = data.get('reason', 'Migrated from JSON')

                    cursor.execute('''
                        INSERT OR IGNORE INTO bans (timestamp, ip, score, reason, status)
                        VALUES (?, ?, ?, ?, 'ACTIVE')
                    ''', (ts, ip, sc, rs))

            conn.commit()
            # Rinominiamo il vecchio file per confermare la migrazione avvenuta
            os.rename(OLD_JSON_PATH, OLD_JSON_PATH + ".bak")
            print(f"✅ Migrazione completata: {len(old_bans)} record trasferiti in SQL.")
            
        except Exception as e:
            print(f"⚠️ Errore migrazione: {e}")

    conn.close()

def db_add_ban(ip, score, reason, status='ACTIVE', actor_name=None, campaign_id=None, mitre_techniques=None, geo=None, asn=None, duration_hours=None):
    """Aggiunge o aggiorna un ban nel database con caching GeoIP SOC-grade."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        # 1. Controlla se abbiamo già lat/lon in cache per questo IP
        cursor.execute("SELECT lat, lon FROM bans WHERE ip = ? AND lat IS NOT NULL LIMIT 1", (ip,))
        row = cursor.fetchone()

        if row:
            lat, lon = row

        else:
            # 2. GeoIP locale tramite MaxMind (zero chiamate esterne)
            lat = lon = None
            try:
                import geoip2.database
                db_path = "/usr/share/GeoIP/GeoLite2-City.mmdb"
                if not os.path.exists(db_path):
                    db_path = "/opt/nanobot/data/GeoLite2-City.mmdb"
                
                with geoip2.database.Reader(db_path) as reader:
                    response = reader.city(ip)
                    if response and response.location:
                        lat = response.location.latitude
                        lon = response.location.longitude
            except Exception:
                pass

        # 3. Inserisci o aggiorna il record con lat/lon + metadati SOAR
        duration_h = duration_hours if duration_hours else 24
        now_dt = datetime.now()
        expires_dt = now_dt + timedelta(hours=duration_h)
        cursor.execute('''
            INSERT OR REPLACE INTO bans
            (timestamp, ip, score, reason, status, lat, lon,
             actor_name, campaign_id, mitre_techniques, geo, asn, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (now_dt.isoformat(), ip, score, reason, status, lat, lon,
              actor_name, campaign_id, mitre_techniques, geo, asn, expires_dt.isoformat()))

        conn.commit()
        conn.close()
        return True

    except Exception as e:
        print(f"❌ Errore db_add_ban: {e}")
        return False

def db_update_ban_status(ip, new_status):
    """Aggiorna lo stato di un ban esistente (es. ACTIVE -> INACTIVE)."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("UPDATE bans SET status = ? WHERE ip = ?", (new_status, ip))
        conn.commit()
        updated = cursor.rowcount > 0
        conn.close()
        return updated
    except Exception as e:
        print(f"❌ Errore db_update_ban_status: {e}")
        return False

def db_get_all_bans():
    """Ritorna la lista completa degli IP bannati attivi."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT ip FROM bans WHERE status = 'ACTIVE' ORDER BY timestamp DESC")
    res = [row[0] for row in cursor.fetchall()]
    conn.close()
    return res

def db_get_violation_count(ip):
    """
    Interroga il DB per sapere quante volte un IP è stato bannato.
    Sostituisce la lettura del file recidivi.json.
    """
    import sqlite3
    DB_PATH = "/opt/nanobot/data/nanobot_soc.db"
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        # Contiamo tutti i record storici per questo IP
        cursor.execute("SELECT COUNT(*) FROM bans WHERE ip = ?", (ip,))
        count = cursor.fetchone()[0]
        conn.close()
        return count
    except Exception as e:
        print(f"⚠️ Errore db_get_violation_count: {e}")
        return 0

def db_clear_active_bans():
    """Imposta tutti i ban attivi come INACTIVE nel database."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("UPDATE bans SET status = 'INACTIVE' WHERE status = 'ACTIVE'")
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"❌ Errore reset SQL: {e}")
        return False

def db_clear_all_bans():
    """Elimina fisicamente tutti i record dalla tabella bans."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM bans")
        conn.commit()
        conn.close()
        return True
    except sqlite3.Error as e:
        print(f"❌ Errore durante la pulizia totale del DB: {e}")
        return False

def db_get_active_bans_structured():
    """Recupera solo i ban ATTIVI per la dashboard operativa."""
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        # FILTRO CRITICO: Solo gli ACTIVE
        cursor.execute("SELECT * FROM bans WHERE status = 'ACTIVE' ORDER BY timestamp DESC")
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    except Exception as e:
        print(f"❌ Errore db_get_active_bans_structured: {e}")
        return []

def db_get_all_bans_structured():
    """
    Recupera tutti i ban dal DB e li restituisce come lista di dizionari.
    Necessaria per la compatibilità con le funzioni di report/Telegram.
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        # Questa riga permette di accedere ai dati tramite nome colonna
        conn.row_factory = sqlite3.Row 
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM bans WHERE status = 'ACTIVE' ORDER BY timestamp DESC")
        
        rows = cursor.fetchall()
        # Convertiamo i Row di SQLite in normali dizionari Python
        results = []
        for row in rows:
            results.append(dict(row))
            
        conn.close()
        return results
    except Exception as e:
        print(f"❌ Errore db_get_all_bans_structured: {e}")
        return []

def db_get_last_ban():
    """Recupera l'ultimo ban inserito."""
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM bans WHERE status = 'ACTIVE' ORDER BY timestamp DESC LIMIT 1")
        row = cursor.fetchone()
        conn.close()
        return dict(row) if row else None
    except:
        return None

def db_get_n_bans(n=10):
    """Recupera gli ultimi N ban inseriti."""
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM bans WHERE status = 'ACTIVE' ORDER BY timestamp DESC LIMIT ?", (n,))
        rows = cursor.fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except:
        return []

def db_count_recent_bans(hours=24):
    """Conta i ban nelle ultime N ore usando SQL."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        # Calcoliamo il timestamp di soglia
        query = "SELECT COUNT(*) FROM bans WHERE timestamp >= datetime('now', ?)"
        cursor.execute(query, (f'-{hours} hours',))
        count = cursor.fetchone()[0]
        conn.close()
        return count
    except Exception as e:
        print(f"❌ Errore conteggio temporale: {e}")
        return 0

def db_get_top_offenders(limit=10):
    """Recupera gli IP con il maggior numero di ban registrati (Recidivi)."""
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Contiamo quante volte ogni IP appare nel DB
        query = """
            SELECT ip, COUNT(*) as total, MAX(timestamp) as last_seen, reason
            FROM bans 
            GROUP BY ip 
            ORDER BY total DESC 
            LIMIT ?
        """
        cursor.execute(query, (limit,))
        rows = cursor.fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        print(f"❌ Errore db_get_top_offenders: {e}")
        return []

def get_active_bans_count():
    import sqlite3
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM bans WHERE status = 'ACTIVE'")
    count = cursor.fetchone()[0]
    conn.close()
    return count

# ============================================================
# COOLDOWN MANAGER (SQLite-based)
# ============================================================

def cooldown_get(ip, action):
    """
    Ritorna il timestamp di scadenza del cooldown per un IP/azione.
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS cooldowns (
                ip TEXT,
                action TEXT,
                expires_at DATETIME,
                PRIMARY KEY (ip, action)
            )
        """)
        cursor.execute("SELECT expires_at FROM cooldowns WHERE ip = ? AND action = ?", (ip, action))
        row = cursor.fetchone()
        conn.close()
        return row[0] if row else None
    except Exception as e:
        print(f"[COOLDOWN] Errore cooldown_get: {e}")
        return None


def cooldown_set(ip, action, minutes):
    """
    Imposta un cooldown per un IP/azione.
    """
    try:
        expires_at = (datetime.now() + timedelta(minutes=minutes)).isoformat()
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO cooldowns (ip, action, expires_at)
            VALUES (?, ?, ?)
        """, (ip, action, expires_at))
        conn.commit()
        conn.close()
        return expires_at
    except Exception as e:
        print(f"[COOLDOWN] Errore cooldown_set: {e}")
        return None


def cooldown_clear(ip, action):
    """
    Rimuove il cooldown per un IP/azione.
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM cooldowns WHERE ip = ? AND action = ?", (ip, action))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"[COOLDOWN] Errore cooldown_clear: {e}")
        return False

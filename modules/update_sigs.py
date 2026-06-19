import sqlite3
import requests
import re
import os

# Percorsi aggiornati per la struttura modulare
BASE_DIR = "/opt/nanobot"
DB_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DB_DIR, "signatures.db")
RULES_URL = "https://rules.emergingthreats.net/open/suricata-5.0/emerging-all.rules"

def setup_db():
    # Crea la cartella data se non esiste
    if not os.path.exists(DB_DIR):
        os.makedirs(DB_DIR)
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("DROP TABLE IF EXISTS sigs")
    cur.execute("CREATE TABLE sigs (name TEXT PRIMARY KEY, info TEXT, ref TEXT)")
    conn.commit()
    return conn

def update():
    print("📡 Scaricando database Emerging Threats...")
    try:
        r = requests.get(RULES_URL, timeout=30)
        r.raise_for_status()
    except Exception as e:
        print(f"❌ Errore nel download: {e}")
        return

    lines = r.text.splitlines()
    conn = setup_db()
    cur = conn.cursor()
    
    print(f"Parsing di {len(lines)} regole...")
    count = 0
    for line in lines:
        if "msg:\"" in line:
            # Estrae il nome della firma
            msg_match = re.search(r'msg:"([^"]+)"', line)
            # Estrae il riferimento URL (se presente)
            ref_match = re.search(r'reference:url,([^;]+)', line)
            
            if msg_match:
                name = msg_match.group(1)
                ref = ref_match.group(1).strip() if ref_match else "N/A"
                try:
                    cur.execute("INSERT OR REPLACE INTO sigs VALUES (?, ?, ?)", 
                                (name, "Emerging Threats Intelligence", ref))
                    count += 1
                except:
                    continue
    
    conn.commit()
    conn.close()
    print(f"✅ Successo! {count} firme caricate in {DB_PATH}")

if __name__ == "__main__":
    update()

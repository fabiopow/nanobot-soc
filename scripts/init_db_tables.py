import sqlite3
import os

db_path = "/opt/nanobot/data/nanobot_soc.db"
print(f"Initializing DB at {db_path}...")

if os.path.exists(db_path):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # Drop della vecchia tabella per garantire allineamento
    cursor.execute("DROP TABLE IF EXISTS system_metrics")
    
    # Creazione con struttura ESATTA richiesta da app.py (riga 1816)
    cursor.execute('''
        CREATE TABLE system_metrics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            ram_mb REAL,
            cpu_percent REAL,
            disk_percent REAL,
            latency_ms REAL,
            gateway_status TEXT
        )
    ''')
    
    conn.commit()
    conn.close()
    print("✅ system_metrics table created with correct columns.")
else:
    print("⚠️ DB not found yet.")

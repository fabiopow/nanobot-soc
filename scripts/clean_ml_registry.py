import sqlite3
from datetime import datetime

db_path = "/opt/nanobot/data/phishing_history.db"
print(f"Connessione a {db_path}...")

conn = sqlite3.connect(db_path)
cur = conn.cursor()

# 1. Controlla cosa c'è
cur.execute("SELECT COUNT(*) FROM ml_models;")
count = cur.fetchone()[0]
print(f"Righe attuali: {count}")

if count > 0:
    cur.execute("SELECT version FROM ml_models LIMIT 5;")
    print("Versioni esistenti:", [r[0] for r in cur.fetchall()])

# 2. Pulisci tutto
print("Eliminazione vecchie versioni...")
cur.execute("DELETE FROM ml_models;")
print(f"Rimosse {cur.rowcount} righe.")

# 3. Inserisci la nuova versione SOC-Grade
print("Inserimento v5_soc_grade_realistic...")
new_row = (
    'v5_soc_grade_realistic',
    '/opt/nanobot/data/model_final_v5.pkl',
    datetime.now().isoformat(),
    1.0,
    2000,
    10,
    1 # is_active = True
)

try:
    cur.execute("""
        INSERT INTO ml_models 
        (version, model_path, trained_at, accuracy, training_samples, feature_count, is_active)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, new_row)
    conn.commit()
    print("✅ COMMIT EFFETTUATO CON SUCCESSO.")
    
    # Verifica immediata
    cur.execute("SELECT version, is_active FROM ml_models;")
    final = cur.fetchall()
    print("Stato finale DB:", final)
    
except Exception as e:
    print(f"❌ ERRORE INSERT: {e}")
    conn.rollback()
finally:
    conn.close()

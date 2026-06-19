import sqlite3
import os
import time
import statistics
from datetime import datetime

DB_PATH = "/opt/nanobot/data/baseline.db"

def init_db():
    os.makedirs("/opt/nanobot/data", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS baseline (
            ip TEXT,
            metric TEXT,
            value REAL,
            ts INTEGER
        )
    """)
    # Indice vitale per le prestazioni
    cur.execute("CREATE INDEX IF NOT EXISTS idx_ip_metric ON baseline (ip, metric)")
    conn.commit()
    conn.close()

def maintenance(days=14):
    cutoff = int(time.time()) - (days * 86400)
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("DELETE FROM baseline WHERE ts < ?", (cutoff,))
    conn.commit()
    conn.close()

def record_observation(ip, metric, value):
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO baseline (ip, metric, value, ts) VALUES (?, ?, ?, ?)",
            (ip, metric, float(value), int(time.time()))
        )
        conn.commit()
        conn.close()
    except Exception:
        pass

def _fetch_metric(ip, metric, use_weekday=True):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    if use_weekday:
        weekday = datetime.now().strftime('%w') # Più affidabile per SQLite
        cur.execute("""
            SELECT value FROM baseline
            WHERE ip = ? AND metric = ? AND strftime('%w', ts, 'unixepoch') = ?
            ORDER BY ts DESC LIMIT 100
        """, (ip, metric, str(weekday)))
    else:
        cur.execute("""
            SELECT value FROM baseline
            WHERE ip = ? AND metric = ?
            ORDER BY ts DESC LIMIT 100
        """, (ip, metric))
    rows = [r[0] for r in cur.fetchall()]
    conn.close()
    return rows

def analyze_multi_metrics(ip, metrics: dict, use_weekday=True):
    results = {}
    z_scores = []
    for metric, value in metrics.items():
        history = _fetch_metric(ip, metric, use_weekday)
        if len(history) < 5:
            results[metric] = {"level": "LEARNING", "z": 0}
            continue

        mean = statistics.mean(history)
        stdev = statistics.stdev(history) if len(history) > 1 else 1
        
        # FIX: Protezione contro divisione per zero
        if stdev == 0: stdev = 0.001 

        z = (value - mean) / stdev
        z_scores.append(z)

        if z > 3: lvl = "CRITICAL"
        elif z > 2: lvl = "HIGH"
        elif z > 1: lvl = "MEDIUM"
        else: lvl = "NORMAL"
        results[metric] = {"level": lvl, "z": round(z, 2)}

    if not z_scores:
        global_level = "LEARNING"
        avg_z = 0
    else:
        avg_z = sum(z_scores) / len(z_scores)
        if avg_z > 3: global_level = "CRITICAL"
        elif avg_z > 2: global_level = "HIGH"
        elif avg_z > 1: global_level = "MEDIUM"
        else: global_level = "NORMAL"

    return {"metrics": results, "avg_z": round(avg_z, 2), "global_level": global_level}

def compute_risk_multiplier(
    anomaly_level,
    avg_z,
    dga_entropy_flag=False,
    unknown_asn_flag=False,
    beaconing_flag=False
):
    multiplier = 1.0

    # 1. Impatto dell'anomalia statistica (Baseline)
    if anomaly_level == "MEDIUM":
        multiplier += 0.25
    elif anomaly_level == "HIGH":
        multiplier += 0.50
    elif anomaly_level == "CRITICAL":
        multiplier += 1.00

    # 2. Flag predittivi (Heuristic / XDR-style)
    if dga_entropy_flag:
        multiplier += 0.40   # Dominio ad alta entropia (possibile DGA)
    if unknown_asn_flag:
        multiplier += 0.20   # ASN sconosciuto / hosting / VPN
    if beaconing_flag:
        multiplier += 0.50   # Pattern di beaconing rilevato

    # 3. Cap massimo per evitare esplosioni del punteggio
    if multiplier > 3.0:
        multiplier = 3.0

    return round(multiplier, 2)

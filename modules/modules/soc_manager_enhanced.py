"""
SOC Manager Enhanced - Worker più intelligente per ban automatici
Estende auto_ban_spamhaus_threats() con criteri più ampi
"""

import sqlite3
from datetime import datetime, timedelta
from modules.persistence_mgr import DB_PATH
from modules.soc_manager import get_es_client, get_last_reset
import config
from modules.whitelist_manager import load_whitelist


def is_signature_whitelisted(signature: str) -> bool:
    """Verifica se una signature è nella whitelist SOC noise_signatures."""
    try:
        soc_wl = load_whitelist("soc")
        if not soc_wl:
            return False
        
        noise_sigs = soc_wl.get('noise_signatures', [])
        sig_lower = signature.lower()
        
        # Controlla se la signature contiene una delle noise signatures
        for noise in noise_sigs:
            if noise.lower() in sig_lower:
                return True
        
        return False
    except Exception as e:
        print(f"⚠️  Errore controllo whitelist: {e}")
        return False


def auto_ban_critical_threats():
    """
    Banna IP esterni con alert critical (severity >= 3) nelle ultime 24h.
    Esclude IP interni (192.168.x.x, 10.x.x.x, 172.16-31.x.x)
    """
    try:
        es = get_es_client()
        last_reset = get_last_reset()
        
        # Query per IP esterni con alert critical
        query = {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gte": last_reset}}},
                        {"range": {"alert.severity": {"gte": 3}}}
                    ],
                    "must_not": [
                        {"term": {"src_ip": "192.168.1.54"}},  # Whitelist interno
                        {"term": {"src_ip": "192.168.1.136"}},
                        {"term": {"src_ip": "192.168.1.195"}},
                        {"term": {"src_ip": "192.168.1.155"}},
                        {"prefix": {"src_ip": "10."}},
                        {"prefix": {"src_ip": "172.16."}},
                        {"prefix": {"src_ip": "172.17."}},
                        {"prefix": {"src_ip": "172.18."}},
                        {"prefix": {"src_ip": "172.19."}},
                        {"prefix": {"src_ip": "172.20."}},
                        {"prefix": {"src_ip": "172.21."}},
                        {"prefix": {"src_ip": "172.22."}},
                        {"prefix": {"src_ip": "172.23."}},
                        {"prefix": {"src_ip": "172.24."}},
                        {"prefix": {"src_ip": "172.25."}},
                        {"prefix": {"src_ip": "172.26."}},
                        {"prefix": {"src_ip": "172.27."}},
                        {"prefix": {"src_ip": "172.28."}},
                        {"prefix": {"src_ip": "172.29."}},
                        {"prefix": {"src_ip": "172.30."}},
                        {"prefix": {"src_ip": "172.31."}}
                    ]
                }
            },
            "aggs": {
                "threat_ips": {
                    "terms": {
                        "field": "src_ip",
                        "size": 50,
                        "min_doc_count": 3  # Almeno 3 alert
                    }
                }
            }
        }
        
        res = es.search(index=config.ES_INDEX, body=query)
        buckets = res.get('aggregations', {}).get('threat_ips', {}).get('buckets', [])
        
        if not buckets:
            return "✅ Nessuna minaccia esterna critica rilevata."
        
        # Connessione al database
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Ottieni ban esistenti
        cursor.execute("SELECT ip FROM bans WHERE status = 'ACTIVE'")
        existing_bans = {row[0] for row in cursor.fetchall()}
        
        new_bans_count = 0
        new_bans_list = []
        
        for bucket in buckets:
            ip = bucket['key']
            hits = bucket['doc_count']
            
            if ip not in existing_bans:
                # Verifica se è già recidivo
                cursor.execute("SELECT COUNT(*) FROM bans WHERE ip = ?", (ip,))
                prev_count = cursor.fetchone()[0]
                
                if prev_count > 0:
                    reason = f"[⚠️ RECIDIVO #{prev_count + 1}] AUTO-SOC: Critical Threat Detected ({hits} hits)"
                else:
                    reason = f"[🚫 BAN #1] AUTO-SOC: Critical Threat Detected ({hits} hits)"
                
                # Inserisci nel database
                timestamp = datetime.now().isoformat()
                cursor.execute("""
                    INSERT INTO bans (ip, reason, score, status, timestamp)
                    VALUES (?, ?, ?, ?, ?)
                """, (ip, reason, 20, "ACTIVE", timestamp))
                
                new_bans_count += 1
                new_bans_list.append(f"{ip} ({hits} hits)")
        
        conn.commit()
        conn.close()
        
        if new_bans_count > 0:
            return f"🛡️ {new_bans_count} nuovi IP critici bannati: {', '.join(new_bans_list[:5])}"
        else:
            return "✅ Nessun nuovo ban necessario (tutti già bannati)."
            
    except Exception as e:
        return f"❌ Errore in auto_ban_critical_threats: {e}"


def auto_ban_recurring_attackers():
    """
    Banna IP esterni che appaiono in almeno 10 alert nelle ultime 24h.
    """
    try:
        es = get_es_client()
        
        # Calcola timestamp 24h fa
        now = datetime.utcnow()
        cutoff = (now - timedelta(hours=24)).strftime('%Y-%m-%dT%H:%M:%SZ')
        
        query = {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gte": cutoff}}},
                        {"exists": {"field": "src_ip"}}
                    ],
                    "must_not": [
                        {"prefix": {"src_ip": "192.168."}},
                        {"prefix": {"src_ip": "10."}},
                        {"prefix": {"src_ip": "172.16."}},
                        {"prefix": {"src_ip": "172.17."}},
                        {"prefix": {"src_ip": "172.18."}},
                        {"prefix": {"src_ip": "172.19."}},
                        {"prefix": {"src_ip": "172.2"}},
                        {"prefix": {"src_ip": "172.3"}}
                    ]
                }
            },
            "aggs": {
                "attackers": {
                    "terms": {
                        "field": "src_ip",
                        "size": 100,
                        "min_doc_count": 10  # Almeno 10 alert
                    }
                }
            }
        }
        
        res = es.search(index=config.ES_INDEX, body=query)
        buckets = res.get('aggregations', {}).get('attackers', {}).get('buckets', [])
        
        if not buckets:
            return "✅ Nessun attaccante ricorrente rilevato."
        
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT ip FROM bans WHERE status = 'ACTIVE'")
        existing_bans = {row[0] for row in cursor.fetchall()}
        
        new_bans_count = 0
        
        for bucket in buckets:
            ip = bucket['key']
            hits = bucket['doc_count']
            
            if ip not in existing_bans:
                reason = f"[🔁 RECURRING] AUTO-SOC: {hits} alert in 24h"
                timestamp = datetime.now().isoformat()
                
                cursor.execute("""
                    INSERT INTO bans (ip, reason, score, status, timestamp)
                    VALUES (?, ?, ?, ?, ?)
                """, (ip, reason, 15, "ACTIVE", timestamp))
                
                new_bans_count += 1
        
        conn.commit()
        conn.close()
        
        if new_bans_count > 0:
            return f"🛡️ {new_bans_count} attaccanti ricorrenti bannati."
        else:
            return "✅ Nessun nuovo ban necessario."
            
    except Exception as e:
        return f"❌ Errore in auto_ban_recurring_attackers: {e}"

"""
TI Alert Engine - FASE 21 (Step 4)

3 trigger logici per alert proattivi TI (SOLO FLAG, no auto-ban):

Trigger 1: TI + Suricata severity alta
   - severity >= 3
   - ti_enriched == true
   - ti_confidence >= 70
   → Alert "TI-CRITICAL"

Trigger 2: TI da fonte "high-trust"
   - ti_source in {threatfox, malwarebazaar, otx}
   - ti_tags contiene c2, ransomware, apt
   → Alert "TI-HIGH-PRIORITY"

Trigger 3: TI + cluster critico
   - evento in cluster DBSCAN critico (FASE 16)
   - ti_enriched == true
   → Alert "TI-CLUSTER"

Storage: tabella ti_alerts in nanobot_soc.db
Notifica: Telegram con messaggio strutturato
"""

import sqlite3
import json
import logging
from datetime import datetime
from typing import Dict, Optional

logger = logging.getLogger(__name__)

SOC_DB = "/opt/nanobot/data/nanobot_soc.db"

# Fonti high-trust
HIGH_TRUST_SOURCES = {'threatfox', 'malwarebazaar', 'otx'}
CRITICAL_TAGS = {'c2', 'ransomware', 'apt', 'botnet', 'trojan'}


def init_ti_alerts_table():
    """Crea tabella ti_alerts se non esiste"""
    conn = sqlite3.connect(SOC_DB)
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS ti_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                alert_type TEXT,
                ip TEXT,
                event_signature TEXT,
                severity INTEGER,
                ti_source TEXT,
                ti_confidence REAL,
                ti_tags TEXT,
                ti_first_seen TEXT,
                ti_last_seen TEXT,
                internal_host TEXT,
                direction TEXT,
                cluster_name TEXT,
                cluster_score REAL,
                raw_hit TEXT,
                sent_telegram INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ti_alerts_timestamp ON ti_alerts(timestamp)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ti_alerts_type ON ti_alerts(alert_type)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ti_alerts_ip ON ti_alerts(ip)")
        conn.commit()
        logger.info("[TI-ALERT] Tabella ti_alerts creata/verificata")
    finally:
        conn.close()


def maybe_send_ti_alert(hit: Dict) -> Optional[str]:
    """
    Valuta se inviare alert TI basato su 3 trigger.
    
    Args:
        hit: evento Suricata con campi ti_enriched, ti_confidence, etc.
    
    Returns:
        tipo alert inviato ('TI-CRITICAL', 'TI-HIGH-PRIORITY', 'TI-CLUSTER') o None
    """
    if not hit.get('ti_enriched'):
        return None

    sev = hit.get('severity', 1)
    ti_conf = hit.get('ti_confidence', 0) * 100  # Converti in percentuale
    ti_source = hit.get('ti_source', '')
    ti_tags_str = hit.get('ti_tags', '[]')
    
    try:
        ti_tags = json.loads(ti_tags_str) if isinstance(ti_tags_str, str) else ti_tags_str
    except:
        ti_tags = []

    # Normalizza tags in lowercase per matching
    ti_tags_lower = [t.lower() for t in ti_tags]
    
    # Verifica se fonte high-trust
    high_trust = ti_source in HIGH_TRUST_SOURCES
    
    # Verifica se ha tag critico
    has_critical_tag = any(tag in CRITICAL_TAGS for tag in ti_tags_lower)

    # ═══════════════════════════════════════════════
    # TRIGGER 1: TI + Suricata severity alta
    # ═══════════════════════════════════════════════
    if sev >= 3 and ti_conf >= 70:
        alert_type = 'TI-CRITICAL'
        logger.info(f"[TI-ALERT] Trigger 1: {hit.get('src_ip')} severity={sev} conf={ti_conf}")
        save_ti_alert(hit, alert_type)
        send_ti_telegram_alert(hit, alert_type)
        return alert_type

    # ═══════════════════════════════════════════════
    # TRIGGER 2: TI da fonte "high-trust" con tag critico
    # ═══════════════════════════════════════════════
    if high_trust and has_critical_tag:
        alert_type = 'TI-HIGH-PRIORITY'
        logger.info(f"[TI-ALERT] Trigger 2: {hit.get('src_ip')} source={ti_source} tags={ti_tags}")
        save_ti_alert(hit, alert_type)
        send_ti_telegram_alert(hit, alert_type)
        return alert_type

    # ═══════════════════════════════════════════════
    # TRIGGER 3: TI + cluster critico
    # ═══════════════════════════════════════════════
    cluster_info = _get_cluster_for_ip(hit.get('src_ip') or hit.get('dest_ip'))
    if cluster_info and cluster_info.get('avg_threat', 0) >= 80:
        alert_type = 'TI-CLUSTER'
        hit['cluster_name'] = cluster_info.get('name', 'Unknown')
        hit['cluster_score'] = cluster_info.get('avg_threat', 0)
        logger.info(f"[TI-ALERT] Trigger 3: {hit.get('src_ip')} cluster={cluster_info.get('name')}")
        save_ti_alert(hit, alert_type)
        send_ti_telegram_alert(hit, alert_type)
        return alert_type

    return None


def _get_cluster_for_ip(ip: str) -> Optional[Dict]:
    """Ritorna info cluster a cui appartiene l'IP (da SOAR Event Engine)"""
    if not ip:
        return None
    try:
        from modules.soar_event_engine import _get_cluster_info
        return _get_cluster_info(ip)
    except Exception as e:
        logger.debug(f"[TI-ALERT] Errore cluster info: {e}")
        return None


def save_ti_alert(hit: Dict, alert_type: str):
    """Salva alert in tabella ti_alerts"""
    conn = sqlite3.connect(SOC_DB)
    try:
        conn.execute("""
            INSERT INTO ti_alerts 
            (timestamp, alert_type, ip, event_signature, severity, 
             ti_source, ti_confidence, ti_tags, ti_first_seen, ti_last_seen,
             internal_host, direction, cluster_name, cluster_score, raw_hit)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            hit.get('@timestamp', datetime.now().isoformat()),
            alert_type,
            hit.get('src_ip') or hit.get('dest_ip'),
            hit.get('alert', {}).get('signature', 'Unknown'),
            hit.get('severity', 1),
            hit.get('ti_source'),
            hit.get('ti_confidence'),
            hit.get('ti_tags', '[]'),
            hit.get('ti_first_seen'),
            hit.get('ti_last_seen'),
            hit.get('dest_ip') if hit.get('src_ip') != hit.get('internal_ip') else hit.get('src_ip'),
            'OUTBOUND' if hit.get('src_ip') == hit.get('internal_ip') else 'INBOUND',
            hit.get('cluster_name'),
            hit.get('cluster_score'),
            json.dumps(hit)
        ))
        conn.commit()
        logger.info(f"[TI-ALERT] Alert salvato: {alert_type} per {hit.get('src_ip')}")
    except Exception as e:
        logger.error(f"[TI-ALERT] Errore salvataggio: {e}")
    finally:
        conn.close()


def send_ti_telegram_alert(hit: Dict, alert_type: str):
    """Invia alert Telegram strutturato"""
    try:
        from modules.telegram_alert import send_alert
        
        ip = hit.get('src_ip') or hit.get('dest_ip')
        signature = hit.get('alert', {}).get('signature', 'Unknown')
        severity = hit.get('severity', 1)
        ti_source = hit.get('ti_source', 'unknown')
        ti_conf = hit.get('ti_confidence', 0) * 100
        ti_tags_str = hit.get('ti_tags', '[]')
        
        try:
            ti_tags = json.loads(ti_tags_str) if isinstance(ti_tags_str, str) else ti_tags_str
        except:
            ti_tags = []
        
        internal_host = hit.get('dest_ip') if hit.get('src_ip') == hit.get('internal_ip') else hit.get('src_ip')
        direction = 'OUTBOUND' if hit.get('src_ip') == hit.get('internal_ip') else 'INBOUND'
        cluster_name = hit.get('cluster_name', '-')
        cluster_score = hit.get('cluster_score', 0)
        
        # Costruisci messaggio
        msg = f"🧠 [{alert_type}] Match Threat Intelligence + Suricata\n\n"
        msg += f"🔹 IP: `{ip}`\n"
        msg += f"🔹 Evento: {signature}\n"
        msg += f"🔹 Severity: {severity} ({'HIGH' if severity >= 3 else 'MEDIUM'})\n\n"
        
        msg += "📡 Threat Intelligence:\n"
        msg += f"└ Source: {ti_source}\n"
        msg += f"└ Confidence: {ti_conf:.0f}\n"
        msg += f"└ Tags: {', '.join(ti_tags[:5]) if ti_tags else '-'}\n"
        
        if hit.get('ti_first_seen'):
            msg += f"└ First seen: {hit['ti_first_seen'][:10]}\n"
        if hit.get('ti_last_seen'):
            msg += f"└ Last seen: {hit['ti_last_seen'][:10]}\n"
        
        msg += "\n📍 Contesto:\n"
        msg += f"└ Host interno: `{internal_host}`\n"
        msg += f"└ Direzione: {direction}\n"
        if cluster_name != '-':
            msg += f"└ Cluster: \"{cluster_name}\" (score {cluster_score:.1f})\n"
        
        msg += "\n🔗 Dashboard:\n"
        msg += f"└ TI Correlation: https://nanobot/threat-intel?ip={ip}\n"
        msg += f"└ Evento: https://nanobot/alerts/suricata?id={hit.get('_id', 'unknown')}"
        
        # Invia Telegram
        send_alert(msg, silent=False)
        
        logger.info(f"[TI-ALERT] Alert Telegram inviato: {alert_type} per {ip}")
        
    except Exception as e:
        logger.error(f"[TI-ALERT] Errore invio Telegram: {e}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    print("🚀 TI Alert Engine - inizializzazione")
    init_ti_alerts_table()
    print("✅ Tabella ti_alerts pronta")

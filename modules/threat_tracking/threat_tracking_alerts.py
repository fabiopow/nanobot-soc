"""
Threat Tracking Advanced Alerting - Fase 5
Invia notifiche Telegram per:
- Nuovi threat actors (first seen)
- Attori recidivi (già visti che tornano)
- Nuove campagne rilevate
- Campagne con infrastruttura ricorrente (stesso ASN/provider)
- Correlazioni campaign ↔ actor
"""
import os
import logging
import yaml
from datetime import datetime, timedelta
from typing import Dict, Optional, List

logger = logging.getLogger(__name__)

CONFIG_FILE = "/opt/nanobot/nanobot_config.yaml"
LAST_ACTOR_CHECK_FILE = "/opt/nanobot/data/last_actor_check.txt"
LAST_CAMPAIGN_CHECK_FILE = "/opt/nanobot/data/last_tt_campaign_check.txt"
SENT_ALERTS_FILE = "/opt/nanobot/data/sent_tracking_alerts.json"


def _load_config() -> Dict:
    """Carica configurazione threat_tracking_alerts da YAML"""
    if not os.path.exists(CONFIG_FILE):
        return {"enabled": False}
    
    try:
        with open(CONFIG_FILE, 'r') as f:
            config = yaml.safe_load(f)
        return config.get("threat_tracking_alerts", {"enabled": False})
    except Exception as e:
        logger.error(f"[TT-Alerts] Errore config: {e}")
        return {"enabled": False}


def _load_sent_alerts() -> Dict:
    """Carica storico alert inviati (per evitare duplicati)"""
    import json
    if not os.path.exists(SENT_ALERTS_FILE):
        return {"actors": {}, "campaigns": {}, "infrastructure": {}}
    
    try:
        with open(SENT_ALERTS_FILE, 'r') as f:
            return json.load(f)
    except:
        return {"actors": {}, "campaigns": {}, "infrastructure": {}}


def _save_sent_alerts(sent: Dict):
    """Salva storico alert inviati"""
    import json
    try:
        with open(SENT_ALERTS_FILE, 'w') as f:
            json.dump(sent, f, indent=2)
    except Exception as e:
        logger.error(f"[TT-Alerts] Errore save: {e}")


def _send(message: str, silent: bool = False) -> bool:
    """Invia alert tramite telegram_alert.send_alert"""
    try:
        from modules.telegram_alert import send_alert
        return send_alert(message, silent=silent)
    except ImportError:
        logger.error("[TT-Alerts] telegram_alert non disponibile")
        return False


def _is_recently_alerted(sent: Dict, category: str, key: str, hours: int = 24) -> bool:
    """Verifica se è stato già inviato un alert per questa chiave nelle ultime X ore"""
    history = sent.get(category, {})
    if key not in history:
        return False
    
    last_sent = datetime.fromisoformat(history[key])
    return (datetime.now() - last_sent) < timedelta(hours=hours)


def _mark_alerted(sent: Dict, category: str, key: str):
    """Registra che è stato inviato un alert"""
    if category not in sent:
        sent[category] = {}
    sent[category][key] = datetime.now().isoformat()
    
    # Pulisci entry vecchie (> 7 giorni) per evitare crescita infinita
    cutoff = datetime.now() - timedelta(days=7)
    sent[category] = {
        k: v for k, v in sent[category].items()
        if datetime.fromisoformat(v) > cutoff
    }


# ═══════════════════════════════════════════════════════════
# 1. ALERT NUOVO THREAT ACTOR (First Seen)
# ═══════════════════════════════════════════════════════════
def alert_new_actor(actor_id: str, session_data: Dict) -> bool:
    """
    Notifica quando viene identificato un NUOVO threat actor
    (mai visto prima).
    """
    config = _load_config()
    if not config.get("enabled", False):
        return False
    if not config.get("new_actors", True):
        return False
    
    sent = _load_sent_alerts()
    if _is_recently_alerted(sent, "actors", actor_id, hours=48):
        return False
    
    # Costruisci messaggio
    source_ip = session_data.get("source_ip", "N/A")
    severity = session_data.get("severity_max", "UNKNOWN")
    ttps = session_data.get("ttps", [])
    ports = session_data.get("target_ports", [])
    
    msg = (
        f"🆕 <b>Nuovo Threat Actor Rilevato</b>\n\n"
        f"🎯 <b>Actor ID:</b> <code>{actor_id}</code>\n"
        f"📡 <b>Source IP:</b> <code>{source_ip}</code>\n"
        f"🔥 <b>Severity:</b> {severity}\n"
        f"⏱️ <b>First seen:</b> {datetime.now().strftime('%Y-%m-%d %H:%M')}\n"
    )
    
    if ttps:
        msg += f"🎭 <b>TTPs:</b> {', '.join(ttps[:5])}\n"
    if ports:
        msg += f"🔌 <b>Ports:</b> {', '.join(str(p) for p in ports[:5])}\n"
    
    msg += (
        f"\n📊 <i>Usa /auto_investigate track actor {actor_id}</i>\n"
        f"<i>per vedere il profilo completo.</i>"
    )
    
    success = _send(msg, silent=False)
    
    if success:
        _mark_alerted(sent, "actors", actor_id)
        _save_sent_alerts(sent)
        logger.info(f"[TT-Alerts] Notifica nuovo attore: {actor_id}")
    
    return success


# ═══════════════════════════════════════════════════════════
# 2. ALERT ATTORE RECIDIVO (torna dopo N giorni)
# ═══════════════════════════════════════════════════════════
def alert_recurring_actor(actor_id: str, session_count: int, 
                          days_since_first: int, source_ip: str) -> bool:
    """
    Notifica quando un attore già noto torna all'attacco.
    """
    config = _load_config()
    if not config.get("enabled", False):
        return False
    if not config.get("recurring_actors", True):
        return False
    
    # Soglia minima sessioni per considerare recidivo
    min_sessions = config.get("min_sessions_recurring", 3)
    if session_count < min_sessions:
        return False
    
    sent = _load_sent_alerts()
    cooldown_hours = config.get("recurring_cooldown_hours", 24)
    if _is_recently_alerted(sent, "recurring", actor_id, hours=cooldown_hours):
        return False
    
    msg = (
        f"⚠️ <b>Attore RECIDIVO</b>\n\n"
        f"🎯 <b>Actor ID:</b> <code>{actor_id}</code>\n"
        f"📡 <b>Source IP:</b> <code>{source_ip}</code>\n"
        f"🔄 <b>Sessioni totali:</b> {session_count}\n"
        f"📅 <b>Prima visto:</b> {days_since_first} giorni fa\n"
        f"⏰ <b>Ultima attività:</b> {datetime.now().strftime('%Y-%m-%d %H:%M')}\n\n"
        f"🚨 <i>Attore persistente - richiede attenzione!</i>\n\n"
        f"📊 <i>/auto_investigate track actor {actor_id}</i>"
    )
    
    success = _send(msg, silent=False)
    
    if success:
        _mark_alerted(sent, "recurring", actor_id)
        _save_sent_alerts(sent)
        logger.info(f"[TT-Alerts] Notifica attore recidivo: {actor_id} (sessions: {session_count})")
    
    return success


# ═══════════════════════════════════════════════════════════
# 3. ALERT NUOVA CAMPAGNA
# ═══════════════════════════════════════════════════════════
def alert_new_campaign(campaign_id: str, campaign_data: Dict) -> bool:
    """
    Notifica quando viene rilevata una nuova campagna.
    """
    config = _load_config()
    if not config.get("enabled", False):
        return False
    if not config.get("new_campaigns", True):
        return False
    
    # Soglia risk score minima
    min_risk = config.get("min_campaign_risk", 60.0)
    risk_score = campaign_data.get("risk_score", 0)
    if risk_score < min_risk:
        return False
    
    sent = _load_sent_alerts()
    if _is_recently_alerted(sent, "campaigns", campaign_id, hours=48):
        return False
    
    family = campaign_data.get("family", "Unknown")
    cluster_type = campaign_data.get("cluster_type", "UNKNOWN")
    ioc_count = campaign_data.get("ioc_count", 0)
    
    # Emoji per cluster type
    type_emoji = {
        "BOTNET": "🤖", "SCANNER": "🔍", "BRUTEFORCE": "🔐",
        "C2": "🎯", "APT": "👤"
    }.get(cluster_type, "❓")
    
    msg = (
        f"🏴‍☠️ <b>Nuova Campagna Rilevata</b>\n\n"
        f"{type_emoji} <b>Tipo:</b> {cluster_type}\n"
        f"🆔 <b>ID:</b> <code>{campaign_id}</code>\n"
        f"🏷️ <b>Family:</b> {family[:60]}{'...' if len(family) > 60 else ''}\n"
        f"🔥 <b>Risk Score:</b> {risk_score:.0f}/100\n"
        f"🎯 <b>IOCs:</b> {ioc_count}\n"
        f"⏱️ <b>Rilevata:</b> {datetime.now().strftime('%Y-%m-%d %H:%M')}\n\n"
        f"📊 <i>Vedi: http://localhost:8000/auto-investigate/campaign-intelligence</i>"
    )
    
    success = _send(msg, silent=(risk_score < 80))
    
    if success:
        _mark_alerted(sent, "campaigns", campaign_id)
        _save_sent_alerts(sent)
        logger.info(f"[TT-Alerts] Notifica nuova campagna: {campaign_id}")
    
    return success


# ═══════════════════════════════════════════════════════════
# 4. ALERT INFRASTRUTTURA RICORRENTE (stesso ASN/provider)
# ═══════════════════════════════════════════════════════════
def alert_shared_infrastructure(asn: str, campaign_ids: List[str],
                                 campaigns_info: List[Dict]) -> bool:
    """
    Notifica quando multiple campagne condividono stessa infrastruttura.
    (Possibile stessa origine / stesso attore)
    """
    config = _load_config()
    if not config.get("enabled", False):
        return False
    if not config.get("shared_infrastructure", True):
        return False
    
    if len(campaign_ids) < 2:
        return False
    
    sent = _load_sent_alerts()
    cooldown_hours = config.get("infra_cooldown_hours", 24)
    if _is_recently_alerted(sent, "infrastructure", asn, hours=cooldown_hours):
        return False
    
    msg = (
        f"🔗 <b>Infrastruttura Condivisa Rilevata</b>\n\n"
        f"🏢 <b>ASN:</b> {asn}\n"
        f"📊 <b>Campagne correlate:</b> {len(campaign_ids)}\n\n"
        f"<b>Campagne che condividono questo ASN:</b>\n"
    )
    
    for info in campaigns_info[:5]:
        msg += (
            f"  • <code>{info.get('campaign_id', '')[:18]}...</code>\n"
            f"    {info.get('family', 'Unknown')[:40]}{'...' if len(info.get('family', '')) > 40 else ''}\n"
            f"    Risk: {info.get('risk_score', 0):.0f} | {info.get('cluster_type', 'UNK')}\n"
        )
    
    if len(campaign_ids) > 5:
        msg += f"\n<i>...e altre {len(campaign_ids) - 5} campagne</i>\n"
    
    msg += (
        f"\n🚨 <b>Possibile stesso threat actor!</b>\n\n"
        f"📊 <i>Vedi: http://localhost:8000/auto-investigate/campaign-intelligence</i>"
    )
    
    success = _send(msg, silent=False)
    
    if success:
        _mark_alerted(sent, "infrastructure", asn)
        _save_sent_alerts(sent)
        logger.info(f"[TT-Alerts] Notifica infrastruttura condivisa: ASN {asn} → {len(campaign_ids)} campagne")
    
    return success


# ═══════════════════════════════════════════════════════════
# 5. REPORT GIORNALIERO (opzionale)
# ═══════════════════════════════════════════════════════════
def send_daily_summary() -> bool:
    """
    Invia riepilogo giornaliero threat tracking.
    Da chiamare via cron/scheduler.
    """
    config = _load_config()
    if not config.get("enabled", False):
        return False
    if not config.get("daily_summary", False):
        return False
    
    try:
        import sqlite3
        conn = sqlite3.connect("/opt/nanobot/data/threat_tracking.db")
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        # Stats ultimi 24h
        cur.execute("""
            SELECT COUNT(*) FROM threat_actors 
            WHERE created_at > datetime('now', '-24 hours')
        """)
        new_actors_24h = cur.fetchone()[0]
        
        cur.execute("""
            SELECT COUNT(*) FROM attack_sessions 
            WHERE start_time > datetime('now', '-24 hours')
        """)
        sessions_24h = cur.fetchone()[0]
        
        cur.execute("SELECT COUNT(*) FROM threat_actors")
        total_actors = cur.fetchone()[0]
        
        cur.execute("SELECT COUNT(*) FROM campaigns WHERE status = 'ACTIVE'")
        active_campaigns = cur.fetchone()[0]
        
        # Top actor della giornata
        cur.execute("""
            SELECT ta.actor_id, COUNT(*) as session_count
            FROM attack_sessions s
            JOIN threat_actors ta ON s.actor_id = ta.actor_id
            WHERE s.start_time > datetime('now', '-24 hours')
            GROUP BY ta.actor_id
            ORDER BY session_count DESC
            LIMIT 1
        """)
        top_actor = cur.fetchone()
        
        conn.close()
        
        msg = (
            f"📊 <b>Threat Tracking - Daily Report</b>\n"
            f"<i>{datetime.now().strftime('%Y-%m-%d')}</i>\n\n"
            f"🆕 <b>Nuovi attori (24h):</b> {new_actors_24h}\n"
            f"⚡ <b>Sessioni (24h):</b> {sessions_24h}\n"
            f"🎯 <b>Totale attori tracciati:</b> {total_actors}\n"
            f"🏴‍☠️ <b>Campagne attive:</b> {active_campaigns}\n"
        )
        
        if top_actor:
            msg += f"\n🏆 <b>Top attore 24h:</b>\n"
            msg += f"  <code>{top_actor['actor_id']}</code>\n"
            msg += f"  {top_actor['session_count']} sessioni\n"
        
        msg += f"\n📊 <i>http://localhost:8000/auto-investigate/threat-tracking</i>"
        
        return _send(msg, silent=True)
        
    except Exception as e:
        logger.error(f"[TT-Alerts] Errore daily summary: {e}")
        return False


# ═══════════════════════════════════════════════════════════
# FUNZIONE UNIFICATA: controlla tutti gli alert
# ═══════════════════════════════════════════════════════════
def check_and_send_all_alerts():
    """
    Funzione principale da chiamare periodicamente (scheduler/cron).
    Controlla tutti i tipi di alert e invia notifiche.
    """
    config = _load_config()
    if not config.get("enabled", False):
        logger.debug("[TT-Alerts] Disabilitato da config")
        return
    
    alerts_sent = 0
    
    try:
        import sqlite3
        conn = sqlite3.connect("/opt/nanobot/data/threat_tracking.db")
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        # 1. Controlla nuovi threat actors (ultimi 5 minuti)
        cur.execute("""
            SELECT actor_id, first_seen FROM threat_actors
            WHERE first_seen > datetime('now', '-5 minutes')
        """)
        for row in cur.fetchall():
            # Costruisci session_data minimale
            cur.execute("""
                SELECT source_ip, MAX(CAST(severity_max AS TEXT)) as severity_max
                FROM attack_sessions
                WHERE actor_id = ?
                ORDER BY start_time DESC LIMIT 1
            """, (row['actor_id'],))
            session = cur.fetchone()
            if session:
                session_data = {
                    "source_ip": session['source_ip'],
                    "severity_max": session['severity_max']
                }
                if alert_new_actor(row['actor_id'], session_data):
                    alerts_sent += 1
        
        # 2. Controlla attori recidivi (molte sessioni)
        min_sessions = config.get("min_sessions_recurring", 3)
        cur.execute("""
            SELECT ta.actor_id, ta.total_sessions, ta.first_seen,
                   (SELECT source_ip FROM attack_sessions 
                    WHERE actor_id = ta.actor_id 
                    ORDER BY start_time DESC LIMIT 1) as last_ip
            FROM threat_actors ta
            WHERE ta.total_sessions >= ?
        """, (min_sessions,))
        
        for row in cur.fetchall():
            if row['first_seen']:
                try:
                    first_seen = datetime.fromisoformat(row['first_seen'])
                    days_since = (datetime.now() - first_seen).days
                    if days_since >= 1:  # Solo se visto almeno 1 giorno fa
                        if alert_recurring_actor(
                            row['actor_id'], 
                            row['total_sessions'],
                            days_since,
                            row['last_ip'] or "N/A"
                        ):
                            alerts_sent += 1
                except:
                    pass
        
        # 3. Controlla nuove campagne (ultimi 5 minuti)
        cur.execute("""
            SELECT * FROM campaigns
            WHERE last_seen > datetime('now', '-5 minutes')
        """)
        for row in cur.fetchall():
            campaign_data = dict(row)
            if alert_new_campaign(row['campaign_id'], campaign_data):
                alerts_sent += 1
        
        # 4. Controlla infrastruttura condivisa
        cur.execute("""
            SELECT asn, GROUP_CONCAT(DISTINCT campaign_id) as campaigns,
                   COUNT(DISTINCT campaign_id) as count
            FROM campaign_infrastructure
            WHERE asn != 'UNKNOWN' AND asn != 'N/A'
            GROUP BY asn
            HAVING count >= 2
            ORDER BY count DESC
            LIMIT 5
        """)
        
        for row in cur.fetchall():
            campaign_ids = row['campaigns'].split(',')
            # Recupera info campagne
            campaigns_info = []
            for cid in campaign_ids[:5]:
                cur.execute("SELECT * FROM campaigns WHERE campaign_id = ?", (cid,))
                c = cur.fetchone()
                if c:
                    campaigns_info.append(dict(c))
            
            if alert_shared_infrastructure(row['asn'], campaign_ids, campaigns_info):
                alerts_sent += 1
        
        conn.close()
        
        if alerts_sent > 0:
            logger.info(f"[TT-Alerts] Inviati {alerts_sent} alert")
        
    except Exception as e:
        logger.error(f"[TT-Alerts] Errore check_all: {e}", exc_info=True)

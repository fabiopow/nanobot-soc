"""
SOAR Playbook Engine - FASE 9
Orchestra azioni automatiche e manuali via Telegram, integrando Threat Intel e Defense.
"""
import json
import os
from datetime import datetime
import logging

AUDIT_LOG = "/opt/nanobot/logs/soar_audit.jsonl"

# --- DEFINIZIONE PLAYBOOKS ---
PLAYBOOKS = {
    "PB-CRITICAL-CAMPAIGN": {
        "description": "Reazione automatica a campagne CRITICAL",
        "trigger": "campaign.severity == 'CRITICAL'",
        "actions": ["block_ip", "send_telegram_alert", "tag_actor_high_priority"]
    },
    "PB-MULTI-VECTOR": {
        "description": "Reazione a 3+ vettori di attacco combinati",
        "trigger": "len(campaign.unique_vectors) >= 3",
        "actions": ["block_ip", "send_telegram_alert"]
    },
    "PB-RECURRING-ACTOR": {
        "description": "Estensione ban per attori ricorrenti (>= 3 campagne)",
        "trigger": "actor.campaigns_count >= 3",
        "actions": ["extend_ban_48h", "send_telegram_alert"]
    }
}

def log_soar_action(playbook_id: str, action: str, target: str, result: str, manual: bool = False):
    """Registra ogni azione SOAR nel file di audit per tracciabilità completa."""
    try:
        os.makedirs(os.path.dirname(AUDIT_LOG), exist_ok=True)
        audit_entry = {
            "timestamp": datetime.now().isoformat(),
            "playbook_id": playbook_id,
            "action": action,
            "target": target,
            "result": result,
            "triggered_by": "MANUAL" if manual else "AUTO"
        }
        with open(AUDIT_LOG, "a") as f:
            f.write(json.dumps(audit_entry) + "\n")
    except Exception as e:
        logging.error(f"[SOAR AUDIT] Errore scrittura log: {e}")

# --- AZIONI SOAR (Wrappers sui moduli esistenti) ---
def action_block_ip(ip: str, reason: str = "SOAR Playbook", duration: str = "24h") -> dict:
    """Azione: Blocca IP tramite ban_manager (CrowdSec)."""

    # 🔒 Filtro IP invalido
    if not ip or ip in ("0.0.0.0", "0", "", None):
        return {"status": "skipped", "msg": f"SOAR ignorato: IP invalido {ip!r}"}

    try:
        from modules.ban_manager import ban_ip, is_whitelisted
        if is_whitelisted(ip):
            return {"status": "skipped", "msg": f"IP {ip} in whitelist"}

        result = ban_ip(ip, reason=reason, source="SOAR_Playbook", duration=duration)
        return {"status": "success", "msg": f"IP {ip} bloccato per {duration}"}

    except Exception as e:
        return {"status": "error", "msg": str(e)}


def action_unban_ip(ip: str) -> dict:
    """Azione: Sblocca IP manualmente o automaticamente."""

    # 🔒 Filtro IP invalido
    if not ip or ip in ("0.0.0.0", "0", "", None):
        return {"status": "skipped", "msg": f"SOAR ignorato: IP invalido {ip!r}"}

    try:
        from modules.ban_manager import unban_ip
        result = unban_ip(ip)
        return {"status": "success", "msg": f"IP {ip} sbloccato"} if result else {
            "status": "error", "msg": "IP non trovato"
        }

    except Exception as e:
        return {"status": "error", "msg": str(e)}


def action_extend_ban(ip: str, hours: int = 48) -> dict:
    """Azione: Estende la durata di un ban esistente."""

    # 🔒 Filtro IP invalido
    if not ip or ip in ("0.0.0.0", "0", "", None):
        return {"status": "skipped", "msg": f"SOAR ignorato: IP invalido {ip!r}"}

    try:
        from modules.ban_manager import unban_ip, ban_ip, is_whitelisted
        if is_whitelisted(ip):
            return {"status": "skipped", "msg": "IP in whitelist"}

        unban_ip(ip)
        result = ban_ip(
            ip,
            reason="SOAR Extended Ban (Recurring Actor)",
            source="SOAR_Playbook",
            duration=f"{hours}h"
        )
        return {"status": "success", "msg": f"Ban esteso a {hours}h per {ip}"}

    except Exception as e:
        return {"status": "error", "msg": str(e)}


def action_send_telegram_alert(message: str) -> dict:
    """Azione: Invia messaggio Telegram."""
    try:
        from modules.telegram_alert import send_alert
        send_alert(message, silent=False)
        return {"status": "success", "msg": "Alert inviato"}
    except Exception as e:
        return {"status": "error", "msg": str(e)}

# --- MOTORE DI ESECUZIONE ---
def execute_playbook(playbook_id: str, context: dict, manual: bool = False) -> list:
    """
    Esegue un playbook specifico basandosi sul contesto fornito.
    context: dizionario con dati della campagna, attore o IP.
    """
    if playbook_id not in PLAYBOOKS:
        return [{"action": "unknown", "result": "error", "msg": "Playbook non trovato"}]

    playbook = PLAYBOOKS[playbook_id]
    results = []
    target = context.get('ip') or context.get('actor_name') or context.get('campaign_id') or 'UNKNOWN'

    for action_name in playbook['actions']:
        func_name = f"action_{action_name}"
        if func_name in globals():
            try:
                # Passa il contesto come kwargs alle azioni
                result = globals()[func_name](**context)
                results.append({"action": action_name, "result": result.get('status'), "msg": result.get('msg')})
                log_soar_action(playbook_id, action_name, target, result.get('msg'), manual)

            except TypeError:
                # Fallback sicuro: NON usare più 0.0.0.0
                ip = context.get('ip')

                # 🔒 Filtro IP invalido (evita blocchi 0.0.0.0)
                if not ip or ip in ("0.0.0.0", "0", "", None):
                    result = {"status": "skipped", "msg": f"SOAR ignorato: IP invalido {ip!r}"}
                else:
                    result = globals()[func_name](ip)

                results.append({"action": action_name, "result": result.get('status'), "msg": result.get('msg')})
                log_soar_action(playbook_id, action_name, target, result.get('msg'), manual)

        else:
            results.append({"action": action_name, "result": "error", "msg": "Azione non implementata"})
            log_soar_action(playbook_id, action_name, target, "Azione non implementata", manual)

    return results

def check_automatic_triggers(campaign: dict = None, actor: dict = None):
    """
    Valuta se i dati in ingresso attivano qualche playbook automatico.
    Da chiamare dal campaign_engine o threat_intel_defense.
    """
    triggered_playbooks = []
    
    if campaign:
        if campaign.get('severity') == 'CRITICAL':
            triggered_playbooks.append("PB-CRITICAL-CAMPAIGN")
        if len(campaign.get('unique_vectors', [])) >= 3:
            triggered_playbooks.append("PB-MULTI-VECTOR")
            
    if actor:
        if actor.get('campaigns_count', 0) >= 3:
            triggered_playbooks.append("PB-RECURRING-ACTOR")
            
    for pb_id in triggered_playbooks:
        context = {}
        if campaign: context.update(campaign)
        if actor: context.update(actor)
        
        print(f"[SOAR ENGINE] 🔥 Trigger attivato: {pb_id}")
        results = execute_playbook(pb_id, context, manual=False)
        for res in results:
            print(f"   └─ {res['action']}: {res['result']} ({res['msg']})")
            
    return triggered_playbooks


# ============================================================
# AZIONI SOAR AVANZATE (FASE 9.2)
# ============================================================

def action_hunt_actor(actor_name: str) -> dict:
    """Cerca tutte le attività e i ban associati a un Threat Actor specifico."""
    import sqlite3
    db_path = "/opt/nanobot/data/nanobot_soc.db"
    try:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        # Cerca nei ban attivi e storici
        cursor = conn.execute(
            "SELECT ip, reason, status, timestamp, duration_minutes FROM bans WHERE actor_name LIKE ? ORDER BY timestamp DESC LIMIT 20",
            (f"%{actor_name}%",)
        )
        results = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        if not results:
            return {"success": False, "msg": f"Nessuna attività trovata per l'attore: {actor_name}"}
        
        ip_list = ", ".join([r['ip'] for r in results])
        return {
            "success": True, 
            "msg": f"🕵️ *Hunt Actor: {actor_name}*\nTrovati {len(results)} record.\nIP coinvolti: `{ip_list}`"
        }
    except Exception as e:
        return {"success": False, "msg": f"Errore hunt actor: {str(e)}"}


def action_hunt_campaign(campaign_id: str) -> dict:
    """Cerca tutte le attività e i ban associati a una Campagna specifica."""
    import sqlite3
    db_path = "/opt/nanobot/data/nanobot_soc.db"
    try:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(
            "SELECT ip, reason, status, timestamp FROM bans WHERE campaign_id LIKE ? ORDER BY timestamp DESC LIMIT 20",
            (f"%{campaign_id}%",)
        )
        results = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        if not results:
            return {"success": False, "msg": f"Nessuna attività trovata per la campagna: {campaign_id}"}
        
        ip_list = ", ".join([r['ip'] for r in results])
        return {
            "success": True, 
            "msg": f"🕵️ *Hunt Campaign: {campaign_id}*\nTrovati {len(results)} record.\nIP coinvolti: `{ip_list}`"
        }
    except Exception as e:
        return {"success": False, "msg": f"Errore hunt campaign: {str(e)}"}


def action_isolate_host(ip: str) -> dict:
    """Isolamento totale di un host (Ban immediato, priorità massima)."""
    try:
        from modules.ban_manager import ban_ip
        # Ban di 10080 minuti (168 ore = 7 giorni) con motivo di isolamento SOAR
        res = ban_ip(ip, duration=10080, reason="SOAR_ISOLATION_MANUAL", actor_name="MANUAL_SOAR")
        if res:
            return {"success": True, "msg": f"🔒 *Host Isolato*: `{ip}`\nBan applicato per 7 giorni (SOAR_ISOLATION)."}
        else:
            return {"success": False, "msg": f"Impossibile isolare {ip}. Potrebbe essere già in whitelist."}
    except Exception as e:
        return {"success": False, "msg": f"Errore isolamento: {str(e)}"}


def action_quarantine_ip(ip: str) -> dict:
    """Mette in quarantena un IP (Ban a medio termine con logging specifico)."""
    try:
        from modules.ban_manager import ban_ip
        # Ban di 4320 minuti (72 ore = 3 giorni) con motivo di quarantena
        res = ban_ip(ip, duration=4320, reason="SOAR_QUARANTINE_MANUAL", actor_name="MANUAL_SOAR")
        if res:
            return {"success": True, "msg": f"⚠️ *IP in Quarantena*: `{ip}`\nBan applicato per 3 giorni (SOAR_QUARANTINE)."}
        else:
            return {"success": False, "msg": f"Impossibile mettere in quarantena {ip}."}
    except Exception as e:
        return {"success": False, "msg": f"Errore quarantena: {str(e)}"}

def action_tag_actor_high_priority(actor_name: str) -> dict:
    """Azione: Tagga un attore come high priority."""
    # Per ora è un placeholder, in futuro potrebbe integrare con threat intel DB
    return {
        "status": "success",
        "msg": f"Attore {actor_name} taggato come HIGH PRIORITY"
    }

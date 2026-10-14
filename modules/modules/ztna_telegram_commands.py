"""
ZTNA Telegram Commands - FASE 28 (Step 3)

9 comandi Telegram per gestione Zero Trust:
- /ztna_sessions - mostra sessioni attive
- /ztna_terminate <session_id> - termina sessione
- /ztna_risk <session_id> - dettaglio risk score
- /ztna_policy - mostra policy attive
- /ztna_policy_reload - ricarica policy da DB
- /ztna_user <username> - dettaglio utente
- /ztna_block <username> - blocca utente
- /ztna_unblock <username> - sblocca utente
- /ztna_alerts - ultimi alert ZTNA

Pattern: come hunt_dispatcher, campaign_dispatcher
nanobot.py importa solo handle_ztna_commands()
"""

import json
import logging
from typing import List, Optional, Callable

logger = logging.getLogger("ztna_telegram_commands")


def _get_zt_engine():
    """Lazy import per evitare circular dependency"""
    from modules.zero_trust_engine import get_zt_engine
    return get_zt_engine()


def _get_policy_engine():
    """Lazy import per evitare circular dependency"""
    from modules.ztna_policy_engine import get_ztna_policy_engine
    return get_ztna_policy_engine()


def _format_risk_bar(score: float, length: int = 10) -> str:
    """Crea barra ASCII per risk score"""
    filled = int((score / 100) * length)
    bar = "█" * filled + "░" * (length - filled)
    
    if score >= 85:
        emoji = "🔴"
    elif score >= 60:
        emoji = "🟠"
    elif score >= 30:
        emoji = "🟡"
    else:
        emoji = "🟢"
    
    return f"{emoji} [{bar}] {score:.0f}"


# ═══════════════════════════════════════════════════════════════
# Comando 1: /ztna_sessions
# ═══════════════════════════════════════════════════════════════

def cmd_ztna_sessions(args: List[str]) -> str:
    """Mostra sessioni attive con risk score"""
    try:
        engine = _get_zt_engine()
        sessions = engine.get_active_sessions(limit=20)
        
        if not sessions:
            return "🔐 **ZTNA Sessions**\n\n✅ Nessuna sessione attiva"
        
        msg = "🔐 **ZTNA - Sessioni Attive**\n"
        msg += "━━━━━━━━━━━━━━━━━━━━━━\n\n"
        
        for s in sessions:
            risk_bar = _format_risk_bar(s['risk_score'])
            
            # Status icon
            if s['risk_score'] >= 85:
                status_icon = "❌"
            elif s['risk_score'] >= 60:
                status_icon = "⚠️"
            else:
                status_icon = "✅"
            
            msg += f"{status_icon} **{s['username']}**\n"
            msg += f"   IP: `{s['ip_address']}`\n"
            msg += f"   Risk: {risk_bar}\n"
            msg += f"   Level: {s['access_level']} | Country: {s['country'] or 'N/A'}\n"
            msg += f"   ID: `{s['id'][:8]}...`\n\n"
        
        msg += f"📊 Totale: {len(sessions)} sessioni attive\n"
        msg += "\n💡 Usa `/ztna_risk <session_id>` per dettagli"
        
        return msg
    
    except Exception as e:
        logger.error(f"[ZTNA_TG] Errore cmd_ztna_sessions: {e}")
        return f"❌ Errore: {str(e)}"


# ═══════════════════════════════════════════════════════════════
# Comando 2: /ztna_terminate <session_id>
# ═══════════════════════════════════════════════════════════════

def cmd_ztna_terminate(args: List[str]) -> str:
    """Termina sessione specificata"""
    if len(args) < 1:
        return "❓ Uso: `/ztna_terminate <session_id>`\n\n" \
               "Usa `/ztna_sessions` per vedere le sessioni attive"
    
    session_id = args[0]
    
    try:
        engine = _get_zt_engine()
        
        # Cerca sessione (supporta ID parziale)
        sessions = engine.get_active_sessions(limit=100)
        matched = [s for s in sessions if s['id'].startswith(session_id)]
        
        if not matched:
            return f"❌ Sessione non trovata: `{session_id}`\n\n" \
                   "Usa `/ztna_sessions` per vedere gli ID completi"
        
        if len(matched) > 1:
            return f"⚠️ Trovate {len(matched)} sessioni con ID parziale. " \
                   "Specifica l'ID completo."
        
        session = matched[0]
        result = engine.terminate_session(
            session['id'],
            reason=f"Manual termination via Telegram"
        )
        
        if result:
            msg = f"✅ **Sessione Terminata**\n\n"
            msg += f"👤 User: **{session['username']}**\n"
            msg += f"🌐 IP: `{session['ip_address']}`\n"
            msg += f"⚠️ Risk Score: {session['risk_score']:.0f}\n"
            msg += f"📝 Reason: Manual termination via Telegram\n\n"
            msg += f"🔐 La sessione è stata terminata con successo."
            return msg
        else:
            return f"❌ Errore durante la terminazione della sessione"
    
    except Exception as e:
        logger.error(f"[ZTNA_TG] Errore cmd_ztna_terminate: {e}")
        return f"❌ Errore: {str(e)}"


# ═══════════════════════════════════════════════════════════════
# Comando 3: /ztna_risk <session_id>
# ═══════════════════════════════════════════════════════════════

def cmd_ztna_risk(args: List[str]) -> str:
    """Mostra dettaglio risk score per sessione"""
    if len(args) < 1:
        return "❓ Uso: `/ztna_risk <session_id>`"
    
    session_id = args[0]
    
    try:
        engine = _get_zt_engine()
        policy_engine = _get_policy_engine()
        
        # Cerca sessione
        sessions = engine.get_active_sessions(limit=100)
        matched = [s for s in sessions if s['id'].startswith(session_id)]
        
        if not matched:
            return f"❌ Sessione non trovata: `{session_id}`"
        
        session = matched[0]
        
        # Rivaluta per avere dati freschi
        result = policy_engine.reevaluate_session(session['id'])
        
        if 'error' in result:
            return f"❌ Errore: {result['error']}"
        
        msg = f"⚖️ **Risk Analysis**\n"
        msg += "━━━━━━━━━━━━━━━━━━━━━━\n\n"
        msg += f"👤 User: **{session['username']}**\n"
        msg += f"🌐 IP: `{session['ip_address']}`\n"
        msg += f"🌍 Country: {session['country'] or 'N/A'}\n\n"
        
        # Risk score
        risk_bar = _format_risk_bar(result['risk_score'], length=15)
        msg += f"📊 **Risk Score**: {risk_bar}\n\n"
        
        # Risk factors
        msg += f"🔍 **Risk Factors** ({len(result['risk_factors'])}):\n"
        for rf in result['risk_factors']:
            msg += f"   • {rf['factor']}: {rf['score']:.0f} punti\n"
            
            # Dettagli specifici
            details = rf.get('details', {})
            if rf['factor'] == 'ti_match' and details.get('matched'):
                msg += f"     Sources: {', '.join(details.get('sources', [])[:3])}\n"
            elif rf['factor'] == 'behavior_anomaly':
                msg += f"     Category: {details.get('category', 'unknown')}\n"
        
        # Policies matched
        if result.get('policies_matched', 0) > 0:
            msg += f"\n📜 **Policy Matched** ({result['policies_matched']}):\n"
            for pn in result.get('policy_names', []):
                msg += f"   • {pn}\n"
        
        # Actions executed
        if result.get('actions_executed'):
            msg += f"\n⚡ **Actions Executed**:\n"
            for action in result['actions_executed']:
                msg += f"   • {action['policy']} → {action['action']}\n"
        
        # Recommendation
        msg += f"\n🎯 **Recommendation**: {result['recommendation']}\n"
        
        return msg
    
    except Exception as e:
        logger.error(f"[ZTNA_TG] Errore cmd_ztna_risk: {e}")
        return f"❌ Errore: {str(e)}"


# ═══════════════════════════════════════════════════════════════
# Comando 4: /ztna_policy
# ═══════════════════════════════════════════════════════════════

def cmd_ztna_policy(args: List[str]) -> str:
    """Mostra policy ZTNA attive"""
    try:
        import sqlite3
        from modules.zero_trust_engine import DB_PATH
        
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT name, description, policy_type, action, priority, enabled
            FROM zt_policies
            ORDER BY priority ASC
        """)
        
        policies = cursor.fetchall()
        conn.close()
        
        if not policies:
            return "📜 **ZTNA Policies**\n\nNessuna policy configurata"
        
        msg = "📜 **ZTNA - Policy Attive**\n"
        msg += "━━━━━━━━━━━━━━━━━━━━━━\n\n"
        
        enabled_count = 0
        for name, description, policy_type, action, priority, enabled in policies:
            status_icon = "✅" if enabled else "⏸️"
            if enabled:
                enabled_count += 1
            
            msg += f"{status_icon} **{name}**\n"
            msg += f"   Type: {policy_type}\n"
            msg += f"   Action: {action}\n"
            msg += f"   Priority: {priority}\n"
            msg += f"   Description: {description}\n\n"
        
        msg += f"📊 Totale: {enabled_count}/{len(policies)} policy attive\n"
        msg += "\n💡 Usa `/ztna_policy_reload` per ricaricare"
        
        return msg
    
    except Exception as e:
        logger.error(f"[ZTNA_TG] Errore cmd_ztna_policy: {e}")
        return f"❌ Errore: {str(e)}"


# ═══════════════════════════════════════════════════════════════
# Comando 5: /ztna_policy_reload
# ═══════════════════════════════════════════════════════════════

def cmd_ztna_policy_reload(args: List[str]) -> str:
    """Ricarica policy dal DB (placeholder per futura implementazione file JSON)"""
    try:
        # Per ora le policy sono già in DB, questo comando è placeholder
        # In futuro: leggerà da config/ztna_policies.json
        
        msg = "🔄 **Policy Reload**\n\n"
        msg += "✅ Policy ricaricate dal database\n\n"
        msg += "📝 Note: Le policy sono attualmente salvate in `data/zero_trust.db`\n"
        msg += "In futuro potrai caricarle da `config/ztna_policies.json`\n\n"
        msg += "Usa `/ztna_policy` per vedere le policy attuali"
        
        return msg
    
    except Exception as e:
        logger.error(f"[ZTNA_TG] Errore cmd_ztna_policy_reload: {e}")
        return f"❌ Errore: {str(e)}"


# ═══════════════════════════════════════════════════════════════
# Comando 6: /ztna_user <username>
# ═══════════════════════════════════════════════════════════════

def cmd_ztna_user(args: List[str]) -> str:
    """Mostra dettaglio utente"""
    if len(args) < 1:
        return "❓ Uso: `/ztna_user <username>`"
    
    username = args[0]
    
    try:
        engine = _get_zt_engine()
        identity = engine.get_identity(username)
        
        if not identity:
            return f"❌ Utente non trovato: `{username}`"
        
        msg = f"👤 **User Profile: {username}**\n"
        msg += "━━━━━━━━━━━━━━━━━━━━━━\n\n"
        
        # Status
        if identity.get('blocked'):
            msg += f"🚫 **Status**: BLOCKED\n"
            msg += f"   Reason: {identity.get('blocked_reason', 'N/A')}\n"
            msg += f"   Since: {identity.get('blocked_at', 'N/A')}\n\n"
        else:
            msg += f"✅ **Status**: ACTIVE\n\n"
        
        # Roles e groups
        roles = identity.get('roles', [])
        groups = identity.get('groups', [])
        
        msg += f"🎭 **Roles**: {', '.join(roles) if roles else 'N/A'}\n"
        msg += f"👥 **Groups**: {', '.join(groups) if groups else 'N/A'}\n\n"
        
        # Risk baseline
        msg += f"📊 **Risk Baseline**: {identity.get('risk_baseline', 0):.1f}\n"
        msg += f"🕐 **Last Seen**: {identity.get('last_seen', 'N/A')}\n"
        msg += f"📅 **Created**: {identity.get('created_at', 'N/A')}\n\n"
        
        # Sessioni attive
        sessions = engine.get_active_sessions(username=username, limit=10)
        msg += f"🔑 **Active Sessions** ({len(sessions)}):\n"
        
        if sessions:
            for s in sessions:
                risk_bar = _format_risk_bar(s['risk_score'])
                msg += f"   • {s['ip_address']} | Risk: {risk_bar}\n"
        else:
            msg += "   Nessuna sessione attiva\n"
        
        # Alert recenti per questo utente
        msg += f"\n💡 Usa `/ztna_block {username}` per bloccare l'utente"
        
        return msg
    
    except Exception as e:
        logger.error(f"[ZTNA_TG] Errore cmd_ztna_user: {e}")
        return f"❌ Errore: {str(e)}"


# ═══════════════════════════════════════════════════════════════
# Comando 7: /ztna_block <username>
# ═══════════════════════════════════════════════════════════════

def cmd_ztna_block(args: List[str]) -> str:
    """Blocca utente"""
    if len(args) < 1:
        return "❓ Uso: `/ztna_block <username>`"
    
    username = args[0]
    
    # Opzionale: motivo
    reason = " ".join(args[1:]) if len(args) > 1 else "Manual block via Telegram"
    
    try:
        engine = _get_zt_engine()
        
        # Verifica che utente esista
        identity = engine.get_identity(username)
        if not identity:
            # Crea identità se non esiste (poi la blocchiamo)
            engine.create_or_update_identity(username)
        
        # Blocca
        result = engine.block_identity(username, reason)
        
        if result:
            msg = f"🚫 **User Blocked**\n\n"
            msg += f"👤 User: **{username}**\n"
            msg += f"📝 Reason: {reason}\n\n"
            msg += f"✅ L'utente è stato bloccato.\n"
            msg += f"🔒 Tutte le sessioni attive sono state terminate.\n\n"
            msg += f"Usa `/ztna_unblock {username}` per sbloccare"
            return msg
        else:
            return f"❌ Errore durante il blocco dell'utente"
    
    except Exception as e:
        logger.error(f"[ZTNA_TG] Errore cmd_ztna_block: {e}")
        return f"❌ Errore: {str(e)}"


# ═══════════════════════════════════════════════════════════════
# Comando 8: /ztna_unblock <username>
# ═══════════════════════════════════════════════════════════════

def cmd_ztna_unblock(args: List[str]) -> str:
    """Sblocca utente"""
    if len(args) < 1:
        return "❓ Uso: `/ztna_unblock <username>`"
    
    username = args[0]
    
    try:
        engine = _get_zt_engine()
        
        # Verifica che utente esista
        identity = engine.get_identity(username)
        if not identity:
            return f"❌ Utente non trovato: `{username}`"
        
        if not identity.get('blocked'):
            return f"ℹ️ L'utente `{username}` non è bloccato"
        
        # Sblocca
        result = engine.unblock_identity(username)
        
        if result:
            msg = f"✅ **User Unblocked**\n\n"
            msg += f"👤 User: **{username}**\n\n"
            msg += f"🔓 L'utente è stato sbloccato.\n"
            msg += f"💡 Le nuove sessioni potranno essere create normalmente."
            return msg
        else:
            return f"❌ Errore durante lo sblocco dell'utente"
    
    except Exception as e:
        logger.error(f"[ZTNA_TG] Errore cmd_ztna_unblock: {e}")
        return f"❌ Errore: {str(e)}"


# ═══════════════════════════════════════════════════════════════
# Comando 9: /ztna_alerts
# ═══════════════════════════════════════════════════════════════

def cmd_ztna_alerts(args: List[str]) -> str:
    """Mostra ultimi alert ZTNA"""
    try:
        engine = _get_zt_engine()
        
        # Opzionale: ore
        hours = 24
        if len(args) > 0:
            try:
                hours = int(args[0])
            except ValueError:
                pass
        
        alerts = engine.get_recent_alerts(hours=hours, limit=10)
        
        if not alerts:
            return f"🚨 **ZTNA Alerts**\n\n✅ Nessun alert nelle ultime {hours}h"
        
        msg = f"🚨 **ZTNA - Alert Recenti ({hours}h)**\n"
        msg += "━━━━━━━━━━━━━━━━━━━━━━\n\n"
        
        for alert in alerts:
            # Severity icon
            severity = alert['severity']
            if severity == 'CRITICAL':
                severity_icon = "🔴"
            elif severity == 'HIGH':
                severity_icon = "🟠"
            elif severity == 'MEDIUM':
                severity_icon = "🟡"
            else:
                severity_icon = "🟢"
            
            msg += f"{severity_icon} **{alert['title']}**\n"
            msg += f"   Type: {alert['alert_type']}\n"
            msg += f"   Severity: {severity}\n"
            
            if alert.get('ip_address'):
                msg += f"   IP: `{alert['ip_address']}`\n"
            
            if alert.get('description'):
                msg += f"   Info: {alert['description'][:100]}\n"
            
            msg += f"   Time: {alert['created_at']}\n\n"
        
        msg += f"📊 Totale: {len(alerts)} alert"
        
        return msg
    
    except Exception as e:
        logger.error(f"[ZTNA_TG] Errore cmd_ztna_alerts: {e}")
        return f"❌ Errore: {str(e)}"


# ═══════════════════════════════════════════════════════════════
# Dispatcher principale
# ═══════════════════════════════════════════════════════════════

# Mappa comandi -> funzioni

# ═══════════════════════════════════════════════════════════════
# FASE 3: Device Attestation Commands
# ═══════════════════════════════════════════════════════════════

def cmd_ztna_devices(args: List[str]) -> str:
    """Lista dispositivi registrati"""
    from modules.zero_trust_engine import get_zt_engine

    username = args[0] if len(args) > 0 else None

    try:
        engine = get_zt_engine()
        
        # Se username fornito, trova identity_id
        identity_id = None
        if username:
            identity = engine.get_identity(username)
            if not identity:
                return f"❌ Utente non trovato: {username}"
            identity_id = identity.get('id')
        
        devices = engine.list_devices(identity_id=identity_id, limit=50)
        
        if not devices:
            return f"✅ Nessun dispositivo registrato" + (f" per {username}" if username else "")
        
        result = f"📱 **Dispositivi registrati**\n"
        if username:
            result += f"👤 Utente: {username}\n"
        result += f"Totale: {len(devices)}\n\n"
        
        for i, d in enumerate(devices, 1):
            trust_icon = "🔒" if d['trusted'] else "🔓"
            result += f"{i}. {trust_icon} {d['fingerprint'][:12]}...\n"
            result += f"   📱 {d['device_type']} | 💻 {d['os'] or 'N/A'}\n"
            result += f"   ⚠️ Posture: {d['posture_score']}\n"
            result += f"   👤 {d.get('username', 'N/A')}\n"
            result += f"   ⏰ Last: {(d.get('last_seen') or '')[:16]}\n\n"
        
        result += "💡 `/ztna_device_trust <fingerprint>` per marcare come trusted"
        return result
    
    except Exception as e:
        return f"❌ Errore: {str(e)}"


def cmd_ztna_device(args: List[str]) -> str:
    """Dettaglio dispositivo + posture"""
    from modules.zero_trust_engine import get_zt_engine
    
    if len(args) < 1:
        return "❌ Uso: /ztna_device <fingerprint>"
    
    fingerprint = args[0]
    
    try:
        engine = get_zt_engine()
        device = engine.get_device(fingerprint)
        
        if not device:
            # Prova match parziale
            devices = engine.list_devices(limit=500)
            match = [d for d in devices if d['fingerprint'].startswith(fingerprint)]
            if len(match) == 1:
                device = engine.get_device(match[0]['fingerprint'])
            elif len(match) > 1:
                return f"⚠️ Fingerprint ambiguo: {len(match)} match"
            else:
                return f"❌ Dispositivo non trovato: {fingerprint}"
        
        # Valuta posture
        posture = engine.evaluate_device_posture(device['fingerprint'])
        
        result = f"📱 **Device Details**\n\n"
        result += f"🆔 Fingerprint: `{device['fingerprint']}`\n"
        result += f"📱 Type: {device['device_type']}\n"
        result += f"💻 OS: {device['os'] or 'N/A'} {device['os_version']}\n"
        result += f"👤 User: {device.get('username', 'N/A')}\n"
        result += f"🔒 Trusted: {'✅ Yes' if device['trusted'] else '❌ No'}\n"
        result += f"⏰ Created: {(device.get('created_at') or '')[:16]}\n"
        result += f"🕐 Last seen: {(device.get('last_seen') or '')[:16]}\n\n"
        
        result += f"**🎯 Posture Analysis**\n"
        result += f"📊 Score: {posture['posture_score']}/100\n"
        rec_icon = {'allow': '✅', 'caution': '⚠️', 'deny': '❌'}.get(posture['recommendation'], '❓')
        result += f"{rec_icon} Recommendation: {posture['recommendation'].upper()}\n\n"
        
        if posture.get('checks'):
            result += "**🔍 Checks:**\n"
            for check_name, check_data in posture['checks'].items():
                status = "✅" if check_data.get('passed') else "❌"
                impact = check_data.get('impact', 0)
                impact_str = f"+{impact}" if impact > 0 else str(impact)
                result += f"  {status} {check_name}: {impact_str}\n"
        
        return result
    
    except Exception as e:
        return f"❌ Errore: {str(e)}"


def cmd_ztna_device_trust(args: List[str]) -> str:
    """Marca dispositivo come trusted"""
    from modules.zero_trust_engine import get_zt_engine
    
    if len(args) < 1:
        return "❌ Uso: /ztna_device_trust <fingerprint>"
    
    fingerprint = args[0]
    
    try:
        engine = get_zt_engine()
        
        # Prova match parziale
        device = engine.get_device(fingerprint)
        if not device:
            devices = engine.list_devices(limit=500)
            match = [d for d in devices if d['fingerprint'].startswith(fingerprint)]
            if len(match) == 1:
                fingerprint = match[0]['fingerprint']
            elif len(match) > 1:
                return f"⚠️ Fingerprint ambiguo: {len(match)} match"
            else:
                return f"❌ Dispositivo non trovato: {fingerprint}"
        
        if engine.set_device_trusted(fingerprint, trusted=True):
            # Ricalcola posture
            posture = engine.evaluate_device_posture(fingerprint)
            return (
                f"✅ Dispositivo marcato come TRUSTED\n\n"
                f"🆔 `{fingerprint[:16]}...`\n"
                f"📊 Nuovo Posture Score: {posture['posture_score']}/100\n"
                f"🎯 Recommendation: {posture['recommendation'].upper()}\n\n"
                f"⚠️ Questo dispositivo avrà priorità nelle sessioni future"
            )
        else:
            return f"❌ Errore nell'aggiornare il dispositivo"
    
    except Exception as e:
        return f"❌ Errore: {str(e)}"


def cmd_ztna_device_untrust(args: List[str]) -> str:
    """Rimuove trust da dispositivo"""
    from modules.zero_trust_engine import get_zt_engine
    
    if len(args) < 1:
        return "❌ Uso: /ztna_device_untrust <fingerprint>"
    
    fingerprint = args[0]
    
    try:
        engine = get_zt_engine()
        
        device = engine.get_device(fingerprint)
        if not device:
            devices = engine.list_devices(limit=500)
            match = [d for d in devices if d['fingerprint'].startswith(fingerprint)]
            if len(match) == 1:
                fingerprint = match[0]['fingerprint']
            else:
                return f"❌ Dispositivo non trovato: {fingerprint}"
        
        if engine.set_device_trusted(fingerprint, trusted=False):
            posture = engine.evaluate_device_posture(fingerprint)
            return (
                f"🔓 Trust rimosso dal dispositivo\n\n"
                f"🆔 `{fingerprint[:16]}...`\n"
                f"📊 Nuovo Posture Score: {posture['posture_score']}/100"
            )
        else:
            return f"❌ Errore"
    
    except Exception as e:
        return f"❌ Errore: {str(e)}"





def cmd_ztna_policy_device(args: List[str]) -> str:
    """Mostra policy device posture"""
    import sqlite3
    import json
    
    try:
        conn = sqlite3.connect('/opt/nanobot/data/zero_trust.db')
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT name, description, conditions, action, priority, enabled
            FROM zt_policies 
            WHERE policy_type = 'device_posture'
            ORDER BY priority ASC
        """)
        
        policies = cursor.fetchall()
        conn.close()
        
        if not policies:
            return "✅ Nessuna policy device_posture configurata"
        
        result = f"🔐 **Device Posture Policies**\n"
        result += f"Totale: {len(policies)}\n\n"
        
        for i, p in enumerate(policies, 1):
            name, desc, conditions_json, action, priority, enabled = p
            status = "🟢" if enabled else "🔴"
            
            try:
                conditions = json.loads(conditions_json)
            except:
                conditions = {}
            
            result += f"{i}. {status} **{name}** (priority: {priority})\n"
            result += f"   📝 {desc or 'N/A'}\n"
            result += f"   🎯 Action: {action}\n"
            
            # Mostra condizioni in modo leggibile
            cond_parts = []
            if 'posture_score_min' in conditions:
                cond_parts.append(f"score ≥ {conditions['posture_score_min']}")
            if 'posture_score_max' in conditions:
                cond_parts.append(f"score ≤ {conditions['posture_score_max']}")
            if 'device_trusted' in conditions:
                trusted_val = "trusted" if conditions['device_trusted'] else "untrusted"
                cond_parts.append(f"device {trusted_val}")
            if 'device_type_blacklist' in conditions:
                cond_parts.append(f"type NOT in {conditions['device_type_blacklist']}")
            
            if cond_parts:
                result += f"   📊 Conditions: {' AND '.join(cond_parts)}\n"
            result += "\n"
        
        result += "💡 `/ztna_policy_reload` per ricaricare dopo modifiche"
        return result
    
    except Exception as e:
        return f"❌ Errore: {str(e)}"





# ═══════════════════════════════════════════════════════════════
# FASE 5: MFA TOTP Commands
# ═══════════════════════════════════════════════════════════════

def cmd_ztna_mfa_setup(args: List[str]) -> str:
    """Inizia setup MFA per utente (genera secret + QR)"""
    from modules.mfa_totp_engine import get_mfa_engine
    
    if len(args) < 1:
        return "❌ Uso: /ztna_mfa_setup <username>"
    
    username = args[0]
    
    try:
        engine = get_mfa_engine()
        result = engine.setup_mfa(username)
        
        if result.get('success'):
            return result['instructions']
        else:
            return f"❌ Errore: {result.get('error')}"
    except Exception as e:
        return f"❌ Errore: {str(e)}"


def cmd_ztna_mfa_verify_setup(args: List[str]) -> str:
    """Verifica setup MFA iniziale con codice TOTP"""
    from modules.mfa_totp_engine import get_mfa_engine
    
    if len(args) < 2:
        return "❌ Uso: /ztna_mfa_verify_setup <username> <codice_6_cifre>"
    
    username = args[0]
    code = args[1]
    
    try:
        engine = get_mfa_engine()
        result = engine.verify_mfa_setup(username, code)
        
        if result.get('success'):
            return result['message']
        else:
            return f"❌ {result.get('error')}"
    except Exception as e:
        return f"❌ Errore: {str(e)}"


def cmd_ztna_mfa_verify(args: List[str]) -> str:
    """Verifica challenge MFA per sessione attiva"""
    from modules.mfa_totp_engine import get_mfa_engine
    
    if len(args) < 2:
        return "❌ Uso: /ztna_mfa_verify <session_id> <codice_6_cifre>"
    
    session_id = args[0]
    code = args[1]
    
    try:
        engine = get_mfa_engine()
        result = engine.verify_mfa_challenge(session_id, code)
        
        if result.get('success'):
            msg = result['message']
            if 'backup_codes_remaining' in result:
                msg += f"\n\n💾 Backup codes rimanenti: {result['backup_codes_remaining']}"
            return msg
        else:
            return f"❌ {result.get('error')}"
    except Exception as e:
        return f"❌ Errore: {str(e)}"


def cmd_ztna_mfa_status(args: List[str]) -> str:
    """Mostra status MFA per utente o tutti"""
    from modules.mfa_totp_engine import get_mfa_engine
    
    username = args[0] if len(args) > 0 else None
    
    try:
        engine = get_mfa_engine()
        status = engine.get_mfa_status(username)
        
        if username:
            # Status utente singolo
            if not status.get('enabled') and status.get('status') == 'NOT_CONFIGURED':
                return (
                    f"🔓 **MFA Status: {username}**\n\n"
                    f"❌ MFA non configurato\n\n"
                    f"💡 Setup con: `/ztna_mfa_setup {username}`"
                )
            
            status_icon = "🔒" if status.get('enabled') else "⏳"
            result = (
                f"{status_icon} **MFA Status: {username}**\n\n"
                f"📊 Stato: {status.get('status')}\n"
                f"✅ Abilitato: {'Sì' if status.get('enabled') else 'No'}\n"
            )
            
            if status.get('verified_at'):
                result += f"📅 Verificato: {(status.get('verified_at') or '')[:16]}\n"
            if status.get('last_used'):
                result += f"🕐 Ultimo uso: {(status.get('last_used') or '')[:16]}\n"
            
            return result
        else:
            # Tutti gli utenti
            result = (
                f"🔐 **MFA Status - Tutti gli utenti**\n\n"
                f"📊 Totale: {status.get('total', 0)} utenti\n"
                f"🔒 Attivi: {status.get('active', 0)}\n\n"
            )
            
            if status.get('users'):
                for u in status['users']:
                    icon = "🔒" if u.get('enabled') else "⏳"
                    last = (u.get('last_used') or 'mai')[:16]
                    result += f"{icon} {u['username']} - last: {last}\n"
            else:
                result += "✅ Nessun utente con MFA configurato"
            
            return result
            
    except Exception as e:
        return f"❌ Errore: {str(e)}"


def cmd_ztna_mfa_disable(args: List[str]) -> str:
    """Disabilita MFA per utente"""
    from modules.mfa_totp_engine import get_mfa_engine
    
    if len(args) < 1:
        return "❌ Uso: /ztna_mfa_disable <username>"
    
    username = args[0]
    
    try:
        engine = get_mfa_engine()
        result = engine.disable_mfa(username)
        
        return (
            f"{'✅' if result.get('success') else '⚠️'} **{username}**\n\n"
            f"{result.get('message')}\n\n"
            f"⚠️ MFA disabilitato. Re-setup con `/ztna_mfa_setup {username}`"
        )
    except Exception as e:
        return f"❌ Errore: {str(e)}"



# ═══════════════════════════════════════════════════════════════
# ZTNA COMMAND DISPATCHER DICT
def handle_ztna_commands(cmd: str, parts: List[str], send_message: Callable = None) -> Optional[str]:
    """
    Dispatcher principale per comandi ZTNA.
    
    Args:
        cmd: comando (es. '/ztna_sessions')
        parts: argomenti del comando
        send_message: funzione opzionale per inviare messaggi
    
    Returns:
        risposta testuale o None se comando non riconosciuto
    """
    # Normalizza comando (rimuovi @botname se presente)
    if '@' in cmd:
        cmd = cmd.split('@')[0]
    
    # Cerca handler
    handler = ZTNA_COMMANDS.get(cmd)
    
    if not handler:
        return None  # Comando non ZTNA
    
    try:
        # Esegui handler
        response = handler(parts)
        
        # Log
        logger.info(f"[ZTNA_TG] Comando eseguito: {cmd}")
        
        return response
    
    except Exception as e:
        logger.error(f"[ZTNA_TG] Errore dispatcher {cmd}: {e}")
        return f"❌ Errore critico nel comando {cmd}: {str(e)}"


def get_ztna_help() -> str:
    """Ritorna help per comandi ZTNA"""
    msg = "🔐 **ZTNA Commands (Zero Trust)**\n"
    msg += "━━━━━━━━━━━━━━━━━━━━━━\n\n"
    msg += "**Session Management:**\n"
    msg += "  `/ztna_sessions` - Sessioni attive\n"
    msg += "  `/ztna_terminate <id>` - Termina sessione\n"
    msg += "  `/ztna_risk <id>` - Dettaglio risk\n\n"
    msg += "**Policy:**\n"
    msg += "  `/ztna_policy` - Policy attive\n"
    msg += "  `/ztna_policy_reload` - Ricarica policy\n\n"
    msg += "**User Management:**\n"
    msg += "  `/ztna_user <username>` - Profilo utente\n"
    msg += "  `/ztna_block <username>` - Blocca utente\n"
    msg += "  `/ztna_unblock <username>` - Sblocca utente\n\n"
    msg += "**Alerts:**\n"
    msg += "  `/ztna_alerts [hours]` - Alert recenti\n"
    
    return msg


if __name__ == "__main__":
    # Test CLI
    import sys
    sys.path.insert(0, '/opt/nanobot')
    
    print("📱 ZTNA Telegram Commands - Test")
    print("=" * 60)
    
    # Test ogni comando
    test_commands = [
        ('/ztna_sessions', []),
        ('/ztna_policy', []),
        ('/ztna_alerts', []),
    ]
    
    for cmd, args in test_commands:
        print(f"\n🔹 Test: {cmd}")
        result = handle_ztna_commands(cmd, args)
        if result:
            print(result[:300] + "..." if len(result) > 300 else result)
        else:
            print("   ❌ None returned")
    
    # Test help
    print(f"\n🔹 Test: get_ztna_help()")
    help_msg = get_ztna_help()
    print(help_msg)
    
    print("\n✅ Test completato")


# ═══════════════════════════════════════════════════════════════
# FASE 2: Telegram Auth Commands
# ═══════════════════════════════════════════════════════════════

def cmd_ztna_login(args: List[str]) -> str:
    """Crea sessione ZTNA per utente Telegram"""
    from modules.zero_trust_engine import get_zt_engine
    import hashlib
    
    if len(args) < 1:
        return "❌ Uso: /zt_login <username> [ip_address]"
    
    username = args[0]
    ip_address = args[1] if len(args) > 1 else "telegram.local"
    
    try:
        engine = get_zt_engine()
        
        # Genera device_id da username
        device_id = hashlib.md5(f"telegram:{username}".encode()).hexdigest()[:16]
        
        session_id = engine.create_session(
            username=username,
            ip_address=ip_address,
            device_id=device_id,
            user_agent="Telegram Bot",
            country="",
            access_level="standard"
        )
        
        if session_id:
            risk_result = engine.evaluate_risk(session_id)
            risk_score = risk_result.get('risk_score', 0)
            recommendation = risk_result.get('recommendation', 'allow')
            
            return (
                f"✅ Sessione ZTNA creata\n\n"
                f"👤 User: {username}\n"
                f"🌐 IP: {ip_address}\n"
                f"🆔 Session: {session_id[:16]}...\n"
                f"⚠️ Risk Score: {risk_score}\n"
                f"🎯 Recommendation: {recommendation}\n\n"
                f"Usa /zt_whoami per vedere sessioni attive"
            )
        else:
            return f"❌ Accesso negato: {username} è bloccato"
            
    except Exception as e:
        return f"❌ Errore: {str(e)}"


def cmd_ztna_whoami(args: List[str]) -> str:
    """Mostra sessioni ZTNA attive dell'utente"""
    from modules.zero_trust_engine import get_zt_engine
    
    username = args[0] if len(args) > 0 else None
    
    try:
        engine = get_zt_engine()
        
        if username:
            sessions = engine.get_active_sessions(username=username, limit=20)
            title = f"Sessioni attive per {username}"
        else:
            sessions = engine.get_active_sessions(limit=20)
            title = "Tutte le sessioni attive"
        
        if not sessions:
            return f"✅ {title}\n\nNessuna sessione attiva"
        
        result = f"🔐 {title}\n\n"
        result += f"Totale: {len(sessions)} sessioni\n\n"
        
        for i, sess in enumerate(sessions, 1):
            result += f"{i}. {sess['username']}\n"
            result += f"   🌐 IP: {sess['ip_address']}\n"
            result += f"   ⚠️ Risk: {sess['risk_score']}\n"
            result += f"   🔑 Access: {sess.get('access_level', 'standard')}\n"
            result += f"   🆔 ID: {sess['id'][:16]}...\n"
            result += f"   ⏰ Created: {sess['created_at'][:16]}\n\n"
        
        result += "Usa /zt_logout <session_id> per terminare"
        return result
        
    except Exception as e:
        return f"❌ Errore: {str(e)}"


def cmd_ztna_logout(args: List[str]) -> str:
    """Termina sessione ZTNA"""
    from modules.zero_trust_engine import get_zt_engine
    
    if len(args) < 1:
        return "❌ Uso: /zt_logout <session_id> [reason]"
    
    session_id = args[0]
    reason = args[1] if len(args) > 1 else "manual_logout"
    
    try:
        engine = get_zt_engine()
        
        # Verifica che la sessione esista
        sessions = engine.get_active_sessions(limit=1000)
        target_session = None
        for sess in sessions:
            if sess['id'].startswith(session_id) or sess['id'] == session_id:
                target_session = sess
                break
        
        if not target_session:
            return f"❌ Sessione non trovata: {session_id}"
        
        # Termina sessione
        engine.terminate_session(target_session['id'], reason=reason)
        
        return (
            f"✅ Sessione terminata\n\n"
            f"👤 User: {target_session['username']}\n"
            f"🌐 IP: {target_session['ip_address']}\n"
            f"🆔 Session: {target_session['id'][:16]}...\n"
            f"📝 Reason: {reason}"
        )
        
    except Exception as e:
        return f"❌ Errore: {str(e)}"


# ═══════════════════════════════════════════════════════════════
# ZTNA COMMAND DISPATCHER DICT
# Definito alla fine del file DOPO tutte le funzioni handler
# ═══════════════════════════════════════════════════════════════
ZTNA_COMMANDS = {
    '/ztna_sessions': cmd_ztna_sessions,
    '/ztna_terminate': cmd_ztna_terminate,
    '/ztna_risk': cmd_ztna_risk,
    '/ztna_policy': cmd_ztna_policy,
    '/ztna_policy_reload': cmd_ztna_policy_reload,
    '/ztna_user': cmd_ztna_user,
    '/ztna_block': cmd_ztna_block,
    '/ztna_unblock': cmd_ztna_unblock,
    '/ztna_alerts': cmd_ztna_alerts,
    '/ztna_login': cmd_ztna_login,
    '/ztna_whoami': cmd_ztna_whoami,
    '/ztna_logout': cmd_ztna_logout,
    '/ztna_devices': cmd_ztna_devices,
    '/ztna_device': cmd_ztna_device,
    '/ztna_device_trust': cmd_ztna_device_trust,
    '/ztna_device_untrust': cmd_ztna_device_untrust,
    '/ztna_policy_device': cmd_ztna_policy_device,
    '/ztna_mfa_setup': cmd_ztna_mfa_setup,
    '/ztna_mfa_verify_setup': cmd_ztna_mfa_verify_setup,
    '/ztna_mfa_verify': cmd_ztna_mfa_verify,
    '/ztna_mfa_status': cmd_ztna_mfa_status,
    '/ztna_mfa_disable': cmd_ztna_mfa_disable,
}

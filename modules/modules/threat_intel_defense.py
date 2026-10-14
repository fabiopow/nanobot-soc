"""
Threat Intel Defense Bridge - FASE 8.1
Collega l'Intelligence della FASE 7 (campagne, attori, MITRE) con il sistema di difesa esistente (CrowdSec via ban_manager).
"""
import os
import json
from datetime import datetime
from modules import campaign_engine
from modules import actor_intelligence
from modules.ban_manager import ban_ip, is_whitelisted, get_ban_by_ip
from modules.soar_cooldown import check_and_set_cooldown

CONFIG_PATH = "/opt/nanobot/nanobot_config.yaml"

def load_config():
    """Carica la configurazione di threat_intel_defense."""
    try:
        import yaml
        with open(CONFIG_PATH, 'r') as f:
            config = yaml.safe_load(f)
        return config.get('threat_intel_defense', {})
    except Exception as e:
        print(f"[THREAT_INTEL_DEFENSE] Errore caricamento config: {e}")
        return {}

def should_auto_ban_campaign(campaign: dict, config: dict) -> bool:
    """
    Decide se una campagna merita auto-ban basato su regole configurabili.
    """
    if not config.get('enabled', True):
        return False
    
    # Soglia di risk score
    min_risk = config.get('auto_ban_risk_threshold', 90)
    if campaign.get('max_risk', 0) < min_risk:
        return False
    
    # Severità minima
    min_severity = config.get('auto_ban_campaign_severity', 'CRITICAL')
    severity_order = {'CRITICAL': 3, 'HIGH': 2, 'MEDIUM': 1}
    if severity_order.get(campaign.get('severity', ''), 0) < severity_order.get(min_severity, 3):
        return False
    
    # Numero minimo di vettori (opzionale)
    min_vectors = config.get('auto_ban_min_vectors', 2)
    if len(campaign.get('unique_vectors', [])) < min_vectors:
        return False
    
    return True

def format_defense_alert(ip: str, campaign: dict, ban_result: dict) -> str:
    """
    Formatta l'alert Telegram per l'auto-ban con contesto Threat Intel completo.
    """
    actor_name = campaign.get('actor_name', 'Unknown Actor')
    campaign_id = campaign.get('campaign_id', 'N/A')
    risk = campaign.get('max_risk', 0)
    severity = campaign.get('severity', 'CRITICAL')
    vectors = ', '.join(campaign.get('unique_vectors', []))
    mitre_techniques = campaign.get('mitre_techniques', [])
    duration_hours = campaign.get('duration_hours', 24)
    
    # Icona basata sulla severità
    icon = "🛡️" if ban_result.get('status') == 'success' else "⚠️"
    
    msg = f"{icon} *AUTONOMOUS DEFENSE ACTIVATED*\n"
    msg += "━━━━━━━━━━━━━━━━━━━━\n"
    msg += f"🌐 *IP:* `{ip}`\n"
    msg += f"👤 *Attore:* `{actor_name}`\n"
    msg += f"🎯 *Campagna:* `{campaign_id}`\n"
    msg += f"⚠️ *Risk:* {risk} ({severity})\n"
    msg += f"🔫 *Vettori:* {vectors}\n"
    
    if mitre_techniques:
        msg += f"🧬 *MITRE ATT&CK:* {', '.join(mitre_techniques[:3])}{'...' if len(mitre_techniques) > 3 else ''}\n"
    
    msg += f"🕒 *Durata ban:* {duration_hours}h\n"
    
    # Risultato dell'azione
    if ban_result.get('status') == 'success':
        msg += f"\n✅ *IP bloccato via CrowdSec*\n"
        msg += f"Motivo: {ban_result.get('reason', 'Multi-vettore CRITICAL')}\n"
    elif ban_result.get('status') == 'skipped':
        msg += f"\n⚠️ *IP in whitelist o già bannato*\n"
        msg += f"{ban_result.get('message', '')}\n"
    else:
        msg += f"\n❌ *Errore blocco:* {ban_result.get('message', 'Unknown')}\n"
    
    return msg

def check_and_enforce_threat_intel_bans():
    """
    Hook principale da chiamare periodicamente nel thread watcher.
    Controlla le campagne attive e auto-banna gli IP secondo le regole configurate.
    """
    try:
        config = load_config()
        if not config.get('enabled', True):
            return
        
        # Ottieni campagne attive (ultime 24h)
        campaigns = campaign_engine.get_active_campaigns(hours=24)
        if not campaigns:
            return
        
        duration_hours = config.get('ban_duration_hours', 24)
        notify_telegram = config.get('notify_telegram', True)
        
        bans_executed = 0
        
        for campaign in campaigns:
            if not should_auto_ban_campaign(campaign, config):
                continue
            
            # Per ogni IP nella campagna
            for ip in campaign.get('unique_ips', []):
                # Controlla se già bannato
                if get_ban_by_ip(ip):
                    continue
                
                # Controlla whitelist (ridondante ma sicuro)
                if is_whitelisted(ip):
                    continue

                # === COOLDOWN INTELLIGENTE (Step 05) ===
                # Evita loop di auto-ban sullo stesso IP
                if check_and_set_cooldown(ip, "auto_ban_campaign", cooldown_minutes=10):
                    print(f"[THREAT_INTEL_DEFENSE] 🛑 Cooldown attivo per {ip}, skip auto-ban")
                    continue
                
                # Costruisci motivo dettagliato
                actor_name = campaign.get('actor_name', 'Unknown')
                campaign_id = campaign.get('campaign_id', 'N/A')
                vectors = ', '.join(campaign.get('unique_vectors', []))
                reason = f"Campaign {campaign_id} ({actor_name}): {vectors}"
                
                # Esegui il ban via CrowdSec passando i metadati Threat Intel
                ban_result = ban_ip(
                    ip=ip,
                    reason=reason,
                    source="ThreatIntelDefense",
                    duration=f"{duration_hours}h",
                    # Nuovi metadati per Logging Avanzato (FASE 8.5)
                    actor_name=campaign.get('actor_name', 'Unknown'),
                    campaign_id=campaign.get('campaign_id', 'N/A'),
                    mitre_techniques=", ".join(campaign.get('mitre_techniques', [])[:3]),
                    geo=", ".join(campaign.get('unique_countries', ['N/A'])),
                    asn=", ".join(campaign.get('unique_asns', ['N/A']))
                )
                
                # Aggiungi metadati alla campagna per l'alert
                campaign['duration_hours'] = duration_hours
                
                # Invia alert Telegram se configurato
                if notify_telegram and ban_result.get('status') in ['success', 'skipped']:
                    try:
                        from modules.telegram_alert import send_alert
                        alert_msg = format_defense_alert(ip, campaign, ban_result)
                        send_alert(alert_msg, silent=False)
                    except Exception as e:
                        print(f"[THREAT_INTEL_DEFENSE] Errore invio alert Telegram: {e}")
                
                if ban_result.get('status') == 'success':
                    bans_executed += 1
                    print(f"[THREAT_INTEL_DEFENSE] ✅ IP {ip} bloccato per {duration_hours}h (Campagna: {campaign_id})")
        
        if bans_executed > 0:
            print(f"[THREAT_INTEL_DEFENSE] Totale IP bloccati in questo ciclo: {bans_executed}")
            
    except Exception as e:
        print(f"[THREAT_INTEL_DEFENSE] Errore critico: {e}")
        import traceback
        traceback.print_exc()

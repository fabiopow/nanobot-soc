"""
Telegram UBA Commands & Alert Push
Gestisce i comandi UBA per il bot e l'invio automatico di alert critici.
"""
import json
import os
from datetime import datetime

DATA_DIR = "/opt/nanobot/data"
UBA_ALERTS_FILE = os.path.join(DATA_DIR, "uba_alerts.json")
UBA_PROFILES_FILE = os.path.join(DATA_DIR, "uba_profiles.json")
PERSONA_STABILITY_FILE = os.path.join(DATA_DIR, "persona_stability.json")
LAST_CHECK_FILE = os.path.join(DATA_DIR, "last_uba_push_check.txt")

def get_uba_last(limit=5):
    if not os.path.exists(UBA_ALERTS_FILE):
        return "⚠️ Nessun dato UBA disponibile."
    try:
        with open(UBA_ALERTS_FILE, 'r') as f:
            data = json.load(f)
        alerts = data.get("alerts", [])[:limit]
        if not alerts:
            return "✅ Nessun alert UBA recente."
        
        msg = f"🛡️ *Ultimi {limit} Alert UBA*\n"
        msg += "━━━━━━━━━━━━━━━━━━━━\n"
        for a in alerts:
            icon = "🚨" if a.get("severity") in ["HIGH", "CRITICAL"] else "⚠️"
            msg += f"{icon} *{a.get('type')}* ({a.get('severity')})\n"
            msg += f"👤 User: `{a.get('user')}` | 🌐 IP: `{a.get('source_ip')}`\n"
            msg += f"📝 {a.get('details')}\n"
            msg += f"📊 Risk: `{a.get('risk_score')}` | 🕒 {a.get('timestamp')[:16]}\n\n"
        return msg.strip()
    except Exception as e:
        return f"❌ Errore lettura UBA: {str(e)}"

def get_uba_high():
    if not os.path.exists(UBA_ALERTS_FILE):
        return "⚠️ Nessun dato UBA disponibile."
    try:
        with open(UBA_ALERTS_FILE, 'r') as f:
            data = json.load(f)
        alerts = [a for a in data.get("alerts", []) if a.get("severity") in ["HIGH", "CRITICAL"]]
        if not alerts:
            return "✅ Nessun alert UBA HIGH/CRITICAL recente. Ottimo lavoro!"
        
        msg = f"🚨 *Alert UBA HIGH/CRITICAL* ({len(alerts)} trovati)\n"
        msg += "━━━━━━━━━━━━━━━━━━━━\n"
        for a in alerts[:5]: # Max 5 per non spammar
            msg += f"🔥 *{a.get('type')}*\n"
            msg += f"👤 User: `{a.get('user')}` | 🌐 IP: `{a.get('source_ip')}`\n"
            msg += f"📝 {a.get('details')}\n"
            msg += f"📊 Risk: `{a.get('risk_score')}` | 🕒 {a.get('timestamp')[:16]}\n\n"
        return msg.strip()
    except Exception as e:
        return f"❌ Errore lettura UBA: {str(e)}"

def get_host_info(ip):
    msg = f"🔍 *Analisi Host: `{ip}`*\n"
    msg += "━━━━━━━━━━━━━━━━━━━━\n"
    
    # 1. Persona Stability
    if os.path.exists(PERSONA_STABILITY_FILE):
        try:
            with open(PERSONA_STABILITY_FILE, 'r') as f:
                stability_data = json.load(f)
            ip_entries = [e for e in stability_data if e.get("ip") == ip]
            if ip_entries:
                latest = max(ip_entries, key=lambda x: x.get("ts", ""))
                msg += f"🛡️ *Stabilità:* `{latest.get('psi')}` ({latest.get('stability')})\n"
            else:
                msg += "🛡️ *Stabilità:* Nessun dato\n"
        except:
            msg += "🛡️ *Stabilità:* Errore lettura\n"
    else:
        msg += "🛡️ *Stabilità:* File non trovato\n"

    # 2. UBA Correlation
    if os.path.exists(UBA_ALERTS_FILE):
        try:
            with open(UBA_ALERTS_FILE, 'r') as f:
                data = json.load(f)
            uba_hits = [a for a in data.get("alerts", []) if a.get("source_ip") == ip or a.get("user") == ip]
            if uba_hits:
                msg += f"⚠️ *UBA Alerts:* {len(uba_hits)} eventi recenti\n"
                msg += f"   Ultimo: `{uba_hits[0].get('type')}` ({uba_hits[0].get('severity')})\n"
            else:
                msg += "⚠️ *UBA Alerts:* Nessuna anomalia recente\n"
        except:
            msg += "⚠️ *UBA Alerts:* Errore lettura\n"

    return msg.strip()

def get_user_info(username):
    msg = f"👤 *Analisi Utente: `{username}`*\n"
    msg += "━━━━━━━━━━━━━━━━━━━━\n"
    
    if os.path.exists(UBA_PROFILES_FILE):
        try:
            with open(UBA_PROFILES_FILE, 'r') as f:
                profiles = json.load(f)
            if username in profiles:
                p = profiles[username]
                msg += f"📊 *Eventi Totali:* `{p.get('total_events', 0)}`\n"
                msg += f"🕒 *Orari Tipici:* `{', '.join(map(str, p.get('usual_hours', [])[:5]))}`\n"
                cmds = p.get('usual_commands', [])
                msg += f"💻 *Comandi Tipici:* `{', '.join(cmds[:3])}`{'...' if len(cmds)>3 else ''}\n"
                
                # Anomalie recenti
                if os.path.exists(UBA_ALERTS_FILE):
                    with open(UBA_ALERTS_FILE, 'r') as f:
                        data = json.load(f)
                    user_alerts = [a for a in data.get("alerts", []) if a.get("user") == username]
                    if user_alerts:
                        msg += f"\n🚨 *Anomalie Recenti:* {len(user_alerts)}\n"
                        msg += f"   Ultimo: `{user_alerts[0].get('type')}` (Risk: `{user_alerts[0].get('risk_score')}`)\n"
                    else:
                        msg += "\n✅ *Anomalie Recenti:* Nessuna\n"
            else:
                msg += "⚠️ Utente non trovato nella baseline UBA.\n"
        except Exception as e:
            msg += f"❌ Errore lettura profilo: {str(e)}\n"
    else:
        msg += "⚠️ File profili UBA non trovato.\n"
        
    return msg.strip()

def check_and_send_uba_alerts():
    """Controlla nuovi alert HIGH/CRITICAL e li invia se non già notificati."""
    try:
        from modules.telegram_alert import send_alert
    except ImportError:
        return # Se il modulo non esiste, esci silenziosamente
    
    if not os.path.exists(UBA_ALERTS_FILE):
        return
    
    try:
        with open(UBA_ALERTS_FILE, 'r') as f:
            data = json.load(f)
        
        alerts = data.get("alerts", [])
        # Prendi solo i più recenti (i primi 3) che sono HIGH o CRITICAL
        high_alerts = [a for a in alerts[:10] if a.get("severity") in ["HIGH", "CRITICAL"]]
        
        if not high_alerts:
            return
            
        # Leggi l'ultimo timestamp controllato
        last_ts = ""
        if os.path.exists(LAST_CHECK_FILE):
            with open(LAST_CHECK_FILE, 'r') as f:
                last_ts = f.read().strip()
        
        # Trova alert più recenti dell'ultimo check
        new_high_alerts = []
        for a in high_alerts:
            if a.get("timestamp", "") > last_ts:
                new_high_alerts.append(a)
        
        if new_high_alerts:
            # Aggiorna last check con il timestamp del più recente
            with open(LAST_CHECK_FILE, 'w') as f:
                f.write(new_high_alerts[0].get("timestamp", ""))
            
            # Invia alert (max 2 per non spammar troppo)
            for a in new_high_alerts[:2]:
                msg = f"🚨 *UBA ALERT CRITICO*\n"
                msg += f"🔹 *Tipo:* `{a.get('type')}`\n"
                msg += f"🔹 *User:* `{a.get('user')}` | *IP:* `{a.get('source_ip')}`\n"
                msg += f"🔹 *Risk:* `{a.get('risk_score')}` ({a.get('severity')})\n"
                msg += f"🔹 *Dettagli:* {a.get('details')}\n"
                if a.get("correlation", {}).get("persona_stability") != "N/A":
                    msg += f"🔹 *Persona Stability:* `{a['correlation']['persona_stability']}`\n"
                msg += f"🕒 {a.get('timestamp')[:19].replace('T', ' ')}"
                send_alert(msg, silent=False)
                
    except Exception as e:
        print(f"[TELEGRAM UBA] Errore check alert: {e}")

def get_persona_high():
    """Mostra gli host con PSI basso, drift alto o instabilità critica."""
    if not os.path.exists(PERSONA_STABILITY_FILE):
        return "⚠️ Dati Persona non disponibili."
    
    try:
        with open(PERSONA_STABILITY_FILE, 'r') as f:
            file_content = f.read()
        
        # Tentativo di parsing JSON
        try:
            data = json.loads(file_content)
        except json.JSONDecodeError as e:
            error_msg = str(e)[:50]
            return "⚠️ *Dati Persona temporaneamente non leggibili*\n\nIl file di stabilità risulta corrotto o in fase di scrittura.\n\n💡 *Azione:* Il sistema rigenererà automaticamente i dati al prossimo ciclo. Riprova tra pochi minuti."
        
        # Normalizzazione: convertiamo qualsiasi formato in una lista di entry
        entries = []
        
        if isinstance(data, list):
            entries = data
        elif isinstance(data, dict):
            # Formato mappa: {ip: [lista_dati]} o {ip: {dati}}
            for key, value in data.items():
                if isinstance(value, dict) and "psi" in value:
                    value["ip"] = key
                    entries.append(value)
                elif isinstance(value, list):
                    for item in value:
                        if isinstance(item, dict):
                            item["ip"] = key
                            entries.append(item)
        
        if not entries:
            return "⚠️ Nessun dato di stabilità disponibile nel file."
        
        # Raggruppa per IP prendendo l'entry più recente
        ip_latest = {}
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            ip = entry.get("ip")
            if not ip:
                continue
            ts = entry.get("ts", "")
            if ip not in ip_latest or ts > ip_latest[ip].get("ts", ""):
                ip_latest[ip] = entry
        
        # Filtra host instabili (PSI < 70 o label UNSTABLE/CRITICAL)
        risky_hosts = []
        for ip, entry in ip_latest.items():
            psi = entry.get("psi", 100)
            stability = entry.get("stability", "").upper()
            if psi < 70 or "UNSTABLE" in stability or "CRITICAL" in stability:
                risky_hosts.append(entry)
        
        # Ordina per PSI crescente (i più rischiosi prima)
        risky_hosts.sort(key=lambda x: x.get("psi", 100))
        
        if not risky_hosts:
            return "✅ Nessun host interno con stabilità critica rilevata. Ottimo lavoro!"
            
        msg = "🔥 *Host Interni a Rischio* (" + str(len(risky_hosts)) + " trovati)\n"
        msg += "━━━━━━━━━━━━━━━━━━━━\n"
        for h in risky_hosts[:5]:
            msg += "🚨 *" + str(h.get('ip', 'N/A')) + "*\n"
            msg += "   📊 PSI: `" + str(h.get('psi', 'N/A')) + "` | Stato: `" + str(h.get('stability', 'N/A')) + "`\n"
            msg += "   🕒 Ultimo check: " + str(h.get('ts', 'N/A'))[:16] + "\n\n"
        return msg.strip()
        
    except Exception as e:
        return "❌ Errore lettura Persona: " + str(e)

# ==============================================================================
# GEO-ALERTS & THREAT MAP TELEGRAM
# ==============================================================================

def get_threat_map_summary():
    """Restituisce un riepilogo testuale degli ultimi eventi Threat Actor."""
    try:
        from modules import threat_logger
        events = threat_logger.get_recent_threats(limit=10)
        
        if not events:
            return "🛰️ *Threat Actor Map*\n━━━━━━━━━━━━━━━━━━━━\n✅ Nessun evento di minaccia recente rilevato."
            
        msg = "🛰️ *Threat Actor Map (Ultimi 10 eventi)*\n"
        msg += "━━━━━━━━━━━━━━━━━━━━\n"
        
        for e in events:
            risk = e.get("risk", 0)
            severity = e.get("severity", "LOW")
            icon = "🔴" if severity == "CRITICAL" else "🟠" if severity == "HIGH" else "🟡"
            
            country = e.get("geo", "N/A")
            if country == "LOCAL" or country == "N/A":
                country = "🏠 Local"
            else:
                country = f"🌍 {country}"
                
            msg += f"{icon} `{e.get('ip')}` — {severity} — {country} — {e.get('type')}\n"
            
        msg += "\n🔗 *Vedi mappa live:* https://tuodominio.com/threat_map"
        # Nota: Sostituisci 'https://tuodominio.com/threat_map' con l'URL reale della tua dashboard
        
        return msg.strip()
    except Exception as e:
        return f"❌ Errore lettura Threat Map: {str(e)}"


def check_and_send_geo_alerts():
    """
    Controlla nuovi eventi nel threat logger e invia alert Telegram 
    se provengono da paesi/ASN critici configurati.
    """
    try:
        from modules import threat_logger
        from modules.telegram_alert import send_alert
        import yaml
    except ImportError:
        return # Moduli non disponibili, esci silenziosamente
    
    config_file = "/opt/nanobot/nanobot_config.yaml"
    if not os.path.exists(config_file):
        return
        
    try:
        with open(config_file, 'r') as f:
            config = yaml.safe_load(f)
        
        geo_config = config.get("geo_alerts", {})
        if not geo_config.get("enabled", True):
            return
            
        critical_countries = [c.upper() for c in geo_config.get("critical_countries", [])]
        critical_asns = [a.upper() for a in geo_config.get("critical_asns", [])]
        notify_on_risk = [r.upper() for r in geo_config.get("notify_on_risk", ["HIGH", "CRITICAL"])]
        
        # Leggi ultimi 20 eventi
        events = threat_logger.get_recent_threats(limit=20)
        if not events:
            return
            
        # Leggi l'ultimo timestamp controllato per i geo-alerts
        last_check_file = "/opt/nanobot/data/last_geo_alert_check.txt"
        last_ts = ""
        if os.path.exists(last_check_file):
            with open(last_check_file, 'r') as f:
                last_ts = f.read().strip()
        
        # Filtra eventi più recenti dell'ultimo check
        new_events = []
        for e in events:
            ts = e.get("timestamp", "")
            if ts > last_ts:
                new_events.append(e)
        
        # Ordina dal più vecchio al più recente per inviare in ordine cronologico
        new_events.sort(key=lambda x: x.get("timestamp", ""))
        
        alerts_sent = 0
        for e in new_events:
            country = str(e.get("geo", "")).upper()
            asn = str(e.get("asn", "")).upper()
            severity = str(e.get("severity", "")).upper()
            
            # Controlla se corrisponde ai criteri
            is_critical_country = country in critical_countries
            is_critical_asn = any(c_asn in asn for c_asn in critical_asns) if critical_asns else False
            is_critical_risk = severity in notify_on_risk
            
            if (is_critical_country or is_critical_asn) and is_critical_risk:
                # Invia alert
                msg = f"🚨 *GEO-ALERT: Attore malevolo da {country}*\n"
                msg += "━━━━━━━━━━━━━━━━━━━━\n"
                msg += f"🌐 *IP:* `{e.get('ip')}`\n"
                msg += f"🏢 *ASN:* `{e.get('asn', 'N/A')}`\n"
                msg += f"🎯 *Tipo:* `{e.get('type')}`\n"
                msg += f"⚠️ *Risk:* `{e.get('risk')}` ({severity})\n"
                msg += f"📝 *Dettagli:* {e.get('details', 'N/A')}\n"
                msg += f"🕒 {e.get('timestamp', '').replace('T', ' ')[:19]}"
                
                send_alert(msg, silent=False)
                alerts_sent += 1
                
                # Aggiorna last check con il timestamp di questo evento
                last_ts = e.get("timestamp", "")
        
        # Salva l'ultimo timestamp controllato
        if last_ts:
            with open(last_check_file, 'w') as f:
                f.write(last_ts)
                
        if alerts_sent > 0:
            print(f"[GEO-ALERT] Inviati {alerts_sent} alert geografici.")
            
    except Exception as e:
        print(f"[GEO-ALERT] Errore durante il controllo: {e}")

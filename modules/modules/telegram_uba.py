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
            # La struttura è un dizionario con chiavi IP
            ip_entries = stability_data.get(ip, [])
            if ip_entries and isinstance(ip_entries, list):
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


def get_correlation_stats():
    """Restituisce statistiche sulle correlazioni multi-vettore."""
    try:
        from modules import correlation_engine
        multi_vector = correlation_engine.detect_multi_vector(hours=24)
        
        if not multi_vector:
            return "✅ Nessun pattern multi-vettore rilevato nelle ultime 24h."
        
        msg = "🔗 *Statistiche Correlazioni Multi-Vettore*\n"
        msg += "━━━━━━━━━━━━━━━━━━━━\n"
        msg += f"🎯 IP con pattern multi-vettore: {len(multi_vector)}\n"
        
        total_events = sum(mv['total_events'] for mv in multi_vector)
        msg += f"📊 Eventi totali correlati: {total_events}\n"
        
        critical_count = sum(1 for mv in multi_vector if mv['severity'] == 'CRITICAL')
        high_count = sum(1 for mv in multi_vector if mv['severity'] == 'HIGH')
        msg += f"🔴 CRITICAL: {critical_count}\n"
        msg += f"🟠 HIGH: {high_count}\n\n"
        
        msg += "*Top 3 IP più pericolosi:*\n"
        for mv in multi_vector[:3]:
            msg += f"  • `{mv['ip']}` — Risk {mv['combined_risk']} ({mv['severity']})\n"
            msg += f"    {', '.join(mv['attack_types'])}\n"
        
        return msg.strip()
    except Exception as e:
        return f"❌ Errore correlation stats: {str(e)}"

def get_ja3_suspicious():
    """Ultimi fingerprint JA3 sospetti"""
    msg = "🧬 *Ultimi JA3 Sospetti*\n━━━━━━━━━━━━━━━━━━━━\n"
    
    try:
        with open('/opt/nanobot/data/ja3_blacklist.json', 'r') as f:
            data = json.load(f)
        
        fingerprints = data.get("fingerprints", {})
        if not fingerprints:
            return "✅ Nessun JA3 sospetto in blacklist."
        
        # Prendi ultimi 5
        items = list(fingerprints.items())[:5]
        for ja3, date in items:
            msg += f"🔴 `{ja3}`\n"
            msg += f"   📅 Rilevato: {date}\n"
        return msg
    except Exception as e:
        return f"❌ Errore lettura JA3: {e}"

def get_threat_ip(ip):
    """Analisi correlata completa: Persona + UBA + Geo"""
    msg = f"🎯 *Analisi Threat: `{ip}`*\n━━━━━━━━━━━━━━━━━━━━\n"
    
    # 1. Persona Stability
    try:
        with open(PERSONA_STABILITY_FILE, 'r') as f:
            stability_data = json.load(f)
        ip_entries = stability_data.get(ip, [])
        if ip_entries:
            latest = max(ip_entries, key=lambda x: x.get("ts", ""))
            msg += f"🛡️ *Persona:* PSI {latest.get('psi')} ({latest.get('stability')})\n"
        else:
            msg += "🛡️ *Persona:* Nessun dato\n"
    except:
        msg += "🛡️ *Persona:* Errore lettura\n"
    
    # 2. UBA Alerts
    try:
        with open(UBA_ALERTS_FILE, 'r') as f:
            data = json.load(f)
        uba_hits = [a for a in data.get("alerts", []) if a.get("source_ip") == ip]
        if uba_hits:
            msg += f"⚠️ *UBA:* {len(uba_hits)} alert\n"
            msg += f"   Ultimo: {uba_hits[0].get('type')} ({uba_hits[0].get('severity')})\n"
        else:
            msg += "⚠️ *UBA:* Nessun alert\n"
    except:
        msg += "⚠️ *UBA:* Errore lettura\n"
    
    # 3. GeoIP (se disponibile)
    try:
        from modules.geoip import get_geo_info
        geo = get_geo_info(ip)
        if geo:
            msg += f"🌍 *Geo:* {geo.get('country', 'N/A')}, {geo.get('city', 'N/A')}\n"
        else:
            msg += "🌍 *Geo:* Dati non disponibili\n"
    except:
        msg += "🌍 *Geo:* Modulo non disponibile\n"
    
    return msg

def get_uba_stats():
    """Statistiche aggregate motore UBA"""
    msg = "📊 *Statistiche UBA*\n━━━━━━━━━━━━━━━━━━━━\n"
    
    try:
        with open(UBA_ALERTS_FILE, 'r') as f:
            alerts_data = json.load(f)
        alerts = alerts_data.get("alerts", [])
        
        msg += f"🔔 *Alert Totali:* {len(alerts)}\n"
        
        # Count by severity
        sev_count = {}
        for a in alerts:
            sev = a.get("severity", "UNKNOWN")
            sev_count[sev] = sev_count.get(sev, 0) + 1
        
        if sev_count:
            msg += "📈 *Per Severità:*\n"
            for sev, count in sorted(sev_count.items()):
                msg += f"   • {sev}: {count}\n"
        
        # Count by type
        type_count = {}
        for a in alerts:
            t = a.get("type", "UNKNOWN")
            type_count[t] = type_count.get(t, 0) + 1
        
        if type_count:
            msg += "🎯 *Per Tipo:*\n"
            for t, count in sorted(type_count.items(), key=lambda x: x[1], reverse=True)[:5]:
                msg += f"   • {t}: {count}\n"
        
        # Profiles
        with open(UBA_PROFILES_FILE, 'r') as f:
            profiles = json.load(f)
        msg += f"\n👤 *Profili Utente:* {len(profiles)}\n"
        
        return msg
    except Exception as e:
        return f"❌ Errore stats UBA: {e}"

def get_threat_map_summary():
    """Riepilogo Threat Actor Map"""
    msg = "🛰️ *Threat Actor Map*\n━━━━━━━━━━━━━━━━━━━━\n"
    
    try:
        with open('/opt/nanobot/data/threat_actor_memory.json', 'r') as f:
            memory = json.load(f)
        
        actors = memory.get("actors", [])
        msg += f"🎭 *Actor Attivi:* {len(actors)}\n\n"
        
        if actors:
            for actor in actors[:5]:
                msg += f"🔴 *{actor.get('name', 'N/A')}*\n"
                msg += f"   📊 Confidence: {actor.get('confidence', 'N/A')}\n"
                msg += f"   🎯 Targets: {len(actor.get('targets', []))}\n"
        else:
            msg += "✅ Nessun threat actor attivo\n"
        
        msg += f"\n🔗 [Dashboard Live](http://192.168.1.155:5601/app/threat-map)\n"
        return msg
    except Exception as e:
        return f"❌ Errore threat map: {e}"

import json
import os
import logging
import ipaddress

# --- IMPORT ALLINEATI AI TUOI MODULI REALI ---
from modules.ban_manager import is_whitelisted, get_ban_by_ip, ban_ip
from modules.soar_cooldown import check_and_set_cooldown
from modules.net_utils import is_internal_traffic, get_asn_info
from modules.geoip import get_params

PENDING_FILE = "/opt/nanobot/data/pending_ban.json"

def is_valid_ip(ip):
    """Valida l'indirizzo IP prima di processarlo."""
    try:
        ipaddress.ip_address(ip)
        return True
    except:
        return False

def get_pending_list():
    """
    SOC Engine v3.6: Integrazione Totale con GeoIP, ASN e Ban Manager.
    """
    if not os.path.exists(PENDING_FILE):
        return "📭 **Coda Ban Vuota**: Nessun target in attesa."

    try:
        with open(PENDING_FILE, "r") as f:
            ips = json.load(f)

        if not ips:
            return "📭 La coda è stata svuotata."

        # Pulizia e deduplicazione
        unique_ips = list(dict.fromkeys([ip.strip() for ip in ips if ip and isinstance(ip, str)]))
        
        stats = {"private": 0, "whitelist": 0, "already_banned": 0, "invalid": 0}
        asn_counter = {}
        country_counter = {}

        for ip in unique_ips:
            if not is_valid_ip(ip):
                stats["invalid"] += 1
                continue

            # 1. Filtro IP Privati (da net_utils)
            if is_internal_traffic(ip):
                stats["private"] += 1
                continue
            
            # 2. Controllo Whitelist (da ban_manager)
            if is_whitelisted(ip):
                stats["whitelist"] += 1
            
            # 3. Controllo se già bannato (da ban_manager)
            if get_ban_by_ip(ip):
                stats["already_banned"] += 1

            # 4. Intelligence Geografica (da geoip)
            geo = get_params(ip)
            country_code = geo.get("code", "??")
            flag = geo.get("flag", "🏳️")
            country_key = f"{flag} {country_code}"
            
            # 5. Intelligence Infrastrutturale (da net_utils)
            asn_data = get_asn_info(ip)
            asn_name = asn_data.get("org") or "UNKNOWN_ASN"
            
            asn_counter[asn_name] = asn_counter.get(asn_name, 0) + 1
            country_counter[country_key] = country_counter.get(country_key, 0) + 1

        # --- GENERAZIONE REPORT SOC ---
        top_n = lambda d, n=3: sorted(d.items(), key=lambda x: x[1], reverse=True)[:n]
        public_count = len(unique_ips) - stats["private"]

        report = "🛡️ **REPORT PRE-BAN (SOC Intelligence)**\n"
        report += f"⚠️ **Eventi:** {len(ips)} | **IP Unici:** {len(unique_ips)}\n"
        
        report += "\n🧠 **Threat Summary:**\n"
        report += f"• Diversità ASN: {len(asn_counter)}\n"
        report += f"• Paesi coinvolti: {len(country_counter)}\n"
        report += f"• Già a sistema: {stats['already_banned']}\n"
        if stats['whitelist'] > 0:
            report += f"• In Whitelist: {stats['whitelist']} (Salvati)\n"

        report += "\n🌍 **Country Heatmap:**\n"
        if country_counter:
            for country, c in top_n(country_counter, 5):
                # Grafico ASCII proporzionale
                bar_len = min(c, 15) if len(unique_ips) < 50 else int((c / len(unique_ips)) * 15)
                bar = "█" * max(1, bar_len)
                report += f"`{country}` {bar} {c}\n"
        else:
            report += "  Dati geografici non disponibili.\n"

        report += "\n🏢 **Top ASN Cloud/ISP:**\n"
        for asn, c in top_n(asn_counter, 3):
            report += f"  • `{asn[:25]}` ({c} IP)\n"

        # Calcolo Rischio dinamico
        risk = min(100, (public_count * 2) + (len(asn_counter) * 5))
        label = "🟥 (CRITICO)" if risk >= 75 else "🟧 (ALTO)" if risk >= 40 else "🟩 (BASSO)"
        report += f"\n🔥 **Risk Score:** `{risk}/100` {label}"
        
        report += "\n\n🚦 **AZIONE:** `/yesban` o `/noban`"
        return report

    except Exception as e:
        logging.error(f"[CAMPAIGN] Errore critico nel report: {e}")
        return f"❌ Errore analisi: {str(e)}"

# --- FUNZIONI DI SCRITTURA E AZIONE ---

def prepare_total_ban(events):
    """Analizza gli eventi e popola il file pending_ban.json"""
    try:
        pending_ips = []
        for ev in events:
            # Estraiamo l'IP sorgente dall'evento Suricata
            src_ip = ev.get('src_ip')
            if src_ip and is_valid_ip(src_ip):
                # Filtriamo subito se è interno o già bannato per non sporcare la coda
                if not is_internal_traffic(src_ip) and not is_whitelisted(src_ip):
                    pending_ips.append(src_ip)
        
        # Deduplicazione
        final_ips = list(dict.fromkeys(pending_ips))
        
        if not final_ips:
            return [], "Nessun IP malevolo esterno rilevato."

        # Assicuriamoci che la cartella esista e scriviamo il file
        os.makedirs(os.path.dirname(PENDING_FILE), exist_ok=True)
        with open(PENDING_FILE, "w") as f:
            json.dump(final_ips, f)
            
        return final_ips, None
    except Exception as e:
        logging.error(f"Errore prepare_total_ban: {e}")
        return None, str(e)

def clear_pending_ban():
    """Svuota la coda (chiamata da /noban)"""
    if os.path.exists(PENDING_FILE):
        os.remove(PENDING_FILE)

def cancel_pending_autoban(ip):
    """Rimuove un IP specifico dalla coda pending (chiamata da /cancel_autoban)"""
    if not os.path.exists(PENDING_FILE):
        return False, "Nessun ban pending in coda"
    
    try:
        with open(PENDING_FILE, 'r') as f:
            ips = json.load(f)
        
        if ip not in ips:
            return False, f"IP {ip} non trovato nella coda pending"
        
        ips.remove(ip)
        
        if not ips:
            # Se la lista è vuota, rimuovi il file
            os.remove(PENDING_FILE)
        else:
            # Salva la lista aggiornata
            with open(PENDING_FILE, 'w') as f:
                json.dump(ips, f)
        
        return True, f"IP {ip} rimosso dalla coda pending"
    except Exception as e:
        return False, f"Errore: {str(e)}"


def execute_total_ban():
    """Esegue il ban di massa (chiamata da /yesban)"""
    if not os.path.exists(PENDING_FILE):
        return 0, "Coda vuota."

    try:
        with open(PENDING_FILE, "r") as f:
            ips = json.load(f)
        
        count = 0
        for ip in ips:
            # === COOLDOWN INTELLIGENTE (Step 05) ===
            if check_and_set_cooldown(ip, "campaign_defense", cooldown_minutes=15):
                print(f"[CAMPAIGN_DEFENSE][COOLDOWN] 🛑 Ban bloccato per {ip} (cooldown attivo)")
                continue
            
            # ban_ip è importato all'inizio del file
            result = ban_ip(ip, reason="Massive Campaign Defense", source="SOC_Global")
            if result.get('active'):
                count += 1
        
        clear_pending_ban() # Pulizia dopo il ban
        return count, None
    except Exception as e:
        return 0, str(e)

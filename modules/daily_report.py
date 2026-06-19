#!/usr/bin/env python3
"""
NANOBOT SOC: Daily Automated Report Generator
Genera un report giornaliero e lo invia via Telegram + salva copia HTML.
"""
import os
import sys
import json
import sqlite3
import requests
from datetime import datetime, timedelta

# === CONFIGURAZIONE ===
CONFIG_PATH = "/opt/nanobot/config.json"
SECRETS_PATH = "/opt/nanobot/config/secrets.env"
DECEPTION_STATE_PATH = "/opt/nanobot/data/deception_state.json"
BAN_DB_PATH = "/opt/nanobot/data/nanobot_soc.db"
REPORTS_DIR = "/opt/nanobot/web/static/reports"

def load_secrets():
    secrets = {}
    if os.path.exists(SECRETS_PATH):
        with open(SECRETS_PATH, 'r') as f:
            for line in f:
                if '=' in line and not line.startswith('#'):
                    key, val = line.strip().split('=', 1)
                    secrets[key] = val.strip('"\'')
    return secrets

def get_telegram_config():
    config = {}
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, 'r') as f:
            config = json.load(f)
    return config.get("telegram", {})

def get_es_top_attackers(secrets):
    user = secrets.get("ELASTIC_USER", "elastic")
    pwd = secrets.get("ELASTIC_PASS", "changeme")
    # Indice corretto per Suricata
    es_url = "https://127.0.0.1:9200/.ds-logs-suricata.eve-*/_search"
    
    query = {
        "size": 0,
        "query": {
            "range": {
                "@timestamp": {"gte": "now-24h"}
            }
        },
        "aggs": {
            "top_ips": {
                "terms": {"field": "src_ip.keyword", "size": 5}
            }
        }
    }
    
    try:
        resp = requests.post(es_url, json=query, auth=(user, pwd), verify=False, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            buckets = data.get("aggregations", {}).get("top_ips", {}).get("buckets", [])
            return [(b["key"], b["doc_count"]) for b in buckets]
        else:
            print(f"⚠️ Errore ES: {resp.status_code} - {resp.text[:100]}")
    except Exception as e:
        print(f"⚠️ Errore query ES: {e}")
    return []

def get_ban_summary():
    total_bans = 0
    recent_bans = 0
    if os.path.exists(BAN_DB_PATH):
        try:
            conn = sqlite3.connect(BAN_DB_PATH)
            cursor = conn.cursor()
            
            # Totale ban
            cursor.execute("SELECT COUNT(*) FROM bans")
            total_bans = cursor.fetchone()[0]
            
            # Ban ultime 24h (adatta la colonna timestamp se necessario)
            yesterday = (datetime.now() - timedelta(days=1)).strftime('%Y-%m-%d')
            cursor.execute("SELECT COUNT(*) FROM bans WHERE timestamp >= ?", (yesterday,))
            recent_bans = cursor.fetchone()[0]
            
            conn.close()
        except Exception as e:
            print(f"⚠️ Errore lettura DB Ban: {e}")
    return total_bans, recent_bans

def get_deception_stats():
    if os.path.exists(DECEPTION_STATE_PATH):
        try:
            with open(DECEPTION_STATE_PATH, 'r') as f:
                data = json.load(f)
                total_hits = sum(len(timestamps) for timestamps in data.values())
                unique_ips = len(data)
                return unique_ips, total_hits
        except:
            pass
    return 0, 0

def send_telegram_message(text, secrets, tg_config):
    token = secrets.get("TELEGRAM_BOT_TOKEN")
    chat_id = secrets.get("TELEGRAM_CHAT_ID")
    
    if not token or not chat_id:
        print("❌ Credenziali Telegram mancanti")
        return False
        
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "Markdown"
    }
    
    try:
        resp = requests.post(url, json=payload, timeout=10)
        return resp.status_code == 200
    except Exception as e:
        print(f"❌ Errore invio Telegram: {e}")
        return False

def save_html_report(text, secrets):
    filename = f"report_{datetime.now().strftime('%Y%m%d')}.html"
    filepath = os.path.join(REPORTS_DIR, filename)
    
    html_content = f"""
    <html><head><title>Nanobot Daily Report</title>
    <style>body{{font-family:monospace; background:#1e1e1e; color:#d4d4d4; padding:20px;}}
    pre{{white-space:pre-wrap;}}</style></head>
    <body><pre>{text.replace('**', '').replace('*', '')}</pre></body></html>
    """
    
    try:
        with open(filepath, 'w') as f:
            f.write(html_content)
        return filename
    except Exception as e:
        print(f"❌ Errore salvataggio HTML: {e}")
        return None

def main():
    print("🚀 Generazione Daily Report in corso...")
    secrets = load_secrets()
    tg_config = get_telegram_config()
    
    now = datetime.now().strftime("%d/%m/%Y %H:%M")
    
    # Raccolta Dati
    top_attackers = get_es_top_attackers(secrets)
    total_bans, recent_bans = get_ban_summary()
    dec_ips, dec_hits = get_deception_stats()
    
    # Costruzione Messaggio Markdown
    report = f"🛡️ **NANOBOT SOC: Daily Report**\n"
    report += f"📅 Data: `{now}`\n"
    report += "━━━━━━━━━━━━━━━━━━━━\n\n"
    
    report += "🔥 **Top Attackers (24h)**\n"
    if top_attackers:
        for ip, count in top_attackers:
            report += f"• `{ip:<15}` : {count} alert\n"
    else:
        report += "• Nessun attacco significativo rilevato.\n"
    report += "\n"
    
    report += "🚫 **Ban Summary**\n"
    report += f"• Totale IP bannati (storico): **{total_bans}**\n"
    report += f"• Ban attivi nelle ultime 24h: **{recent_bans}**\n\n"
    
    report += "🍯 **Deception Engine**\n"
    report += f"• IP unici che hanno abboccato: **{dec_ips}**\n"
    report += f"• Tentativi totali intercettati: **{dec_hits}**\n\n"
    
    report += "━━━━━━━━━━━━━━━━━━━━\n"
    report += "✅ *Sistema operativo e stabile.*"
    
    # Invio Telegram
    print("📤 Invio report a Telegram...")
    if send_telegram_message(report, secrets, tg_config):
        print("✅ Report inviato a Telegram con successo!")
    else:
        print("❌ Fallimento invio Telegram.")
        
    # Salvataggio HTML
    print("💾 Salvataggio copia HTML...")
    filename = save_html_report(report, secrets)
    if filename:
        print(f"✅ Report salvato in: /static/reports/{filename}")

if __name__ == "__main__":
    main()

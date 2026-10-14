import sys
import os
import json
import logging
import datetime
import urllib3
import maxminddb
import base64
import requests
from elasticsearch import Elasticsearch

# Configurazione Path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
import config

# Istanza globale del bot che verrà iniettata dal core
bot = None

# Disabilita warning SSL
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def send_telegram_request(method, params=None):
    # Recuperiamo il token dal file di configurazione
    from modules.telegram_alert import TOKEN
    url = f"https://api.telegram.org/bot{TOKEN}/{method}"
    try:
        return requests.post(url, json=params).json()
    except Exception as e:
        return {"ok": False, "description": str(e)}

def get_flag_emoji(country_code):
    """Converte un ISO code (es. IT) nell'emoji della bandiera corrispondente."""
    if not country_code or country_code == "UN":
        return "🌐"
    # Offset per i Regional Indicator Symbols (A = 127462)
    return "".join(chr(127397 + ord(c)) for c in country_code.upper())

def get_es_client():
    auth_str = f"{config.ES_USER}:{config.ES_PASS}"
    encoded_auth = base64.b64encode(auth_str.encode()).decode()
    return Elasticsearch(
        [config.ES_HOST],
        headers={"Authorization": f"Basic {encoded_auth}"},
        verify_certs=False,
        request_timeout=30
    )

def get_last_reset():
    if os.path.exists(config.RESET_FILE):
        try:
            with open(config.RESET_FILE, "r") as f:
                ts = f.read().strip()
                if ts: return ts
        except: pass
    return (datetime.datetime.utcnow() - datetime.timedelta(hours=24)).strftime('%Y-%m-%dT%H:%M:%SZ')

def set_soc_reset():
    """Registra il timestamp attuale per resettare le statistiche del SOC."""
    new_ts = datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%S') + "Z"
    try:
        with open(config.RESET_FILE, "w") as f:
            f.write(new_ts)
        return new_ts
    except Exception as e:
        print(f"Errore scrittura reset file: {e}")
        return new_ts

def get_local_asn_org(ip):
    if ip.startswith(("192.168.", "10.", "172.16.", "127.", "fe80:", "ff0")):
        return "Internal/Multicast Network"
    try:
        if not os.path.exists(config.ASN_DB_PATH): return "No ASN DB"
        with maxminddb.open_database(config.ASN_DB_PATH) as reader:
            data = reader.get(ip)
            return data.get("autonomous_system_organization", "Unknown Org") if data else "Unknown"
    except:
        return "Unknown ASN"

def generate_progress_bar(percentage, length=15):
    filled = int(length * min(max(percentage, 0), 100) / 100)
    return "🟦" * filled + "⬜" * (length - filled)

def get_top_attackers():
    """Recupera gli IP ESTERNI più attivi con analisi della firma principale e protezione anti-crash."""
    try:
        from modules.geoip import get_params
        es = get_es_client()
        last_reset = get_last_reset()

        query = {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gte": last_reset}}},
                        {"term": {"event_type": "alert"}}
                    ],
                    "must_not": [
                        {"term": {"src_ip": "127.0.0.1"}},
                        {"range": {"src_ip": {"gte": "192.168.0.0", "lte": "192.168.255.255"}}},
                        {"range": {"src_ip": {"gte": "10.0.0.0", "lte": "10.255.255.255"}}},
                        {"range": {"src_ip": {"gte": "172.16.0.0", "lte": "172.31.255.255"}}},
                        {"terms": {"alert.signature.keyword": [
                            "SURICATA STREAM Packet with invalid ack",
                            "SURICATA STREAM ESTABLISHED invalid ack",
                            "SURICATA STREAM ESTABLISHED packet out of window",
                            "SURICATA Applayer Detect protocol only one direction",
                            "SURICATA TLS invalid record type",
                            "SURICATA QUIC failed decrypt",
                            "ET POLICY DNS Query to DynDNS Domain"
                        ]}}
                    ]
                }
            },
            "aggs": {
                "top_ips": {
                    "terms": {"field": "src_ip", "size": 10},
                    "aggs": {
                        "top_sig": {"terms": {"field": "alert.signature.keyword", "size": 1}}
                    }
                }
            }
        }

        res = es.search(index=config.ES_INDEX, body=query)
        # Accesso sicuro ai bucket con fallback a lista vuota
        buckets = res.get('aggregations', {}).get('top_ips', {}).get('buckets', [])
        
        if not buckets:
            return []

        results = []
        for b in buckets:
            ip = b.get('key', '0.0.0.0')
            geo = get_params(ip)
            flag = geo.get('flag', '🌐')
            country = geo.get('country', 'UN')
            isp = geo.get('isp', 'Unknown ISP')[:30]

            # Protezione critica su accesso a top_sig
            sig_list = b.get('top_sig', {}).get('buckets', [])
            if sig_list and isinstance(sig_list, list) and len(sig_list) > 0:
                main_threat = sig_list[0].get('key', "Multiple Alerts")
            else:
                main_threat = "Multiple Alerts"

            # Pulizia della firma
            clean_sig = main_threat.replace("SURICATA ", "").replace("ET DROP ", "").replace("ET ", "")

            line = f"📍 `{ip:<15}` | {flag} `{country}`\n"
            line += f"└ ⚠️ **Alerts:** `{b.get('doc_count', 0)}` | 🏢 `{isp}`\n"
            line += f"└ 🛡️ **Top:** _{clean_sig[:45]}_"
            results.append(line)

        return results

    except Exception as e:
        # Log dell'errore interno senza crashare il processo principale
        print(f"DEBUG: Errore in get_top_attackers: {e}")
        return [f"❌ Errore durante il recupero top attackers: {str(e)[:30]}"]

def get_threat_metrics():
    try:
        es = get_es_client()
        last_reset = get_last_reset()
        ignored_signatures = [
            "SURICATA STREAM Packet with invalid ack",
            "SURICATA STREAM ESTABLISHED invalid ack",
            "SURICATA QUIC failed decrypt",
            "SURICATA TLS invalid record type",
            "SURICATA Applayer Detect protocol only one direction",
            "SURICATA TLS",
            "ET POLICY DNS Query to DynDNS Domain *.ddns .net"
        ]
        query = {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gte": last_reset}}},
                        {"term": {"event_type": "alert"}}
                    ],
                    "must_not": [{"terms": {"alert.signature": ignored_signatures}}]
                }
            },
            "aggs": {
                "top_alerts": {"terms": {"field": "alert.signature", "size": 3}}
            }
        }
        res = es.search(index=config.ES_INDEX, body=query)
        count = res['hits']['total']['value']
        buckets_192 = res.get('aggregations', {}).get('top_alerts', {}).get('buckets', [])
        top_sigs = [b['key'] for b in buckets_192]
        level, icon = ("HIGH", "🔴") if count > 10 else (("MEDIUM", "🟡") if count > 0 else ("LOW", "🟢"))
        return level, icon, count, top_sigs
    except Exception as e:
        print(f"DEBUG: ERRORE in get_threat_metrics: {e}")
        return "UNKNOWN", "⚪", 0, []

def get_threats_details():
    """Recupera il dettaglio degli ultimi 10 alert critici dal cluster ES con protezione anti-crash."""
    try:
        es = get_es_client()
        last_reset = get_last_reset()

        query = {
            "size": 10,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gte": last_reset}}},
                        {"term": {"event_type": "alert"}}
                    ]
                }
            }
        }

        res = es.search(index=config.ES_INDEX, body=query)
        hits = res.get("hits", {}).get("hits", [])

        if not hits:
            keyboard = {"inline_keyboard": [[{"text": "🔄 Refresh", "callback_data": "refresh_threat_details"}]]}
            return "✅ Nessun alert recente trovato nel database.", keyboard

        report = "🔍 <b>DETTAGLIO ULTIMI 10 ALERT</b>\n\n"

        for hit in hits:
            s = hit.get("_source", {})
            
            # Utilizzo di dict.get() e or {} per prevenire AttributeError su oggetti None
            alert_info = s.get("alert") or {}
            sig = alert_info.get("signature", "N/A")
            
            src = s.get("src_ip", "0.0.0.0")
            dst = s.get("dest_ip", "0.0.0.0")
            
            # Gestione sicura del timestamp
            ts_raw = s.get("@timestamp")
            if isinstance(ts_raw, str):
                ts = ts_raw.replace("T", " ").replace("Z", "")
            else:
                ts = "N/A"
            
            sig_short = sig if len(sig) <= 40 else sig[:40] + "…"

            report += (
                f"🛑 <b>{sig_short}</b>\n"
                f"• <b>Src:</b> <code>{src}</code>\n"
                f"• <b>Dst:</b> <code>{dst}</code>\n"
                f"• <b>Time:</b> {ts}\n\n"
            )

        keyboard = {"inline_keyboard": [[{"text": "🔄 Refresh", "callback_data": "refresh_threat_details"}]]}
        return report, keyboard

    except Exception as e:
        # Logging dell'errore effettivo per debug, ritorno messaggio pulito all'utente
        print(f"DEBUG: Errore in get_threats_details: {e}")
        return f"❌ Errore durante il recupero dettagli: <code>{str(e)[:30]}</code>", None

def get_topthreats_hosts():
    """Ritorna la classifica degli host che generano più alert."""
    try:
        es = get_es_client()
        last_reset = get_last_reset()

        query = {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gte": last_reset}}},
                        {"term": {"event_type": "alert"}}
                    ]
                }
            },
            "aggs": {
                "top_hosts": {
                    "terms": {
                        "field": "src_ip",
                        "size": 10,
                        "order": {"_count": "desc"}
                    }
                }
            }
        }

        res = es.search(index=config.ES_INDEX, body=query)
        buckets = res.get("aggregations", {}).get("top_hosts", {}).get("buckets", [])

        if not buckets:
            keyboard = {"inline_keyboard": [[{"text": "🔄 Refresh", "callback_data": "refresh_top_hosts"}]]}
            return "✅ Nessun alert recente trovato.", keyboard

        report = "🔥 <b>TOP HOSTS PER NUMERO DI ALERT</b>\n\n"
        rank = 1
        for b in buckets:
            ip = b.get("key", "0.0.0.0")
            count = b.get("doc_count", 0)
            report += f"{rank}) <code>{ip}</code> — <b>{count}</b> alert\n"
            rank += 1
            
        keyboard = {"inline_keyboard": [[{"text": "🔄 Refresh", "callback_data": "refresh_top_hosts"}]]}
        return report, keyboard

    except Exception as e:
        return f"❌ Errore nel recupero top hosts: <code>{str(e)}</code>", None

def get_real_protocol_stats():
    """Recupera statistiche protocollari e top destinazioni con resilienza ai dati mancanti."""
    try:
        es = get_es_client()
        last_reset = get_last_reset()
        
        query = {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gte": last_reset}}},
                        {"bool": {"must_not": [{"term": {"dest_ip": "ff02::/16"}}]}}
                    ]
                }
            },
            "aggs": {
                "protocols": {"terms": {"field": "event_type", "size": 10}},
                "top_ips": {"terms": {"field": "dest_ip", "size": 3}}
            }
        }
        
        res = es.search(index=config.ES_INDEX, body=query)
        
        # Estrazione sicura dei bucket di aggregazione
        aggs = res.get('aggregations', {})
        proto_buckets = aggs.get('protocols', {}).get('buckets', [])
        ip_buckets = aggs.get('top_ips', {}).get('buckets', [])
        
        # Mappatura sicura delle statistiche
        stats = {b.get('key'): b.get('doc_count', 0) for b in proto_buckets if b.get('key')}
        
        # Mappatura sicura dei top IP
        top_ips = []
        for b in ip_buckets:
            ip = b.get('key')
            if ip:
                top_ips.append({
                    "ip": ip, 
                    "count": b.get('doc_count', 0), 
                    "asn": get_local_asn_org(ip)
                })
        
        # Calcolo protocollare robusto
        dns_count = stats.get('dns', 0)
        tls_count = stats.get('tls', 0) + stats.get('quic', 0)
        
        return dns_count, tls_count, top_ips

    except Exception as e:
        # Gestione silenziosa per evitare interruzione thread
        print(f"DEBUG: Errore in get_real_protocol_stats: {e}")
        return 0, 0, []

def get_enhanced_soc_report():
    print("[DEBUG] Chiamata get_real_protocol_stats()...", flush=True)
    dns_val, tls_val, top_ips = get_real_protocol_stats()
    print("[DEBUG] Chiamata get_threat_metrics()...", flush=True)
    t_level, t_icon, t_count, t_sigs = get_threat_metrics()
    print("[DEBUG] Calcolo dati completato, genero report...", flush=True)
    total_tracked = dns_val + tls_val
    # Ratio DNS/TLS: +1 per evitare ZeroDivision se non c'è traffico TLS
    dns_tls_ratio = (dns_val / (tls_val + 1) * 100)
    ratio_status = "🔴 ANOMALO" if dns_tls_ratio > 50 else ("🟡 SOSPETTO" if dns_tls_ratio > 25 else "🟢 BILANCIATO")
    
    # Percentuale traffico cifrato (TLS/QUIC) sul totale
    net_ratio = (tls_val / total_tracked * 100) if total_tracked > 0 else 0
    now = datetime.datetime.now().strftime("%H:%M:%S")

    report = (
        "📊 *NANOBOT SOC MONITOR v4.2*\n"
        f"🕒 {now} | {t_icon} *THREAT: {t_level}*\n"
        "--- --- --- --- --- ---\n"
        f"⚠️ *Alert Critici:* `{t_count}`\n"
    )

    if t_sigs:
        report += "*Top Threats:*\n"
        # Mostriamo solo le prime 3 firme per non intasare lo schermo
        for sig in t_sigs[:3]: 
            report += f" 🛑 _{sig[:45]}_\n"

    report += (
        "--- --- --- --- --- ---\n"
        "📡 *PROTOCOL ANALYSIS*\n"
        f"Ratio: `{dns_tls_ratio:.1f}%` | {ratio_status}\n"
        f"`{generate_progress_bar(dns_tls_ratio)}`\n"
        "--- --- --- --- --- ---\n"
        "🛡️ *NETWORK SECURITY*\n"
        f"🔐 Cifrato: `{net_ratio:.1f}%`\n"
        f"`{generate_progress_bar(net_ratio)}`\n"
        "--- --- --- --- --- ---\n"
        "🔝 *TOP 3 DESTINATIONS*\n"
    )

    for i, item in enumerate(top_ips):
        # Aggiungiamo l'ASN per capire subito chi è la destinazione (Google, Akamai, etc)
        report += f" {i+1}. `{item['ip']}` ({item['count']} pkt)\n"
        report += f"    └ 🏢 _{item['asn'][:25]}_\n"

    # Tastiera con Refresh e Reset delle statistiche
    keyboard = {"inline_keyboard": [
        [
            {"text": "🔄 Refresh", "callback_data": "refresh_soc_monitor"},
            {"text": "🧹 Reset Stats", "callback_data": "reset_soc_stats"}
        ]
    ]}
    
    return report, keyboard

def run_background_cleanup(send_msg_func):
    """
    Rimuove i ban scaduti dal database SQL e notifica il ripristino.
    Esegue una pulizia basata su timestamp e durata salvati in SQL.
    """
    try:
        import sqlite3
        from modules.geoip import get_params
        from modules.persistence_mgr import DB_PATH
        
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        # 1. Recupera tutti i ban attivi
        cursor.execute("SELECT * FROM bans WHERE status = 'ACTIVE'")
        rows = cursor.fetchall()

        expired_ips = []
        expired_notif = []

        now_ts = datetime.datetime.now().timestamp()

        for row in rows:
            # Recupero dati dal DB
            ip = row['ip']
            # Convertiamo il timestamp ISO salvato nel DB in timestamp unix
            ban_dt = datetime.datetime.fromisoformat(row['timestamp'])
            ban_ts = ban_dt.timestamp()
            
            # Recuperiamo la durata (assumendo che la ragione contenga 'h' o gestendo default)
            # Se nel tuo DB la durata è fissa, meglio aggiungerla come colonna,
            # ma per ora manteniamo il fallback a 24h come nella tua vecchia logica
            ttl_seconds = 86400  # Default 24h

            if (ban_ts + ttl_seconds) < now_ts:
                # Ban scaduto
                expired_ips.append(ip)
                geo = get_params(ip)
                flag = geo.get('flag', '🌐')
                country = geo.get('country', 'UN')
                expired_notif.append(f"✅ `UNBAN`: `{ip:<15}` | {flag} `{country}`")

        # 2. Se ci sono scaduti, esegui l'aggiornamento in SQL
        if expired_ips:
            # Segniamo come INACTIVE invece di eliminare, così mantieni lo storico nel DB
            cursor.execute(
                f"UPDATE bans SET status = 'INACTIVE' WHERE status = 'ACTIVE' AND ip IN ({','.join(['?']*len(expired_ips))})",
                expired_ips
            )
            conn.commit()

            # 3. Notifica
            msg = "🧹 **SOC CLEANUP: BAN SCADUTI ARCHIVIATI**\n" + "\n".join(expired_notif)
            send_msg_func(msg)

        conn.close()

    except Exception as e:
        print(f"❌ ERROR in background_cleanup (SQL): {e}")

def get_report_ban():
    """Genera un report ban SQL-Powered con integrazione GeoIP."""
    try:
        from modules.persistence_mgr import db_get_active_bans_structured, get_active_bans_count
        from modules.geoip import get_params
# import time, datetime

        # Recupera solo gli ACTIVE
        bans = db_get_active_bans_structured()
        
        keyboard = {"inline_keyboard": [
            [{"text": "🔄 Aggiorna", "callback_data": "refresh_soc_report"}]
        ]}

        if not bans:
            header = "📭 **SOC STATUS: DATABASE PULITO**\n---\n"
            text = header + "✅ Nessun IP attualmente presente nel database attivo."
            return text, keyboard

        header = "🚫 *SOC BAN REPORT — SQL LIVE*\n--- --- --- --- --- ---\n"
        rows = []

        keyboard["inline_keyboard"].append([{"text": "🧹 Svuota Database Ban", "callback_data": "clear_all_bans"}])

        # Ciclo limitato a 10 per la visualizzazione Telegram
        for b in bans[:10]:
            ip = b.get('ip', 'Unknown')
            reason = b.get('reason', 'manual')

            # GeoIP lookup
            geo = get_params(ip)
            flag = geo.get('flag', '🌐')
            country = geo.get('country', 'Unknown')
            isp = geo.get('isp', 'Unknown ISP')[:25]

            # Gestione Tempo: estrae ore e minuti dal timestamp ISO
            ts_str = b.get('timestamp', "")
            display_time = "N/A"
            try:
                # Esempio: "2026-06-04T10:30:00" -> "10:30"
                if 'T' in ts_str:
                    display_time = ts_str.split('T')[1][:5]
            except:
                display_time = "N/A"

            # Costruzione riga con timestamp formattato
            line = f"• `{ip:<15}` | {flag} `{country}`\n"
            line += f"  └ 🕒 `{display_time}` | 🏢 `{isp}`\n"
            line += f"  └ 🛡️ **Reason:** _{reason}_"
            rows.append(line)

        # Footer con conteggio dinamico basato su funzione SQL
        footer = f"\n--- --- --- --- --- ---\n📦 Record attivi nel DB: {get_active_bans_count()}"
        
        return header + "\n\n".join(rows) + footer, keyboard

    except Exception as e:
# import logging
        logging.error(f"Errore generazione report: {e}")
        return f"❌ Errore generazione report: {str(e)[:30]}", None

def auto_ban_spamhaus_threats():
    """Identifica e banna IP da Spamhaus DROP e Scanner RDP."""
    try:
        # Verifichiamo come si chiamano le funzioni nel tuo ban_manager
        import modules.ban_manager as bm
        es = get_es_client()
        last_reset = get_last_reset()

        query = {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gte": last_reset}}},
                        {"bool": {
                            "should": [
                                {"wildcard": {"alert.signature": "*Spamhaus DROP*"}},
                                {"wildcard": {"alert.signature": "*MS Terminal Server Traffic*"}}
                            ],
                            "minimum_should_match": 1
                        }}
                    ]
                }
            },
            "aggs": {
                "threat_ips": {"terms": {"field": "src_ip", "size": 20}}
            }
        }

        res = es.search(index=config.ES_INDEX, body=query)
        buckets = res.get('aggregations', {}).get('threat_ips', {}).get('buckets', [])
        if not buckets:
            return "✅ Nessuna minaccia automatizzabile rilevata."

        # Controllo funzioni esistenti per evitare l'errore di import
        ban_func = getattr(bm, 'add_ban', getattr(bm, 'ban_ip', None))
        list_func = getattr(bm, 'list_bans', getattr(bm, 'get_bans', None))
        
        if not ban_func:
            return "❌ Errore: Funzione di ban non trovata in ban_manager.py"

        current_bans = [b['ip'] for b in list_func()]
        new_bans_count = 0

        for b in buckets:
            ip = b['key']
            if ip not in current_bans:
                reason = f"AUTO-SOC: Critical Threat Detected ({b['doc_count']} hits)"
                if ban_func(ip, reason):
                    new_bans_count += 1

        return f"🛡️ SOC AUTO-PROTECT: {new_bans_count} nuovi IP critici bannati."
    except Exception as e:
        return f"❌ Errore durante l'auto-ban: {str(e)}"

def handle_soc_callbacks(update, context=None):
    """
    Gestore centralizzato per tutti i clic sui bottoni (v3.2 - SQL Migration + Soc Updates).
    """
    import datetime
# import logging
# import json

    # 1. Estrazione sicura della query
    if isinstance(update, dict):
        query = update.get("callback_query")
    else:
        query = getattr(update, "callback_query", None)

    if not query:
        return

    # 2. Risposta immediata a Telegram
    try:
        query_id = query.get("id") if isinstance(query, dict) else query.id
        send_telegram_request("answerCallbackQuery", {"callback_query_id": query_id})
    except Exception as e:
        logging.debug(f"Impossibile rispondere alla callback: {e}")

    # 3. Estrazione dati
    data = query.get("data") if isinstance(query, dict) else getattr(query, "data", "")
    message = query.get("message") if isinstance(query, dict) else getattr(query, "message", None)

    if not data or not message:
        return

    chat_id = message.get("chat", {}).get("id") if isinstance(message, dict) else message.chat.id
    message_id = message.get("message_id") if isinstance(message, dict) else message.message_id

    def edit_ui(text, keyboard=None, parse_mode="HTML"):
        try:
            params = {
                "chat_id": chat_id,
                "message_id": message_id,
                "text": text,
                "reply_markup": json.dumps(keyboard) if keyboard else None,
                "parse_mode": parse_mode
            }
            send_telegram_request("editMessageText", params)
        except Exception as e:
            logging.error(f"Errore Edit UI: {e}")

    try:
        from modules.ban_manager import get_top_offenders, reset_recidivi_db
        from modules.persistence_mgr import db_clear_all_bans
        from modules.soc_manager import get_enhanced_soc_report, set_soc_reset, get_threats_details, get_topthreats_hosts

        # --- SEZIONE A: HUNTING ---
        if data.startswith("page:"):
            parts = data.split(":")
            if len(parts) >= 4:
                cmd, target, offset = parts[1], parts[2], int(parts[3])
                from modules.hunt.hunt_filters import handle_huntflow, handle_huntdomain, handle_huntproto
                res_text, res_kb = None, None
                if cmd == "huntflow": res_text, res_kb = handle_huntflow(["/huntflow", target], offset=offset)
                elif cmd == "huntdomain": res_text, res_kb = handle_huntdomain(["/huntdomain", target], offset=offset)
                elif cmd == "huntproto": res_text, res_kb = handle_huntproto(["/huntproto", target], offset=offset)
                if res_text: edit_ui(res_text, res_kb, parse_mode="Markdown")

        # --- SEZIONE B: REPORT BAN ---
        elif data == "refresh_soc_report":
            auto_ban_msg = auto_ban_spamhaus_threats()
            report_text, keyboard = get_report_ban()
            ts = datetime.datetime.now().strftime('%H:%M:%S')
            edit_ui(f"{report_text}\n\n_{auto_ban_msg}_\n\n_🔄 Ultimo refresh: {ts}_", keyboard, parse_mode="Markdown")

        elif data == "clear_all_bans":
            if db_clear_all_bans():
                report_text, keyboard = get_report_ban()
                edit_ui(f"{report_text}\n\n✅ *Database SQL dei ban svuotato completamente.*", keyboard, parse_mode="Markdown")
            else:
                edit_ui("❌ Errore durante la pulizia del DB.", parse_mode="Markdown")

        # --- SEZIONE C: SOC MONITOR & THREATS ---
        elif data == "refresh_soc_monitor":
            report_text, keyboard = get_enhanced_soc_report()
            edit_ui(report_text, keyboard, parse_mode="Markdown")

        elif data == "reset_soc_stats":
            set_soc_reset()
            report_text, keyboard = get_enhanced_soc_report()
            edit_ui(report_text, keyboard, parse_mode="Markdown")

        elif data == "refresh_threat_details":
            report, keyboard = get_threats_details()
            edit_ui(report, keyboard, parse_mode="HTML")

        elif data == "refresh_top_hosts":
            report, keyboard = get_topthreats_hosts()
            edit_ui(report, keyboard, parse_mode="HTML")

        # --- SEZIONE D: RECIDIVI ---
        elif data == "refresh_recidivi":
            report_text, keyboard = get_top_offenders(limit=10)
            edit_ui(report_text, keyboard, parse_mode="Markdown")

        elif data == "ask_reset_recidivi":
            from telegram import InlineKeyboardButton, InlineKeyboardMarkup
            confirm_kb = InlineKeyboardMarkup([
                [InlineKeyboardButton("✅ SÌ, CANCELLA TUTTO", callback_data="do_reset_recidivi")],
                [InlineKeyboardButton("❌ ANNULLA", callback_data="refresh_recidivi")]
            ])
            edit_ui("⚠️ **ATTENZIONE: RESET STORICO**\n\nSei sicuro?", confirm_kb, parse_mode="Markdown")

        elif data == "do_reset_recidivi":
            if reset_recidivi_db():
                edit_ui("🗑️ **Storico recidivi azzerato.**", parse_mode="Markdown")
            else:
                edit_ui("❌ Errore durante il reset.", parse_mode="Markdown")

    except Exception as e:
        logging.error(f"Errore critico callback SOC: {e}")
        edit_ui(f"❌ Errore durante l'operazione: {str(e)}", parse_mode="Markdown")

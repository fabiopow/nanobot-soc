import time
import logging
import urllib3
from config import get_es_client
from modules.soc_manager import get_last_reset

# Silenzia i warning SSL per certificati self-signed
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --- CONFIGURAZIONE NOTIFICHE ---
CHECK_INTERVAL = 60  # Secondi tra un controllo e l'altro
MIN_THRESHOLD = 1    # Quanti alert devono esserci per triggerare la notifica

def get_secure_es_client():
    """Usa il client unificato definito in config.py"""
    return get_es_client()

def get_real_critical_alerts():
    """Recupera solo gli alert REALI (filtrati) dall'ultimo reset."""
    try:
        es = get_secure_es_client()
        last_reset = get_last_reset()

        ignored_signatures = [
            "SURICATA QUIC failed decrypt",
            "ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management",
            "ET POLICY DNS Query to DynDNS Domain *.ddns .net",
            "SURICATA TLS",
            "ET POLICY Http Client Body contains pwd= in cleartext",
            "ET POLICY Http Client Body contains password in cleartext"
        ]

        query = {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": last_reset}}},
                    {"term": {"event_type.keyword": "alert"}}
                ],
                "must_not": [
                    {"terms": {"alert.signature.keyword": ignored_signatures}}
                ]
            }
        }

        # Esegui la ricerca utilizzando il client ottenuto da config.py
        res = es.search(index=".ds-logs-suricata.eve-*", query=query, size=5, sort=[{"@timestamp": {"order": "desc"}}])

        return res['hits']['total']['value'], res['hits']['hits']
    except Exception as e:
        logging.error(f"Errore Notificatore SOC: {e}")
        return 0, []

def soc_notification_loop(send_func):
    """Ciclo infinito di monitoraggio per notifiche push."""
    logging.info("[SOC-NOTIFIER] Avvio loop di monitoraggio HTTPS...")

    # Inizializziamo al conteggio attuale per evitare notifiche massive all'avvio
    try:
        current_count, _ = get_real_critical_alerts()
        last_alert_count = current_count
    except Exception:
        last_alert_count = 0

    while True:
        try:
            count, examples = get_real_critical_alerts()

            # Se ci sono nuovi alert rispetto all'ultimo controllo
            if count > last_alert_count:
                new_alerts = count - last_alert_count

                msg = "🚨 **SOC ALERT CRITICO**\n"
                msg += f"Rilevati {new_alerts} nuovi eventi sospetti!\n\n"

                # Dettaglio dell'alert più recente
                if examples:
                    top = examples[0]['_source']
                    msg += f"🔍 **Firma:** `{top.get('alert', {}).get('signature', 'N/D')}`\n"
                    msg += f"🌐 **Sorgente:** `{top.get('src_ip', 'N/D')}`\n"

                msg += "\n👉 Usa `/soc_monitor` per i dettagli."

                # Invia tramite la funzione Telegram passata dal main
                send_func(msg)
                last_alert_count = count

        except Exception as e:
            logging.error(f"⚠️ [SOC-LOOP] Errore durante il ciclo: {e}")

        time.sleep(CHECK_INTERVAL)

def soc_notification_loop(send_func): 
    """Ciclo infinito di monitoraggio per notifiche push."""
    logging.info("[SOC-NOTIFIER] Avvio loop di monitoraggio HTTPS...")
    
    # Inizializziamo al conteggio attuale per evitare notifiche massive all'avvio
    try:
        current_count, _ = get_real_critical_alerts()
        last_alert_count = current_count
    except Exception:
        last_alert_count = 0

    while True:
        try:
            count, examples = get_real_critical_alerts()

            # Se ci sono nuovi alert rispetto all'ultimo controllo
            if count > last_alert_count:
                new_alerts = count - last_alert_count

                msg = "🚨 **SOC ALERT CRITICO**\n"
                msg += f"Rilevati {new_alerts} nuovi eventi sospetti!\n\n"

                # Dettaglio dell'alert più recente
                if examples:
                    top = examples[0]['_source']
                    msg += f"🔍 **Firma:** `{top['alert']['signature']}`\n"
                    msg += f"🌐 **Sorgente:** `{top.get('src_ip', 'N/D')}`\n"

                msg += "\n👉 Usa `/soc_monitor` per i dettagli."

                # Invia tramite la funzione Telegram passata dal main
                send_func(msg)
                last_alert_count = count

        except Exception as e:
            logging.error(f"⚠️ [SOC-LOOP] Errore durante il ciclo: {e}")

        time.sleep(CHECK_INTERVAL)

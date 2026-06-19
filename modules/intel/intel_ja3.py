# modules/intel/intel_ja3.py
import os
import json
import logging
import requests
import csv
from io import StringIO

logger = logging.getLogger("nanobot.intel_ja3")

# Dizionario globale: { "hash": "malware_name" }
# Abuse.ch SSLBL mischia JA3 e JA3S nello stesso feed.
JA3_BLACKLIST = {}

def update_ja3_from_abusech(path="/opt/nanobot/data/ja3_blacklist.json"):
    """
    Scarica l'ultimo feed JA3/JA3S da Abuse.ch (SSLBL) e lo converte in JSON.
    """
    url = "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv"

    try:
        response = requests.get(url, timeout=5)
        if response.status_code == 200:

            new_blacklist = {}

            # Parsing CSV (con commenti #)
            f = StringIO(response.text)
            reader = csv.reader(f)

            for row in reader:
                if not row or row[0].startswith("#"):
                    continue

                # Struttura CSV: ja3_hash, Description, Malware
                if len(row) >= 3:
                    fingerprint = row[0].strip().lower()
                    malware_name = row[2].strip() or row[1].strip()
                    new_blacklist[fingerprint] = malware_name

            # Protezione: feed sospetto
            if len(new_blacklist) < 5:
                logger.error("[JA3/XDR] Feed sospetto: meno di 5 firme. Abort.")
                return False

            # Assicuriamoci che la cartella esista
            os.makedirs(os.path.dirname(path), exist_ok=True)

            # Salvataggio JSON
            with open(path, "w") as jf:
                json.dump({"fingerprints": new_blacklist}, jf, indent=4)

            logger.info(f"[JA3/XDR] Update completato: {len(new_blacklist)} firme salvate.")
            return True

        else:
            logger.warning(f"[JA3/XDR] Errore download feed: HTTP {response.status_code}")

    except Exception as e:
        logger.error(f"[JA3/XDR] Errore critico durante l'update: {e}")

    return False

def load_ja3_blacklist(path="/opt/nanobot/data/ja3_blacklist.json"):
    """
    Carica la blacklist JA3/JA3S locale in memoria.
    """
    global JA3_BLACKLIST

    if not os.path.isfile(path):
        logger.warning("[JA3/XDR] Database non trovato. Avvio download iniziale...")
        update_ja3_from_abusech(path)

    try:
        with open(path, "r") as f:
            data = json.load(f)

            # Supporto retrocompatibile
            JA3_BLACKLIST = data.get("fingerprints", data.get("ja3", {}))

            logger.info(f"[JA3/XDR] Database caricato: {len(JA3_BLACKLIST)} hash attivi.")

    except Exception as e:
        logger.error(f"[JA3/XDR] Errore caricamento database JSON: {e}")

def check_ja3_reputation(fingerprint):
    """
    Verifica la reputazione di un hash TLS (JA3 o JA3S).
    Ritorna: ('status', 'malware_name')
    """
    if not fingerprint or fingerprint == "N/A":
        return "missing", None

    # Normalizzazione: pulizia spazi e minuscolo
    f_hash = str(fingerprint).strip().lower()

    malware_name = JA3_BLACKLIST.get(f_hash)
    if malware_name:
        return "malicious", malware_name

    return "unknown", None

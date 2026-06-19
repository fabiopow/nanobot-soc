import logging
import os

LOG_PATH = "/var/log/nanobot/nanobot.log"

# Assicuriamoci che la cartella dei log esista
os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)

# 1. Configurazione Logger Principale
logger = logging.getLogger("nanobot")
logger.setLevel(logging.DEBUG) # Permette il passaggio di messaggi DEBUG

# 2. Handler per File (Solo INFO e superiori per non intasare il disco)
file_handler = logging.FileHandler(LOG_PATH)
file_handler.setLevel(logging.INFO)

# 3. Formato Log
formatter = logging.Formatter(
    "%(asctime)s [%(levelname)s] %(message)s",
    "%Y-%m-%d %H:%M:%S"
)
file_handler.setFormatter(formatter)

# 4. SILENZIAMENTO LIBRERIE ESTERNE (Il "Filtro Rumore")
# Impostiamo a WARNING così vedrai log da queste solo se c'è un errore vero
external_loggers = [
    "urllib3", 
    "requests", 
    "matplotlib", 
    "scapy", 
    "asyncio", 
    "httpx"
]
for ext_logger in external_loggers:
    logging.getLogger(ext_logger).setLevel(logging.WARNING)

# Aggiunta handler
if not logger.handlers:
    logger.addHandler(file_handler)

# Funzioni di utility
def log_info(msg):
    logger.info(msg)

def log_warn(msg):
    logger.warning(msg)

def log_error(msg):
    logger.error(msg)

def log_debug(msg):
    # Questo finirà nel file solo se cambi file_handler.setLevel(logging.DEBUG)
    logger.debug(msg)

import json

# Percorso per Filebeat (come da tuo config.json)
EVENTS_PATH = "/var/log/nanobot/events.json"

def log_event(data):
    """Scrive un evento strutturato in JSON per Filebeat/Elasticsearch"""
    try:
        # Aggiungiamo un timestamp se non presente
        if isinstance(data, dict):
            from datetime import datetime
            if "@timestamp" not in data:
                data["@timestamp"] = datetime.utcnow().isoformat() + "Z"
            
            with open(EVENTS_PATH, "a") as f:
                f.write(json.dumps(data) + "\n")
    except Exception as e:
        # Non blocchiamo il bot se il log fallisce (Zero-Crash)
        log_error(f"Errore scrittura events.json: {e}")

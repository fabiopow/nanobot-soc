import os
from dotenv import load_dotenv
from elasticsearch import Elasticsearch

# Carichiamo il file .env per popolare le variabili d'ambiente
load_dotenv("/opt/nanobot/config/secrets.env")

# Configurazione Globale Nanobot SOC
ES_HOST = "https://localhost:9200"
ES_USER = os.getenv("ELASTIC_USER", "elastic")
# Password Elastic caricata da secret_loader
from modules.secret_loader import get_elastic_pass
ES_PASS = get_elastic_pass()
ES_INDEX = "*logs-suricata.eve-*"

# Percorsi File
ASN_DB_PATH = "/opt/nanobot/data/GeoLite2-ASN.mmdb"
RESET_FILE = "/opt/nanobot/data/soc_last_reset.txt"
API_KEYS_PATH = "/opt/nanobot/config/api_keys.json"

def get_es_client():
    """Fabbrica per creare client ES autenticati centralmente."""
    return Elasticsearch(
        ES_HOST,
        basic_auth=(ES_USER, ES_PASS),
        verify_certs=False,
        ssl_show_warn=False
    )

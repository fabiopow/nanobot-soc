import json
import urllib3
import base64
from elasticsearch import Elasticsearch

# 1. Silenzia i warning SSL per non sporcare l'output
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --- CONFIGURA QUI I TUOI DATI ---
ES_HOST = "https://localhost:9200"
ES_USER = "elastic"
ES_PASS = "oaX3yw+VFmiE3Zzz-miR"
INDEX = ".ds-logs-suricata.eve-*"
# --------------------------------

# 2. Inizializzazione "Bruta" per bypassare i blocchi della v8
es = Elasticsearch(
    ES_HOST,
    basic_auth=(ES_USER, ES_PASS),
    verify_certs=False,
    request_timeout=30
)

try:
    print(f"🔍 Connessione a {ES_HOST}...")
    
    # Usiamo una query semplice per testare i permessi
    res = es.search(
        index=INDEX,
        query={"match_all": {}},
        size=1,
        sort=[{"@timestamp": "desc"}]
    )

    hits = res['hits']['hits']
    if not hits:
        print("❌ Autenticazione OK, ma nessun evento trovato nell'indice.")
    else:
        print("\n✅ CONNESSIONE RIUSCITA!")
        print("-" * 40)
        # Estraiamo i dati principali per conferma
        source = hits[0]['_source']
        print(f"Timestamp: {source.get('@timestamp')}")
        print(f"Tipo Evento: {source.get('event_type')}")
        print(f"Host: {source.get('agent', {}).get('name')}")
        print("-" * 40)
        print("DUMP JSON COMPLETO:")
        print(json.dumps(hits[0], indent=2))

except Exception as e:
    print(f"❌ Errore critico: {e}")

from elasticsearch import Elasticsearch

# Usa la password corretta che abbiamo appena resettato
ES_USER = "elastic"
# Password Elastic caricata da secret_loader
import sys
sys.path.append('/opt/nanobot')
from modules.secret_loader import get_elastic_pass
ES_PASS = get_elastic_pass()

# La libreria gestisce il Base64 internamente, non serve farlo a mano
es = Elasticsearch(
    "https://localhost:9200",
    basic_auth=(ES_USER, ES_PASS),
    ca_certs="/etc/elasticsearch/certs/http_ca.crt", # Usa il certificato reale, non disabilitarlo
    verify_certs=True 
)

try:
    print("Connessione in corso...")
    info = es.info()
    print(f"✅ Successo! Cluster: {info['cluster_name']}")
except Exception as e:
    print(f"❌ Errore durante la connessione: {e}")

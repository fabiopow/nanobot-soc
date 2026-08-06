import os
import json
from datetime import datetime

def get_fakehttp_status():
    """Legge gli ultimi 5 hit del fake HTTP server"""
    log_file = "/opt/nanobot/logs/fake_http_hits.jsonl"
    if not os.path.exists(log_file):
        return "ℹ️ Nessun hit registrato sul Fake HTTP Server."
    
    try:
        with open(log_file, 'r') as f:
            lines = f.readlines()[-5:] # Ultimi 5
        
        if not lines:
            return "ℹ️ Nessun hit recente sul Fake HTTP Server."
            
        msg = "🍯 **Ultimi 5 Fake HTTP Hits:**\n━━━━━━━━━━━━━━━━━━\n"
        for line in lines:
            data = json.loads(line)
            msg += f"🕐 {data['timestamp']}\n🌐 IP: `{data['ip']}`\n🔑 Creds: `{data['credentials']}`\n\n"
        return msg
    except Exception as e:
        return f"❌ Errore lettura log: {e}"

def get_fakedns_status():
    """Interroga Elasticsearch per gli alert Suricata dei domini esca"""
    try:
        import requests
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        query = {
            "size": 5,
            "query": {
                "bool": {
                    "should": [
                        {"wildcard": {"dns.rrname": "*admin.internal.local*"}},
                        {"wildcard": {"dns.rrname": "*update.malware-c2.fake*"}},
                        {"wildcard": {"dns.rrname": "*panel.botnet.test*"}},
                        {"wildcard": {"dns.rrname": "*login.microsoft-update.fake*"}}
                    ],
                    "minimum_should_match": 1
                }
            },
            "sort": [{"@timestamp": {"order": "desc"}}]
        }

        url = "https://127.0.0.1:9200/.ds-logs-suricata.eve-*/_search"
        response = requests.post(url, json=query, auth=("elastic", os.environ.get("ELASTIC_PASS", "changeme")), verify=False, timeout=10)

        if response.status_code == 200:
            hits = response.json().get('hits', {}).get('hits', [])
            if not hits:
                return "ℹ️ Nessuna query DNS sospetta rilevata da Suricata."

            msg = "🍯 **Ultimi 5 Fake DNS Hits (Suricata):**\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            for hit in hits:
                src = hit.get('_source', {})
                ip = src.get('src_ip', 'N/A')
                domain = src.get('dns', {}).get('rrname', 'N/A')
                ts = src.get('@timestamp', 'N/A')
                msg += f"🕐 {ts}\n🌐 Host: `{ip}`\n🎯 Domain: `{domain}`\n\n"
            return msg.strip()

        return "❌ Errore connessione a Elasticsearch."
    except Exception as e:
        return f"❌ Errore: {e}"

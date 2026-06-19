import sys
import os
import json

# Aggiungiamo la cartella modules al path per importare il motore narrativo
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

try:
    from modules.narrative_engine import generate_narrative
except ImportError as e:
    print(f"❌ Errore: Assicurati di lanciare lo script dalla root di /opt/nanobot. {e}")
    sys.exit(1)

def simulate_sqli_attack():
    print("🧪 Simulazione Attacco: SQL Injection (OOB/Union-Based)")
    print("-" * 50)

    # Chiave fittizia dell'host (IP Sorgente | Categoria)
    host_key = "192.168.1.45|Exploit"

    # Simuliamo un bucket di eventi Suricata
    # Il payload esadecimale decodificato è: ' UNION SELECT null,@@version,user() --'
    mock_events = [
        {
            "@timestamp": "2026-04-06T22:00:01.123Z",
            "src_ip": "192.168.1.45",
            "dest_ip": "10.0.0.10",
            "dest_port": 80,
            "proto": "TCP",
            "app_proto": "http",
            "alert": {
                "signature": "ET EXPLOIT Possible SQL Injection Attempt (UNION SELECT)",
                "category": "Web Application Attack"
            },
            "payload_printable": "GET /products.php?id=10%27%20UNION%20SELECT%20null,@@version,user()%20--%20HTTP/1.1",
            "payload": "2720554e494f4e2053454c454354206e756c6c2c404076657273696f6e2c757365722829202d2d"
        },
        {
            "@timestamp": "2026-04-06T22:00:02.456Z",
            "src_ip": "192.168.1.45",
            "dest_ip": "10.0.0.10",
            "dest_port": 80,
            "alert": {
                "signature": "ET WEB_SPECIFIC_APPS Oracle Java Cloud Service RCE Attempt"
            }
        }
    ]

    print("📡 Invio dati a Gemini 2.5 Flash...")
    
    # Esecuzione del motore narrativo
    analysis = generate_narrative(host_key, mock_events)

    print("\n📩 RISPOSTA DAL NANOBOT:")
    print("-" * 50)
    print(analysis)
    print("-" * 50)

if __name__ == "__main__":
    # Assicurati che la variabile d'ambiente sia presente anche per questo test
    if not os.getenv("OPENROUTER_API_KEY"):
        print("⚠️ ATTENZIONE: OPENROUTER_API_KEY non trovata. Lo script userà il fallback.")
    
    simulate_sqli_attack()

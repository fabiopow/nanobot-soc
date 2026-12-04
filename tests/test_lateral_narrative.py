import sys
import os

# Root path per i moduli
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

try:
    from modules.narrative_engine import generate_narrative
except ImportError as e:
    print(f"❌ Errore: Esegui dalla root di /opt/nanobot. {e}")
    sys.exit(1)

def simulate_lateral_attack():
    print("🧪 Simulazione Attacco: LATERAL MOVEMENT (SMB/RPC Scan)")
    print("-" * 50)

    # IP interno che si muove verso altri interni
    host_key = "192.168.1.54|LateralMovement"

    mock_events = [
        {
            "@timestamp": "2026-05-03T01:10:00Z",
            "src_ip": "192.168.1.54",
            "dest_ip": "192.168.1.10",
            "dest_port": 445,
            "proto": "TCP",
            "app_proto": "smb",
            "alert": {
                "signature": "ET EXPLOIT Possible SMB Lateral Movement Attempt",
                "category": "Generic Protocol Command Decode"
            }
        },
        {
            "@timestamp": "2026-05-03T01:10:05Z",
            "src_ip": "192.168.1.54",
            "dest_ip": "192.168.1.20",
            "dest_port": 135,
            "proto": "TCP",
            "alert": {
                "signature": "ET SCAN DCERPC MSRPC Remote Service Enumeration"
            }
        }
    ]

    print("📡 Richiesta analisi narrativa all'Oracolo...")
    analysis = generate_narrative(host_key, mock_events)

    print("\n📩 RISPOSTA DAL NANOBOT:")
    print("-" * 50)
    print(analysis)
    print("-" * 50)

if __name__ == "__main__":
    simulate_lateral_attack()

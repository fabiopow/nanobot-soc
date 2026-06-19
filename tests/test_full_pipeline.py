import sys
import os

# Setup del path per caricare i moduli
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from modules.profile import compute_threat_level_profile, _build_soc_narrative_v4

def test_blacklist_pipeline():
    print("🧪 AVVIO TEST END-TO-END: Blacklist Detection & Narrative")
    print("-" * 60)

    # 1. Mock Dati in Ingresso (Evento malevolo)
    target_host = "192.168.1.15"
    mock_events = [
        {
            "src_ip": target_host,
            "dest_ip": "0.5.5.5",  # IP in Blacklist
            "event_type": "flow",
            "app_proto": "tls",
            "flow": {"bytes_toserver": 1500, "bytes_toclient": 3000},
            "alert": {"signature": "ET POLICY Reserved Internal IP Traffic"}
        }
    ]

    # 2. Esecuzione Motore di Calcolo (V6.1)
    # Parametri: class_count, events, dns_ratio, avg_entropy
    verdict, mb, tactics = compute_threat_level_profile({}, mock_events, 0.1, 3.5)
    
    print("CALCULO COMPLETATO.")
    print(f"Verdetto Motore: {verdict}")

    # 3. Generazione Narrativa (V6.6)
    # Parametri: target, events, threat_level, delta_perc, sys_up, media, p2p, dns_r, tunneling, mitre
    assessment = _build_soc_narrative_v4(
        target=target_host,
        events=mock_events,
        threat_level=verdict,
        delta_perc=250.0,  # Simuliamo un picco di traffico
        is_sys_update=False,
        is_media_stream=False,
        is_p2p=False,
        dns_ratio=0.1,
        is_tunneling=False,
        mitre_techs=tactics
    )

    print("\n--- OUTPUT FINALE (NARRATIVA SOC) ---")
    print(assessment)
    print("-" * 60)

if __name__ == "__main__":
    test_blacklist_pipeline()

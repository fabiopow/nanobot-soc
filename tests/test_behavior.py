import sys
import os

# Aggiungiamo la root del progetto al path per permettere gli import dei moduli
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from modules.correlation import calculate_network_ratios

def run_diagnostic():
    print("🧪 --- NANOBOT BEHAVIORAL DIAGNOSTIC ---")
    
    # CASE A: Navigazione Legittima (10 DNS, 10 TLS)
    case_a = [{"event_type": "dns"}] * 10 + [{"event_type": "tls"}] * 10
    res_a = calculate_network_ratios(case_a)
    print("\n[TEST A] Navigazione Normale:")
    print(f"   - Ratio: {res_a['ratio']} | Status: {res_a['status']}")

    # CASE B: Kodi Streaming (5 DNS, 150 TLS/Flows)
    # Kodi apre moltissime sessioni TLS per i segmenti video ma pochi DNS
    case_b = [{"event_type": "dns"}] * 5 + [{"event_type": "tls"}] * 150
    res_b = calculate_network_ratios(case_b)
    print("\n[TEST B] Pattern Kodi/Streaming:")
    print(f"   - Ratio: {res_b['ratio']} | Status: {res_b['status']}")

    # CASE C: Sospetto DNS Tunneling (100 DNS, 2 TLS)
    case_c = [{"event_type": "dns"}] * 100 + [{"event_type": "tls"}] * 2
    res_c = calculate_network_ratios(case_c)
    print("\n[TEST C] Simulazione Attacco (Tunneling/DGA):")
    print(f"   - Ratio: {res_c['ratio']} | Status: {res_c['status']}")
    
    if res_c['ratio'] >= 10 and "CRITICAL" in res_c['status']:
        print("\n✅ DIAGNOSI: Il motore comportamentale rileva correttamente le anomalie.")
    else:
        print("\n❌ DIAGNOSI: Il motore non ha risposto come previsto.")

if __name__ == "__main__":
    run_diagnostic()

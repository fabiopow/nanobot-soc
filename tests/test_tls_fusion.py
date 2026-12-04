import sys
import os
import time

# Aggiunge la root al path per importare i moduli correttamente
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

try:
    from modules.intelligence_alert_es import load_events_tls_es
    from modules.fusion.fusion_tls import process_tls_event
    print("\n✅ [OK] Moduli caricati con successo.")
except ImportError as e:
    print(f"\n❌ [ERRORE] Importazione fallita: {e}")
    sys.exit(1)

def run_diagnostic():
    print("-" * 50)
    print("🔍 DIAGNOSTICA FUSION TLS")
    print("-" * 50)
    
    # 1. Test connessione ES
    print("[*] Interrogazione Elasticsearch (ultimi 2 minuti)...")
    events = load_events_tls_es(limit=5)
    
    if not events:
        print("❌ [FAIL] Nessun evento TLS trovato.")
        print("    -> Esegui: 'curl -s https://api.telegram.org' in un altro terminale.")
        return

    print(f"✅ [PASS] Trovati {len(events)} eventi TLS.")

    # 2. Test Process Matching
    for ev in events:
        sni = ev.get('tls', {}).get('sni', 'unknown')
        ts = ev.get('@timestamp', 'N/A')
        print(f"\n[*] Analizzando SNI: {sni} (TS: {ts})")
        
        # Chiamata al modulo Fusion
        report = process_tls_event(ev)
        
        if report:
            print(f"   🧬 [SUCCESS] Processo trovato: {report['exe']}")
            print(f"   🆔 PID: {report['pid']} | CMD: {report['cmdline'][:50]}...")
        else:
            print("   ⚠️  [MISS] Evento catturato ma nessun PID associato.")
            print("      (Nota: Se il comando è terminato subito, come un curl, è normale)")

if __name__ == "__main__":
    run_diagnostic()

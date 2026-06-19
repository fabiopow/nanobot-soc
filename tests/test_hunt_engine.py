import sys
import os
import logging
import time

# Forziamo il caricamento della root del progetto nel PATH di Python
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from modules.threat_hunting import hunt

# Configurazione log dettagliata per vedere i passaggi intermedi
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

if __name__ == "__main__":
    logging.info("🚀 [TEST-HUNT] Avvio scansione isolata del Core Engine...")
    
    start_time = time.time()
    try:
        # Lancio dell'engine su scope globale (all)
        results = hunt("all")
        
        elapsed = time.time() - start_time
        logging.info(f"✅ [TEST-HUNT] Engine completato con successo in {elapsed:.2f} secondi!")
        logging.info(f"📊 Record generati: {len(results)}")
        
        # Ispezione del primo record per verificare la struttura CTI
        if results:
            first_host = results[0]
            logging.info(f"📌 Primo Host processato: {first_host.get('ip', 'Unknown')}")
            logging.info(f"🚨 CTI Alerts generati: {first_host.get('cti_alerts', [])}")
        else:
            logging.warning("⚠️ L'engine ha risposto ma non ha restituito alcun record.")
            
    except Exception as e:
        logging.critical(f"💥 CRASH DELL'ENGINE DURANTE IL TEST: {e}", exc_info=True)
        sys.exit(1)

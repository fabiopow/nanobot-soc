# tests/test_ja3_update.py
import sys
import os
import logging

# Aggiungiamo la root del progetto al path per importare i moduli
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.intel.intel_ja3 import update_ja3_from_abusech, load_ja3_blacklist, JA3_BLACKLIST

# Configurazione logging rapida
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger("test_ja3")

def run_test():
    logger.info("🚀 Avvio procedura di popolamento JA3 Intelligence...")
    
    # Tentativo di update
    success = update_ja3_from_abusech()
    
    if success:
        logger.info("✅ Download e conversione CSV -> JSON completati.")
        
        # Caricamento per verifica
        load_ja3_blacklist()
        
        count = len(JA3_BLACKLIST)
        if count > 0:
            logger.info(f"📊 SUCCESSO: Il database ora contiene {count} firme malevole.")
        else:
            logger.warning("⚠️ Il file è stato creato ma sembra vuoto. Verifica il feed di Abuse.ch.")
    else:
        logger.error("❌ Fallimento durante l'aggiornamento. Controlla la connessione internet.")

if __name__ == "__main__":
    run_test()

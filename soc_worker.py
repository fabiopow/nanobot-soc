import time
import sys
import os
# Aggiungi il path per importare i moduli
sys.path.append('/opt/nanobot')
from modules.soc_manager import auto_ban_spamhaus_threats

print("SOC Auto-Ban Worker avviato...")
while True:
    try:
        # Esegue il ban automatico
        res = auto_ban_spamhaus_threats()
        print(f"{time.ctime()} - {res}")
    except Exception as e:
        print(f"Errore nel worker: {e}")
    
    # Aspetta 5 minuti prima del prossimo ciclo
    time.sleep(300)

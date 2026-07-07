import time
import sys
import os

sys.path.append('/opt/nanobot')

from modules.soc_manager import auto_ban_spamhaus_threats
from modules.soc_manager_enhanced import auto_ban_critical_threats, auto_ban_recurring_attackers

print("SOC Auto-Ban Worker Enhanced avviato...")
print("Criteri: Spamhaus + RDP Scanner + Critical Threats + Recurring Attackers")

cycle = 0

while True:
    try:
        cycle += 1
        timestamp = time.ctime()
        
        # Worker originale (Spamhaus + RDP)
        res1 = auto_ban_spamhaus_threats()
        print(f"{timestamp} [Ciclo #{cycle}] Spamhaus/RDP: {res1}")
        
        # Nuovo worker (Critical threats esterni)
        res2 = auto_ban_critical_threats()
        print(f"{timestamp} [Ciclo #{cycle}] Critical Threats: {res2}")
        
        # Nuovo worker (Recurring attackers)
        res3 = auto_ban_recurring_attackers()
        print(f"{timestamp} [Ciclo #{cycle}] Recurring Attackers: {res3}")
        
    except Exception as e:
        print(f"❌ Errore nel worker: {e}")
        import traceback
        traceback.print_exc()

    # Aspetta 5 minuti prima del prossimo ciclo
    time.sleep(300)

import sys
import os
from collections import Counter

# Aggiungiamo il percorso radice per gli import
sys.path.append('/opt/nanobot')
from modules.intelligence import load_events
from modules.baseline_engine import update_baseline_db

try:
    # Carichiamo i log (senza parametri temporali per compatibilità)
    events = load_events(include_flows=True)
    
    if not events:
        print("[BASELINE] Nessun evento trovato nei log.")
        sys.exit(0)

    # Contiamo l'attività degli IP (Sorgente e Destinazione)
    ip_activity = Counter()
    for e in events:
        if not isinstance(e, dict): continue
        src = e.get("src_ip")
        dest = e.get("dest_ip")
        if src: ip_activity[src] += 1
        if dest: ip_activity[dest] += 1

    # Aggiorniamo il DB per ogni IP trovato
    for ip, count in ip_activity.items():
        update_baseline_db(ip, count)
        
    print(f"[BASELINE] Successo! Elaborati {len(events)} eventi per {len(ip_activity)} host.")

except Exception as e:
    print(f"[BASELINE] Errore critico: {e}")

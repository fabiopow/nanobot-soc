#!/usr/bin/env python3
"""
Cron Job per Report Giornaliero Nanobot SOAR
Eseguito alle 08:00 e 00:00 via crontab.
"""
import sys
import os

# Aggiungi il percorso del progetto
sys.path.append('/opt/nanobot')
os.chdir('/opt/nanobot')

try:
    print("[INFO] Avvio generazione report giornaliero...")
    
    # Importa il modulo di report che abbiamo creato/aggiornato
    from modules.daily_report import send_daily_report
    
    # Esegui l'invio
    success = send_daily_report()
    
    if success:
        print("✅ Report giornaliero inviato con successo.")
        sys.exit(0)
    else:
        print("❌ Fallimento nell'invio del report.")
        sys.exit(1)

except Exception as e:
    print(f"❌ Errore critico durante l'esecuzione: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

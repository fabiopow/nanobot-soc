#!/usr/bin/env python3
"""
Test script per verificare l'hook automatico di auto-investigation.
Esegue il test all'interno del container nanobot-bot per evitare problemi
di interpreter shutdown con thread in background.

Uso: docker exec -i nanobot-bot python3 /opt/nanobot/tests/test_auto_investigate.py
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, '/opt/nanobot')

print("=" * 60)
print("🧪 TEST AUTO-INVESTIGATE HOOK AUTOMATICO")
print("=" * 60)

# Step 1: Attiva auto-investigation
print("\n[1/5] Attivazione auto-investigation...")
from nanobot import handle_command
result = handle_command('/auto_investigate on')
print(result)

# Step 2: Verifica stato
print("\n[2/5] Verifica stato...")
result = handle_command('/auto_investigate status')
print(result)

# Step 3: Invia alert simulato
print("\n[3/5] Invio alert simulato con IP 1.1.1.1 (severity HIGH)...")
from modules.telegram_alert import send_alert

test_alert = """
🚨 <b>ALERT SICUREZZA - HIGH SEVERITY</b>

<b>Target IP:</b> <code>1.1.1.1</code>
<b>Severity:</b> HIGH
<b>Source:</b> Suricata IDS
<b>Signature:</b> ET POLICY Suspicious DNS Query
<b>Timestamp:</b> 2026-08-09 05:35:00

<b>Dettagli:</b>
Rilevata query DNS sospetta verso dominio noto per attività malevole.
Si consiglia investigazione immediata.
"""

success = send_alert(test_alert, silent=True)
print(f"✅ Alert inviato a Telegram: {success}")

# Step 4: Attendi che il trigger processi
print("\n[4/5] Attesa elaborazione trigger (60 secondi)...")
for i in range(12):
    time.sleep(5)
    print(f"   ⏳ {(i+1)*5}/60s")

# Step 5: Verifica report generato
print("\n[5/5] Verifica report generato...")
reports_dir = Path("/opt/nanobot/data/investigations")
if reports_dir.exists():
    reports = sorted(reports_dir.glob("investigation_1.1.1.1_*.txt"), 
                    key=lambda p: p.stat().st_mtime, reverse=True)
    if reports:
        latest = reports[0]
        print(f"✅ Report trovato: {latest.name}")
        print(f"   Dimensione: {latest.stat().st_size} bytes")
        print(f"   Creato: {time.ctime(latest.stat().st_mtime)}")
        print("\n--- Prime 20 righe del report ---")
        with open(latest, 'r') as f:
            lines = f.readlines()[:20]
            print(''.join(lines))
        print("\n✅ TEST COMPLETATO CON SUCCESSO!")
    else:
        print("❌ Nessun report trovato per 1.1.1.1")
else:
    print("❌ Directory report non trovata")

print("\n" + "=" * 60)

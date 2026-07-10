#!/usr/bin/env python3

import sys
import os

BASE_DIR = "/opt/nanobot"
sys.path.insert(0, BASE_DIR)

print("🔧 PYTHONPATH aggiunto:", BASE_DIR)

try:
    from modules.incident_engine import parse_persona_for_ip
    print("✅ Import incident_engine OK")
except Exception as e:
    print("❌ Errore import incident_engine:", e)
    sys.exit(1)

ip = "192.168.1.54"

print(f"\n🔍 TEST: parse_persona_for_ip('{ip}')")
print("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")

try:
    data = parse_persona_for_ip(ip)
    print("📦 Tipo:", type(data))
    print("📦 Contenuto grezzo:", data)
    print("📦 Lunghezza:", len(data) if hasattr(data, "__len__") else "N/A")
except Exception as e:
    print("❌ Eccezione durante parse_persona_for_ip():")
    raise

print("\n🔍 TEST: analisi struttura")
print("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")

if isinstance(data, dict):
    print("📉 dns_ratio:", data.get("dns_ratio"))
    print("🧬 persona_status:", data.get("persona_status"))
    print("🔍 persona_reasons:", data.get("persona_reasons"))
elif isinstance(data, list):
    print("⚠️ ATTENZIONE: parse_persona_for_ip() ha restituito una LISTA, non un dizionario.")
    print("📦 Lista:", data)
else:
    print("⚠️ Tipo inatteso:", type(data))

print("\n✅ Test completato.")

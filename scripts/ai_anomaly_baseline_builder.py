#!/usr/bin/env python3
"""
Ricostruisce baseline ogni ora (cron)
"""
import sys
sys.path.insert(0, '/opt/nanobot')
from modules.ai_anomaly_engine import build_baseline

print("[AI-ANOMALY] Ricostruzione baseline...")
result = build_baseline()
if result:
    print(f"✅ Baseline costruita su {result['hours_analyzed']} ore")
    print(f"   Feature: {result['feature_names']}")
    print(f"   Mean: {[round(m, 1) for m in result['mean']]}")
else:
    print("❌ Errore costruzione baseline")

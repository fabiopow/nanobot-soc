#!/usr/bin/env python3
"""
AI Anomaly Runner - eseguito ogni 15 min da cron
Calcola anomaly score e invia alert se soglia superata.
Usa anomaly_notifier.cooldown per evitare spam.
"""
import sys
sys.path.insert(0, '/opt/nanobot')

import json
from modules.ai_anomaly_engine import compute_anomaly_score, get_anomaly_level
from modules.anomaly_notifier import is_in_cooldown

ALERT_THRESHOLD = 60  # Score >= 60 = alert AI-ANOMALY

def run():
    print("[AI-ANOMALY] Calcolo score...")
    result = compute_anomaly_score()
    score = result['score']
    level = get_anomaly_level(score)
    
    print(f"[AI-ANOMALY] Score finale: {score} ({level})")
    print(f"  📊 Base score: {result.get('base_score', score)}")
    print(f"  🕐 Context ({result.get('context', {}).get('description', 'N/A')}): peso {result.get('context', {}).get('weight', 1.0)}")
    print(f"     → Contextual score: {result.get('contextual_score', score)}")
    print(f"  🎓 Adaptive: -{result.get('adaptive', {}).get('reduction_pct', 0)}% (IP con feedback: {len(result.get('adaptive', {}).get('affected_ips', []))})")
    print(f"  🔧 Componenti ML: {result['components']}")
    print(f"  📈 Features: {result['current_features']}")
    
    # Salva storico per dashboard
    try:
        import os
        history_path = '/opt/nanobot/data/ai_anomaly_history.json'
        history = []
        if os.path.exists(history_path):
            with open(history_path, 'r') as fh:
                history = json.load(fh)
        # FASE 38 - Salva anche context e adaptive per dashboard
        history.append({
            'timestamp': result['computed_at'],
            'score': score,
            'level': level,
            'components': result['components'],
            'features': result['current_features'],
            # FASE 38 STEP 1 - Context
            'context': result.get('context', {}),
            'base_score': result.get('base_score', score),
            'contextual_score': result.get('contextual_score', score),
            # FASE 38 STEP 2 - Adaptive
            'adaptive': result.get('adaptive', {}),
            'adaptive_reduction_pct': result.get('adaptive', {}).get('reduction_pct', 0)
        })
        # Mantieni ultimi 1000 record
        history = history[-1000:]
        with open(history_path, 'w') as fh:
            json.dump(history, fh)
    except Exception as e:
        print(f"[AI-ANOMALY] Errore storico: {e}")
    
    if score >= ALERT_THRESHOLD and not is_in_cooldown("ai_anomaly", cooldown_mins=60):
        # Invia alert (riusa telegram_alert esistente)
        try:
            from modules.telegram_alert import send_alert
            
            msg = f"🧠 [AI-ANOMALY] Anomaly Score: *{score}* ({level})\n\n"
            msg += "📊 *Componenti ML:*\n"
            for k, v in result['components'].items():
                msg += f"└ {k}: {v}\n"
            
            msg += "\n📈 *Feature correnti:*\n"
            for k, v in result['current_features'].items():
                baseline = result['baseline_mean'].get(k, 0)
                diff = v - baseline
                sign = '+' if diff > 0 else ''
                msg += f"└ {k}: {v} (baseline: {baseline}, {sign}{diff:.1f})\n"
            
            msg += "\n🔗 Dashboard: https://nanobot/anomaly"
            
            # FASE 38 - Aggiungo bottoni inline per feedback FP
            import time
            fp_id = f"fp_anomaly|{int(time.time())}|{score}|{level}"
            keyboard = {
                "inline_keyboard": [[
                    {"text": "👎 False Positive", "callback_data": fp_id},
                    {"text": "🔍 Investigate", "callback_data": "investigate_anomaly|all"}
                ]]
            }
            send_alert(msg, silent=False, reply_markup=keyboard)
            print(f"[AI-ANOMALY] ✅ Alert Telegram inviato")
        except Exception as e:
            print(f"[AI-ANOMALY] ❌ Errore alert: {e}")
    else:
        print(f"[AI-ANOMALY] ℹ️  Sotto soglia o in cooldown")

if __name__ == "__main__":
    run()

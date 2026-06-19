# modules/ipinfo_risk_engine.py
from typing import Dict, Any, List
from collections import Counter
import json
import os

# Importiamo la funzione dal nuovo modulo neutro per evitare Circular Imports
from modules.assets import get_asset_role

try:
    from modules.suri_classifier import classify_signature
except ImportError:
    def classify_signature(sig): return "noise"

def compute_risk_from_events(ip: str, events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """v6.1 - Campaign Aware & Asset Driven Scoring (Fixed Imports)"""
    safe_res = {
        "ip": ip, "score": 0, "level": "NESSUNO",
        "reasons": [], "mitre": {}, "classes": {}, "profile": "N/D"
    }

    try:
        if not events or not isinstance(events, list):
            return safe_res

        base_score = 0
        reasons = []
        class_counter = Counter()
        proto_counter = Counter()
        total_events = len(events)

        # 1. Analisi Granulare Eventi
        for e in events[:2000]:
            # Protezione NoneType sui protocolli
            app_p = (e.get('app_proto') or '').lower()
            proto = (e.get('proto') or 'OTHER').lower()
            current_proto = app_p if app_p else proto
            proto_counter[current_proto] += 1

            # Analisi Alert/Signature
            alert = e.get("alert")
            sig = "unknown"
            if isinstance(alert, dict):
                sig = alert.get("signature") or "unknown"
            elif isinstance(e, dict):
                sig = e.get("signature") or "unknown"

            cls = classify_signature(sig)
            class_counter[cls] += 1

            # Punteggi per Firme
            if cls == "suspicious":
                base_score += 5
            elif cls == "threat":
                base_score += 20
            elif cls == "critical":
                base_score += 50

        # 2. Network Ratio Analysis (Detection C2/Tunneling)
        if total_events > 20:
            dns_ratio = proto_counter.get('dns', 0) / total_events
            tls_ratio = proto_counter.get('tls', 0) / total_events

            if dns_ratio > 0.70:
                base_score += 30
                reasons.append(f"Anomalo DNS Ratio ({int(dns_ratio*100)}%) - Sospetto Tunneling")

            if tls_ratio > 0.90 and class_counter['critical'] == 0:
                base_score += 15
                reasons.append("High TLS Ratio - Possibile Beaconing Cifrato")

        # 3. LOGICA MULTIPLIER AGGIORNATA (v6.1)
        # Usiamo il ruolo dell'asset per definire il boost
        asset_role = get_asset_role(ip)
        
        # Se l'IP è un asset critico (ha un ruolo), raddoppiamo lo score
        multiplier = 2.0 if asset_role else 1.0
        final_score = min(int(base_score * multiplier), 100)

        if asset_role:
            reasons.append(f"🎯 Target Critico: {asset_role} (Boost x2.0)")

        # 4. Determinazione Livello
        if final_score >= 80:
            level = "🔴 CRITICO"
        elif final_score >= 50:
            level = "🟠 ALTO"
        elif final_score >= 20:
            level = "🟡 MEDIO"
        else:
            level = "🟢 BASSO"

        return {
            "ip": ip,
            "score": final_score,
            "risk_score": final_score,
            "risk_label": level,
            "level": level,
            "reasons": reasons,
            "classes": dict(class_counter),
            "ratios": {
                "dns": round(proto_counter.get('dns', 0)/total_events, 2) if total_events > 0 else 0,
                "tls": round(proto_counter.get('tls', 0)/total_events, 2) if total_events > 0 else 0
            }
        }

    except Exception:
        # Fallback sicuro in caso di errore imprevisto
        return safe_res

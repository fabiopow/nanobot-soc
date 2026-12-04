# modules/persona_fullstack.py
# Persona FullStack View — Unified Behavioral Intelligence

from modules.persona_engine import load_persona_cache
from modules.persona_evolution import load_persona_history
from modules.persona_engine_delta import load_delta
from modules.persona_drift_engine import get_latest_drift
from modules.persona_stability import get_latest_stability
from modules.persona_risk_projection import get_latest_risk

def run(ip):
    profile = load_persona_cache(ip)
    if not profile:
        return f"[FULLSTACK] Nessun profilo disponibile per {ip}"

    # Evolution timeline (solo ultimo record)
    try:
        history = load_persona_history(ip, max_days=1)
        last_evo = history[-1] if history else None
    except:
        last_evo = None

    # Delta Engine
    try:
        delta_data = load_delta()
        delta_entries = delta_data.get(ip, [])
        last_delta = delta_entries[-1] if delta_entries else None
    except:
        last_delta = None

    # Drift Engine
    drift = get_latest_drift(ip)

    # Stability Index
    stability = get_latest_stability(ip)

    # Risk Projection
    risk = get_latest_risk(ip)

    out = []
    out.append("=== PERSONA FULLSTACK VIEW ===")
    out.append(f"IP: {ip}")
    out.append("")

    # Persona Engine
    out.append("🟢 PERSONA STATUS")
    out.append(f"- Status: {profile.get('persona_status')}")
    out.append(f"- DNS Ratio: {profile.get('dns_ratio')}")
    out.append(f"- Score: {profile.get('score')}")
    out.append("")

    # Evolution Engine
    out.append("🟡 EVOLUTION ENGINE (ultimo shift)")
    if last_evo:
        out.append(f"- Timestamp: {last_evo.get('timestamp')}")
        out.append(f"- Persona: {last_evo.get('persona_status')}")
        out.append(f"- DNS Ratio: {last_evo.get('dns_ratio')}")
    else:
        out.append("- Nessun shift registrato")
    out.append("")

    # Delta Engine
    out.append("🔵 DELTA ENGINE (micro-variazioni)")
    if last_delta:
        out.append(f"- Timestamp: {last_delta.get('ts')}")
        out.append(f"- DNS Ratio Δ: {last_delta['delta'].get('dns_ratio_delta')}")
        out.append(f"- JA3 Changed: {last_delta['delta'].get('ja3_changed')}")
        out.append(f"- Tags Added: {last_delta['delta'].get('tags_added')}")
    else:
        out.append("- Nessun delta registrato")
    out.append("")

    # Drift Engine
    out.append("🟣 DRIFT ENGINE (trend 24h)")
    if drift:
        out.append(f"- Direction: {drift.get('direction')}")
        out.append(f"- Avg Δ: {drift.get('avg_dns_ratio_delta')}")
        out.append(f"- Instability: {drift.get('instability_score')}")
    else:
        out.append("- Nessun drift registrato")
    out.append("")

    # Stability Index
    out.append("🟤 STABILITY INDEX")
    if stability:
        out.append(f"- PSI: {stability.get('psi')}")
        out.append(f"- Stability: {stability.get('stability')}")
    else:
        out.append("- Nessun PSI registrato")
    out.append("")

    # Risk Projection
    out.append("🔴 RISK PROJECTION")
    if risk:
        out.append(f"- Risk Score: {risk.get('risk_score')}")
        out.append(f"- Risk Level: {risk.get('risk_level')}")
    else:
        out.append("- Nessun rischio calcolato")
    out.append("")

    return "\n".join(out)

# ---------------------------------------------------------
# CAMPAIGN GRAPH OSINT ENRICHMENT MODULE
# ---------------------------------------------------------

from modules.osint import osint_lookup
from modules.osint_normalizer import normalize_osint


def osint_enrich_ip(ip: str) -> tuple[dict, dict]:
    """
    Restituisce (raw, norm) per un IP.
    Usa solo OSINT esterno (data vuoto).
    """
    try:
        raw = osint_lookup(ip, {})
        norm = normalize_osint(raw)
        return raw, norm
    except Exception:
        return {}, {}


def osint_badge(raw: dict, norm: dict) -> str:
    """
    Restituisce un badge OSINT leggibile.
    """
    if not isinstance(raw, dict):
        return "⚪"

    badge = raw.get("risk_badge", "⚪")
    risk = raw.get("risk", "N/A")
    return f"{badge} {risk}"


def osint_color(raw: dict, norm: dict) -> str:
    """
    Restituisce un colore per il nodo del grafo.
    """
    risk = raw.get("risk", "").lower() if isinstance(raw, dict) else ""

    if "critico" in risk or "critical" in risk:
        return "#8B0000"  # rosso scuro
    if "alto" in risk or "high" in risk:
        return "#FF0000"  # rosso
    if "moderato" in risk or "medium" in risk:
        return "#FFA500"  # arancione
    if "basso" in risk or "low" in risk:
        return "#00AA00"  # verde
    return "#888888"  # grigio neutro


def osint_label(ip: str, raw: dict, norm: dict) -> str:
    """
    Restituisce una label compatta per il nodo.
    """
    badge = osint_badge(raw, norm)
    infra = raw.get("infra", "UNKNOWN")
    return f"{ip}\n{badge}\n{infra}"


def osint_context(ip: str, raw: dict, norm: dict) -> str:
    """
    Restituisce un mini-profilo OSINT per tooltip o dettagli nodo.
    """
    lines = []
    lines.append(f"IP: {ip}")

    badge = osint_badge(raw, norm)
    lines.append(f"Profilo: {badge}")

    infra = raw.get("infra", "UNKNOWN")
    lines.append(f"Infrastruttura: {infra}")

    patterns = raw.get("patterns", [])
    if patterns:
        lines.append("Pattern:")
        for p in patterns:
            lines.append(f"- {p}")

    conf = raw.get("confidence", "N/A")
    lines.append(f"Confidenza: {conf}")

    return "\n".join(lines)
# ---------------------------------------------------------
# INTERNAL HOST BEHAVIOR PROFILING
# ---------------------------------------------------------

def internal_behavior_profile(ip: str, events_for_ip: list) -> dict:
    """
    Analisi comportamentale per host interni.
    Ritorna un profilo con:
    - type: IoT / Windows / Linux / Mobile / Router / Unknown
    - anomalies: lista di anomalie rilevate
    - risk: low / medium / high
    """

    ports = []
    protos = []
    dests = []

    for ev in events_for_ip:
        if ev.get("dest_port"):
            ports.append(ev["dest_port"])
        if ev.get("proto"):
            protos.append(ev["proto"])
        if ev.get("dest_ip"):
            dests.append(ev["dest_ip"])

    profile = {
        "type": "Unknown",
        "anomalies": [],
        "risk": "low",
    }

    # ------------------------------
    # Heuristics per tipo di host
    # ------------------------------

    # IoT-like: QUIC, DNS, porte alte, traffico costante verso CDN
    if protos.count("UDP") > 50 and any("104." in d or "172." in d for d in dests):
        profile["type"] = "IoT-like"

    # Windows-like: 135/445/3389 + DNS + HTTP
    if any(p in (135, 445, 3389) for p in ports):
        profile["type"] = "Windows-like"

    # Linux-like: SSH + DNS + HTTP
    if 22 in ports:
        profile["type"] = "Linux-like"

    # Mobile-like: QUIC-heavy + Google/Akamai
    if protos.count("UDP") > 100 and any("142.251" in d or "23.222" in d for d in dests):
        profile["type"] = "Mobile-like"

    # Router/Gateway: multicast + broadcast + DNS
    if any(d.startswith("224.") for d in dests) or any(d.startswith("239.") for d in dests):
        profile["type"] = "Router-like"

    # ------------------------------
    # Anomalie comportamentali
    # ------------------------------

    if protos.count("UDP") > 200:
        profile["anomalies"].append("UDP-heavy")

    if protos.count("TCP") > 200:
        profile["anomalies"].append("TCP-heavy")

    if len(set(dests)) > 50:
        profile["anomalies"].append("High fan-out")

    if any("8.8.8." in d or "8.8.4." in d for d in dests):
        profile["anomalies"].append("Public DNS-heavy")

    if any("104." in d or "172." in d for d in dests):
        profile["anomalies"].append("CDN-heavy")

    # ------------------------------
    # Risk scoring interno
    # ------------------------------

    if "High fan-out" in profile["anomalies"] or "UDP-heavy" in profile["anomalies"]:
        profile["risk"] = "medium"

    if "CDN-heavy" in profile["anomalies"] and "Public DNS-heavy" in profile["anomalies"]:
        profile["risk"] = "high"

    return profile


def internal_osint_color(profile: dict) -> str:
    risk = profile.get("risk", "low")
    if risk == "high":
        return "🟥"
    if risk == "medium":
        return "🟧"
    return "🟩"


def internal_osint_badge(profile: dict) -> str:
    risk = profile.get("risk", "low")
    if risk == "high":
        return "Internal‑Suspicious"
    if risk == "medium":
        return "Internal‑Anomalous"
    return "Internal‑Benign"
# ---------------------------------------------------------
# OSINT → MITRE CORRELATION ENGINE
# ---------------------------------------------------------

def correlate_osint_mitre(ip: str, raw: dict, norm: dict, profile: dict, events_for_ip: list) -> list:
    """
    Ritorna una lista di tecniche MITRE aggiuntive basate su OSINT e comportamento.
    """
    mitre = []

    # DNS-heavy → T1071.004
    if raw.get("patterns") and any("DNS" in p for p in raw["patterns"]):
        mitre.append("T1071.004 – Application Layer Protocol: DNS")

    # QUIC-heavy → T1095
    if raw.get("patterns") and any("QUIC" in p for p in raw["patterns"]):
        mitre.append("T1095 – Non-Application Layer Protocol")

    # SSH exposure → T1021.004
    if any(ev.get("dest_port") == 22 for ev in events_for_ip):
        mitre.append("T1021.004 – Remote Services: SSH")

    # IoT-like + DNS-heavy → T1046
    if profile and profile.get("type") == "IoT-like" and "Public DNS-heavy" in profile.get("anomalies", []):
        mitre.append("T1046 – Network Service Discovery")

    return mitre

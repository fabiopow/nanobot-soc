# ---------------------------------------------------------
# OSINT NORMALIZER (ENTERPRISE+)
# ---------------------------------------------------------

def normalize_osint(osint_raw: dict) -> dict:
    """
    Converte l’output avanzato di osint_lookup() in un formato
    compatibile con OSINT Context e con altri comandi.
    """

    if not isinstance(osint_raw, dict):
        return {}

    # --- Estrazione sicura ---
    patterns = osint_raw.get("patterns", [])
    risk = osint_raw.get("risk", "N/A")
    behavior = osint_raw.get("behavior_profile", "")
    noise = osint_raw.get("noise", "")
    infra = osint_raw.get("infra", "")
    profile_summary = osint_raw.get("profile_summary", "")
    soc_implications = osint_raw.get("soc_implications", "")
    fingerprint = osint_raw.get("fingerprint", "")
    confidence_txt = osint_raw.get("confidence", "Bassa")

    # --- Confidence numerico ---
    conf_map = {
        "Bassa": 30,
        "Media": 60,
        "Alta": 90
    }
    confidence_num = conf_map.get(confidence_txt, 50)

    # --- Risk factors (estratti dai patterns) ---
    risk_factors = []
    for p in patterns:
        if "scan" in p.lower():
            risk_factors.append("Scanning")
        if "exploit" in p.lower():
            risk_factors.append("Exploit")
        if "malware" in p.lower():
            risk_factors.append("Malware")
        if "dns" in p.lower():
            risk_factors.append("DNS-heavy")
        if "rdp" in p.lower():
            risk_factors.append("RDP exposure")
        if "ssh" in p.lower():
            risk_factors.append("SSH exposure")

    if not risk_factors:
        risk_factors = ["Profilo neutro"]

    # --- Blacklists (placeholder, pronto per integrazione futura) ---
    blacklists = []
    if "abuse" in osint_raw:
        if "Nessun dato" not in osint_raw["abuse"]:
            blacklists.append("AbuseIPDB")

    # --- Global activity (placeholder intelligente) ---
    global_activity = f"Pattern OSINT rilevati: {len(patterns)} indicatori"

    # --- Notes (riassunto OSINT premium) ---
    notes = f"{profile_summary} {soc_implications}".strip()

    # --- Output normalizzato ---
    return {
        "global_activity": global_activity,
        "blacklists": blacklists,
        "risk_factors": risk_factors,
        "behavior": behavior,
        "notes": notes,
        "confidence": confidence_num,
        "infra": infra,
        "noise": noise,
        "fingerprint": fingerprint,
    }

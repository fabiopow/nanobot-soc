import json
import os
import re

# ---------------------------------------------------------
# PERCORSO FILE MITRE
# ---------------------------------------------------------
MITRE_PATH = "/opt/nanobot/modules/mitre_mapping.json"

# Cache globale
_MITRE_CACHE = None


# ---------------------------------------------------------
# CARICAMENTO MAPPING MITRE
# ---------------------------------------------------------
def _load_mitre():
    global _MITRE_CACHE
    if _MITRE_CACHE is not None:
        return _MITRE_CACHE

    if not os.path.exists(MITRE_PATH):
        _MITRE_CACHE = {}
        return _MITRE_CACHE

    try:
        with open(MITRE_PATH, "r", encoding="utf-8") as f:
            _MITRE_CACHE = json.load(f)
    except Exception:
        _MITRE_CACHE = {}

    return _MITRE_CACHE


# ---------------------------------------------------------
# NORMALIZZAZIONE SIGNATURE
# ---------------------------------------------------------
def _normalize(sig: str) -> str:
    if not sig:
        return ""
    s = sig.lower()
    s = re.sub(r"[^a-z0-9 ]", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


# ---------------------------------------------------------
# MATCHING MITRE (esatto + normalizzato + fuzzy)
# ---------------------------------------------------------
def _match_mitre(signature: str):
    mapping = _load_mitre()
    if not mapping:
        return None

    sig_norm = _normalize(signature)

    # 1) MATCH ESATTO
    if signature in mapping:
        return mapping[signature]

    # 2) MATCH NORMALIZZATO
    for key, entry in mapping.items():
        if _normalize(key) == sig_norm:
            return entry

    # 3) MATCH FUZZY (keyword match)
    for key, entry in mapping.items():
        key_norm = _normalize(key)
        if sig_norm in key_norm or key_norm in sig_norm:
            return entry

    return None


# ---------------------------------------------------------
# API 1 — map_mitre (compatibile con vecchi moduli)
# ---------------------------------------------------------
def map_mitre(signature):
    """
    Restituisce SEMPRE una stringa valida.
    Mai None.
    """
    entry = _match_mitre(signature)

    # Nessun match → ritorna stringa sicura
    if not entry or not isinstance(entry, dict):
        return "N/A"

    # Blindiamo eventuali None nel mapping
    tech = entry.get("technique") or "UNKNOWN"
    name = entry.get("name") or "UNKNOWN"

    # Normalizzazione finale
    if tech is None:
        tech = "UNKNOWN"
    if name is None:
        name = "UNKNOWN"

    return f"{tech} – {name}"


# ---------------------------------------------------------
# API 2 — map_signature_to_mitre (SOC‑grade)
# ---------------------------------------------------------
def map_signature_to_mitre(signature):
    """
    Ritorna (tactic, technique) per timelinew, cluster, campaign, ecc.
    Mai None.
    """
    entry = _match_mitre(signature)

    if not entry or not isinstance(entry, dict):
        return ("UNKNOWN", "UNKNOWN")

    tactic = entry.get("tactic") or "UNKNOWN"
    technique = entry.get("technique") or "UNKNOWN"

    if tactic is None:
        tactic = "UNKNOWN"
    if technique is None:
        technique = "UNKNOWN"

    return (tactic, technique)

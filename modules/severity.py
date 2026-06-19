# modules/severity.py

def _level_to_emoji(level: str) -> str:
    if level == "high":
        return "🔴"
    if level == "medium":
        return "🟠"
    return "🟢"


def calculate_suricata_severity(suri_alerts):
    """
    Valuta la severità in base agli alert Suricata.
    """
    if not suri_alerts:
        return "low", f"{_level_to_emoji('low')} Low — nessun alert Suricata rilevato."

    # Heuristica semplice: più alert = più severità
    count = len(suri_alerts)

    if count >= 10:
        level = "high"
    elif count >= 3:
        level = "medium"
    else:
        level = "low"

    return level, f"{_level_to_emoji(level)} {level.capitalize()} — {count} alert Suricata rilevati."


def calculate_mitre_severity(mitre):
    """
    Valuta la severità in base alle tecniche MITRE rilevate.
    """
    if not mitre:
        return "low", f"{_level_to_emoji('low')} Low — nessuna tecnica MITRE rilevante."

    high_tactics = {"T1041", "T1105", "T1003", "T1059"}
    medium_tactics = {"T1071.001", "T1027"}

    tids = {t[0] for t in mitre}

    if tids & high_tactics:
        level = "high"
    elif tids & medium_tactics:
        level = "medium"
    else:
        level = "low"

    return level, f"{_level_to_emoji(level)} {level.capitalize()} — tecniche MITRE rilevate: {', '.join(sorted(tids))}."


def calculate_file_severity(extracted_files, file_infos=None):
    """
    Valuta la severità in base ai file estratti.
    file_infos: opzionale, lista di dict come quelli di analyze_file().
    """
    if not extracted_files:
        return "low", f"{_level_to_emoji('low')} Low — nessun file estratto dal traffico."

    # Se non abbiamo info dettagliate, assumiamo medium per presenza file
    if not file_infos:
        return "medium", f"{_level_to_emoji('medium')} Medium — {len(extracted_files)} file estratti dal traffico."

    level = "low"
    for info in file_infos:
        entropy = info.get("entropy", 0.0)
        mime = info.get("mime", "unknown")

        if entropy > 7.5 and mime == "application/octet-stream":
            level = "high"
            break
        elif entropy > 6 and level != "high":
            level = "medium"

    if level == "high":
        desc = "file ad alta entropia e potenzialmente sospetti."
    elif level == "medium":
        desc = "file con caratteristiche potenzialmente anomale."
    else:
        desc = "file senza indicatori fortemente sospetti."

    return level, f"{_level_to_emoji(level)} {level.capitalize()} — {desc}"


def calculate_tls_severity(ja3, ja3s):
    """
    Valuta la severità in base alla presenza di fingerprint TLS.
    (non facciamo lookup di JA3 noti, solo intensità.)
    """
    count_ja3 = len(ja3) if ja3 else 0
    count_ja3s = len(ja3s) if ja3s else 0
    total = count_ja3 + count_ja3s

    if total == 0:
        level = "low"
        desc = "nessun fingerprint TLS rilevato."
    elif total <= 3:
        level = "medium"
        desc = f"{total} fingerprint TLS rilevati."
    else:
        level = "high"
        desc = f"{total} fingerprint TLS multipli, possibile varietà di client/server."

    return level, f"{_level_to_emoji(level)} {level.capitalize()} — {desc}"


def calculate_timeline_severity(timeline):
    """
    Valuta la severità in base alla densità della timeline.
    """
    if not timeline:
        level = "low"
        desc = "timeline vuota o poco significativa."
    else:
        count = len(timeline)
        if count > 500:
            level = "high"
            desc = f"timeline molto densa ({count} eventi), possibile attività intensa o anomala."
        elif count > 100:
            level = "medium"
            desc = f"timeline moderatamente densa ({count} eventi)."
        else:
            level = "low"
            desc = f"timeline con {count} eventi, traffico contenuto."

    return level, f"{_level_to_emoji(level)} {level.capitalize()} — {desc}"


def calculate_overall_severity(levels: dict):
    """
    Calcola una severità complessiva a partire dai singoli domini.
    levels: dict come {"suricata": "low", "mitre": "medium", ...}
    """
    order = {"low": 0, "medium": 1, "high": 2}
    max_level = "low"

    for v in levels.values():
        if order.get(v, 0) > order[max_level]:
            max_level = v

    return max_level, f"{_level_to_emoji(max_level)} {max_level.capitalize()}"

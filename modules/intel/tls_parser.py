# /opt/nanobot/modules/intel/tls_parser.py

"""
TLS PARSER v3.0 (Roadmap v14)
-----------------------------
Obiettivi:
1. Estrarre JA3 e JA3S dai log Suricata (eve.json / ES)
2. Calcolare JA3S se non presente
3. Normalizzare i dati TLS per il Fusion Engine
4. Zero-Crash: nessun log TLS deve bloccare il bot
"""

import hashlib
import json

def _safe_get(d, *keys):
    """ Accesso sicuro a dizionari annidati """
    for k in keys:
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def extract_tls_from_event(event):
    """
    Estrae JA3, JA3S, certificati e metadati TLS da un singolo evento Suricata.
    Ritorna un dict normalizzato.
    """

    if not isinstance(event, dict):
        return {}

    tls = {}

    # -----------------------------
    # 1. JA3 (client)
    # -----------------------------
    ja3 = _safe_get(event, "tls", "ja3")
    if isinstance(ja3, dict):
        ja3 = ja3.get("hash")
    tls["ja3"] = ja3

    # -----------------------------
    # 2. JA3S (server)
    # -----------------------------
    ja3s = _safe_get(event, "tls", "ja3s")
    if isinstance(ja3s, dict):
        ja3s = ja3s.get("hash")

    # Se Suricata NON lo fornisce → tentiamo di calcolarlo
    if not ja3s:
        ja3s = calculate_ja3s(event)

    tls["ja3s"] = ja3s

    # -----------------------------
    # 3. Certificati TLS
    # -----------------------------
    tls["cert_issuer"] = _safe_get(event, "tls", "issuerdn")
    tls["cert_subject"] = _safe_get(event, "tls", "subject")
    tls["cert_validity"] = _safe_get(event, "tls", "notafter")

    # -----------------------------
    # 4. Flow ID
    # -----------------------------
    tls["flow_id"] = event.get("flow_id")

    # -----------------------------
    # 5. Fingerprint Status (placeholder)
    #    → verrà popolato dal modulo intel_ja3.py
    # -----------------------------
    tls["status"] = "unknown"

    return tls


def calculate_ja3s(event):
    """
    Calcolo JA3S manuale se Suricata non lo fornisce.
    JA3S = hash(MD5) della stringa:
        TLSVersion,
        Cipher,
        Extensions,
        EllipticCurves,
        ECPointFormats
    """

    try:
        tls = event.get("tls", {})
        if not tls:
            return None

        version = tls.get("version")
        cipher = tls.get("cipher")
        ext = tls.get("extensions", [])
        curves = tls.get("elliptic_curves", [])
        ec_fmt = tls.get("ec_point_formats", [])

        # Se mancano i campi → impossibile calcolare JA3S
        if not version or not cipher:
            return None

        # Normalizzazione
        ext_str = "-".join(str(e) for e in ext) if ext else ""
        curves_str = "-".join(str(c) for c in curves) if curves else ""
        ec_fmt_str = "-".join(str(f) for f in ec_fmt) if ec_fmt else ""

        ja3s_string = f"{version},{cipher},{ext_str},{curves_str},{ec_fmt_str}"

        # MD5 → JA3S hash
        return hashlib.md5(ja3s_string.encode()).hexdigest()

    except Exception:
        return None


def parse_tls_events(suricata_events):
    """
    Prende una lista di eventi Suricata e restituisce
    una lista di dict TLS normalizzati.
    """

    tls_list = []

    if not suricata_events:
        return tls_list

    for ev in suricata_events:
        try:
            if "tls" not in ev:
                continue

            tls_data = extract_tls_from_event(ev)

            # Se non c'è JA3 e non c'è JA3S → inutile
            if not tls_data.get("ja3") and not tls_data.get("ja3s"):
                continue

            tls_list.append(tls_data)

        except Exception:
            continue

    return tls_list

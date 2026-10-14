import glob
import json
import gzip
import os
from collections import Counter, defaultdict

# ---------------------------------------------------------
# CACHE RAM — VERSIONE LIGHT (–90% RAM)
# ---------------------------------------------------------

CACHE = {
    "events": [],
    "stats": {},
    "top_ip": [],
    "top_asn": [],
    "top_country": [],
    "top_signature": [],
    "campaigns": [],
    "ip_index": {},
    "loaded": False
}

def load_all_events():
    """
    Carica TUTTI gli eventi Suricata da eve.json* (anche .gz)
    MA LI CONVERTE SUBITO IN FORMATO LIGHT.
    """
    events = []
    eve_files = sorted(glob.glob("/var/log/suricata/eve.json*"))

    for path in eve_files:
        try:
            if path.endswith(".gz"):
                opener = lambda p: gzip.open(p, "rt", encoding="utf-8", errors="ignore")
            else:
                opener = lambda p: open(p, "r", encoding="utf-8", errors="ignore")

            with opener(path) as f:
                for line in f:
                    try:
                        ev = json.loads(line)

                        # Convertiamo SUBITO in formato leggero
                        events.append({
                            "timestamp": ev.get("timestamp"),
                            "event_type": ev.get("event_type"),
                            "src_ip": ev.get("src_ip"),
                            "dest_ip": ev.get("dest_ip"),
                            "dest_port": ev.get("dest_port"),
                            "alert": ev.get("alert", {}),
                            "signature": ev.get("alert", {}).get("signature"),
                            "category": ev.get("alert", {}).get("category"),
                        })

                    except:
                        continue
        except:
            continue

    return events

def build_cache():
    """
    Costruisce la cache RAM in formato LIGHT.
    """
    from modules.intelligence import get_stats, top_ip, top_asn, top_country, top_signature
    from modules.threat_hunting import detect_campaigns
    from modules.suri_classifier import classify_signature

    # ---------------------------------------------------------
    # CARICA EVENTI IN FORMATO LIGHT
    # ---------------------------------------------------------
    events = load_all_events()
    CACHE["events"] = events

    # ---------------------------------------------------------
    # STATISTICHE GLOBALI
    # ---------------------------------------------------------
    CACHE["stats"] = get_stats(events)
    CACHE["top_ip"] = top_ip(events)
    CACHE["top_asn"] = top_asn(events)
    CACHE["top_country"] = top_country(events)
    CACHE["top_signature"] = top_signature(events)

    # ---------------------------------------------------------
    # CAMPAGNE (PRE-CALCOLATE)
    # ---------------------------------------------------------
    CACHE["campaigns"] = detect_campaigns(events)

    # ---------------------------------------------------------
    # PRE-AGGREGAZIONE PER IP (lookup istantanea)
    # ---------------------------------------------------------
    ip_index = defaultdict(lambda: {
        "total": 0,
        "signatures": Counter(),
        "dest": Counter(),
        "ports": Counter(),
        "classes": Counter(),
    })

    for ev in events:
        src = ev.get("src_ip") or ev.get("dest_ip")
        if not src:
            continue

        entry = ip_index[src]
        entry["total"] += 1

        # Signature
        if ev.get("event_type") == "alert":
            sig = ev.get("signature") or "unknown"
            entry["signatures"][sig] += 1
            entry["classes"][classify_signature(sig)] += 1

        # Destinazioni
        dst = ev.get("dest_ip")
        if dst:
            entry["dest"][dst] += 1

        # Porte
        port = ev.get("dest_port")
        if port:
            entry["ports"][port] += 1

    CACHE["ip_index"] = ip_index

    # ---------------------------------------------------------
    # CACHE COMPLETAMENTE PRONTA
    # ---------------------------------------------------------
    CACHE["loaded"] = True
    return CACHE

# ---------------------------------------------------------
# FUNZIONE DI PULIZIA CACHE (PER /clear_cache)
# ---------------------------------------------------------
def clear_cache_data():
    """
    Pulisce completamente la cache LIGHT in RAM e resetta gli indicatori.
    Zero-crash: restituisce sempre un messaggio pulito.
    """
    try:
        # Svuota completamente la cache
        CACHE.clear()

        # Ricrea le chiavi fondamentali in stato "vuoto"
        CACHE["events"] = []
        CACHE["stats"] = {}
        CACHE["top_ip"] = []
        CACHE["top_asn"] = []
        CACHE["top_country"] = []
        CACHE["top_signature"] = []
        CACHE["campaigns"] = []
        CACHE["ip_index"] = {}
        CACHE["loaded"] = False

        # Pulizia eventuali file temporanei
        temp_files = [
            "/tmp/nanobot_cache.json",
            "/tmp/nanobot_ip_index.json"
        ]

        for f in temp_files:
            try:
                if os.path.exists(f):
                    os.remove(f)
            except:
                pass  # Non deve mai crashare

        return "🧹 Cache pulita correttamente."

    except Exception as e:
        return f"❌ Errore nella pulizia della cache: {e}"

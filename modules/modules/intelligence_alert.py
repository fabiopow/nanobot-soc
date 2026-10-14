import glob
import json
import gzip

# ---------------------------------------------------------
# INTELLIGENCE ALERT — Loader ultra-light SOLO per alerting
# ---------------------------------------------------------

def load_events_alert(since_ts=None, limit=5000):
    """
    Loader leggerissimo per il motore di alerting:
    - legge SOLO gli ultimi file eve.json*
    - carica SOLO gli ultimi N eventi
    - supporta filtro timestamp (since_ts)
    - NON usa la CACHE (troppo pesante)
    """

    MAX_FILES = 3  # ultimi 3 file eve.json
    events = []

    eve_files = sorted(glob.glob("/var/log/suricata/eve.json*"))[-MAX_FILES:]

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
                        ts = ev.get("timestamp")

                        # filtro timestamp
                        if since_ts and ts <= since_ts:
                            continue

                        event_type = ev.get("event_type") or ev.get("type")
                        if event_type == "suricata_alert":
                            event_type = "alert"
                        elif event_type == "suricata_flow":
                            event_type = "flow"
                        elif event_type == "suricata_parse_error":
                            continue

                        events.append({
                            "timestamp": ts,
                            "event_type": event_type,
                            "src_ip": ev.get("src_ip"),
                            "dest_ip": ev.get("dest_ip"),
                            "src_port": ev.get("src_port"),
                            "dest_port": ev.get("dest_port"),
                            "proto": ev.get("proto"),
                            "app_proto": ev.get("app_proto"),
                            "flow": ev.get("flow", {}),
                            "alert": ev.get("alert", {}),
                            "signature": ev.get("alert", {}).get("signature") or ev.get("signature"),
                            "category": ev.get("alert", {}).get("category") or ev.get("category"),
                            "asn": ev.get("asn"),
                            "geoip": ev.get("geoip"),
                        })

                        if len(events) >= limit:
                            return events

                    except:
                        continue

        except:
            continue

    return events


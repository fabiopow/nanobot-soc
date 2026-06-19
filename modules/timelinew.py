# modules/timelinew.py
# Timeline Wide — versione compatta per campaign_story

from modules.intelligence import load_events
from modules.timeline_ascii import build_timeline_ascii
from modules.timeline_correlate import build_timeline_correlate
from modules.mitre import map_signature_to_mitre


# ---------------------------------------------------------
# NORMALIZZAZIONE EVENTI
# ---------------------------------------------------------
def normalize_event(e):
    return {
        "timestamp": e.get("timestamp"),
        "src_ip": e.get("src_ip", "N/A"),
        "dest_ip": e.get("dest_ip", "N/A"),
        "signature": e.get("signature", "UNKNOWN"),
        "severity": e.get("severity", 0),
        "proto": e.get("proto", "N/A"),
    }


# ---------------------------------------------------------
# TIMELINE WIDE (compatto per campaign_story)
# ---------------------------------------------------------
def build_timeline_wide(ip: str) -> str:
    events = load_events()
    if not events:
        return "- Nessun evento disponibile."

    filtered = [
        e for e in events
        if e.get("src_ip") == ip or e.get("dest_ip") == ip
    ]

    if not filtered:
        return "- Nessun evento per questo IP."

    filtered.sort(key=lambda x: x.get("timestamp", ""))

    lines = []
    for ev in filtered[:20]:
        ts = ev.get("timestamp", "N/A")
        sig = ev.get("signature", "UNKNOWN")
        dst = ev.get("dest_ip", "N/A")
        src = ev.get("src_ip", "N/A")
        lines.append(f"- `{ts}` → **{sig}**  `{src}` → `{dst}`")

    return "\n".join(lines)


# ---------------------------------------------------------
# TIMELINE COMPACT
# ---------------------------------------------------------
def timeline_compact(events):
    cleaned = sorted(events, key=lambda e: str(e.get("timestamp")))[:50]
    lines = []
    for e in cleaned:
        lines.append(f"- `{e['timestamp']}` — *{e['signature']}* (sev {e['severity']})")
    return "\n".join(lines)


# ---------------------------------------------------------
# TIMELINE MITRE
# ---------------------------------------------------------
def timeline_mitre(events):
    cleaned = sorted(events, key=lambda e: str(e.get("timestamp")))[:100]
    lines = []
    for e in cleaned:
        tactic, technique = map_signature_to_mitre(e["signature"])
        lines.append(
            f"- `{e['timestamp']}` — *{e['signature']}* → `{tactic}` / `{technique}`"
        )
    return "\n".join(lines)


# ---------------------------------------------------------
# TIMELINE PIVOT
# ---------------------------------------------------------
def timeline_pivot(events, ip):
    pivots = {}
    for e in events:
        other = e["dest_ip"] if e["src_ip"] == ip else e["src_ip"]
        pivots.setdefault(other, 0)
        pivots[other] += 1

    lines = ["🔎 *Pivoting operativo*"]
    for k, v in sorted(pivots.items(), key=lambda x: x[1], reverse=True)[:10]:
        lines.append(f"- `{k}` → {v} eventi")
    return "\n".join(lines)

# ---------------------------------------------------------
# HANDLER PRINCIPALE
# ---------------------------------------------------------
def timelinew_handler(ip, mode, events):
    # Assicuriamoci che events non sia None
    if events is None:
        return "_Nessun evento disponibile per l'analisi._"

    events = [normalize_event(e) for e in events]
    filtered = [e for e in events if e["src_ip"] == ip or e["dest_ip"] == ip]

    if not filtered:
        return f"_Nessun evento Suricata trovato per `{ip}`._"

    mode = mode.lower()

    # --- NUOVO: Gestione Story Mode ---
    if mode == "story":
        try:
            from modules.story_mode import build_story
            # Passiamo i dati filtrati a build_story (adattando i parametri)
            story_res = build_story({}, filtered, [], [], None, None, filtered)
            
            if isinstance(story_res, list):
                return "\n".join(story_res)
            if story_res:
                return str(story_res)
            return "_La Story Mode non ha prodotto testo._"
        except Exception as e:
            return f"⚠️ *Errore Story Mode*: `{str(e)}`"
    # ----------------------------------

    if mode == "correlate":
        return build_timeline_correlate(ip)

    if mode == "pivot":
        return timeline_pivot(filtered, ip)

    if mode == "compact":
        return timeline_compact(filtered)

    if mode == "mitre":
        return timeline_mitre(filtered)

    # Fallback su timeline ASCII
    try:
        res = build_timeline_ascii(filtered, limit=200)
        return res if res is not None else "_Errore generazione timeline ASCII._"
    except Exception as e:
        return f"⚠️ *Errore Timeline*: `{str(e)}`"

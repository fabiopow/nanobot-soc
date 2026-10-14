from datetime import datetime
from collections import defaultdict, Counter

from modules.intelligence import load_events
from modules.suri_classifier import classify_signature

# MITRE MAP (stessa del modulo timeline)
MITRE_MAP = {
    "ET SCAN": ("TA0007", "T1046", "Network Service Scanning"),
    "Nmap": ("TA0007", "T1046", "Network Service Scanning"),
    "FTP Brute-Force": ("TA0006", "T1110", "Brute Force"),
    "Brute Force": ("TA0006", "T1110", "Brute Force"),
    "JA3 Hash": ("TA0005", "T1071", "Application Layer Protocol"),
    "Telegram API": ("TA0011", "T1102", "Web Service"),
    "TLS invalid record type": ("TA0005", "T1071", "Application Layer Protocol"),
    "DNS Query": ("TA0007", "T1046", "Discovery / DNS"),
    "Adware": ("TA0005", "T1204", "User Execution"),
}

BUCKETS = [
    ("F1", 0, 6),
    ("F2", 6, 12),
    ("F3", 12, 18),
    ("F4", 18, 24),
]

def _parse_timestamp(ts: str):
    if not ts:
        return None
    try:
        if "+" in ts and ts.endswith("0000"):
            ts = ts[:-5]
        return datetime.fromisoformat(ts)
    except Exception:
        return None

def _get_bucket(ts: str):
    dt = _parse_timestamp(ts)
    if not dt:
        return None
    h = dt.hour
    for name, start, end in BUCKETS:
        if start <= h < end:
            return name
    return None

def _init_profile():
    profile = {}
    for name, _, _ in BUCKETS:
        profile[name] = {
            "count": 0,
            "signatures": Counter(),
            "destinations": Counter(),
            "classes": Counter(),
        }
    return profile

def _build_profiles(events):
    profiles = defaultdict(_init_profile)

    for ev in events:
        ts = ev.get("timestamp")
        bucket = _get_bucket(ts)
        if not bucket:
            continue

        src = ev.get("src_ip")
        dst = ev.get("dest_ip")
        sig = ev.get("signature") or ""
        sig = str(sig)
        cls = classify_signature(sig) if sig else "noise"

        for ip in (src, dst):
            if not ip:
                continue
            p = profiles[ip][bucket]
            p["count"] += 1
            if sig:
                p["signatures"][sig] += 1
            if ip == src and dst:
                p["destinations"][dst] += 1
            if cls:
                p["classes"][cls] += 1

    return profiles

def _score_pair(target_prof, other_prof):
    score = 0
    buckets_in_common = set()

    for name, _, _ in BUCKETS:
        t = target_prof.get(name, {})
        o = other_prof.get(name, {})
        if not t or not o:
            continue

        if t.get("count", 0) > 0 and o.get("count", 0) > 0:
            score += 1
            buckets_in_common.add(name)

        t_sigs = set(t.get("signatures", {}))
        o_sigs = set(o.get("signatures", {}))
        score += len(t_sigs & o_sigs)

        t_dst = set(t.get("destinations", {}))
        o_dst = set(o.get("destinations", {}))
        score += len(t_dst & o_dst)

        t_cls = set(t.get("classes", {}))
        o_cls = set(o.get("classes", {}))
        score += len(t_cls & o_cls)

    return score, sorted(buckets_in_common)

def _build_debug_block(target_ip, target_prof, related, profiles):
    lines = []
    lines.append(f"🔍 *Debug temporale per `{target_ip}`*")

    for name, _, _ in BUCKETS:
        b = target_prof.get(name, {})
        if not b or b.get("count", 0) == 0:
            continue

        lines.append(f"\n🕒 Fascia {name}")
        lines.append(f"- Eventi: `{b['count']}`")

        top_sigs = b["signatures"].most_common(5)
        if top_sigs:
            lines.append("- Signature top:")
            for sig, cnt in top_sigs:
                sig_clean = str(sig).replace("`", "'")
                lines.append(f"  • `{sig_clean}` → `{cnt}`")

        top_dst = b["destinations"].most_common(5)
        if top_dst:
            lines.append("- Destinazioni top:")
            for d, cnt in top_dst:
                lines.append(f"  • `{d}` → `{cnt}`")

        top_cls = b["classes"].most_common(5)
        if top_cls:
            lines.append("- Classi top:")
            for c, cnt in top_cls:
                lines.append(f"  • `{c}` → `{cnt}`")

    if related:
        lines.append("\n📌 *IP correlati principali e fasce condivise*")
        for r in related[:10]:
            ip = r["ip"]
            buckets = r.get("buckets", [])
            lines.append(f"- `{ip}` → fasce comuni: `{','.join(buckets) if buckets else 'nessuna'}`")

    return "\n".join(lines)

def _build_graph(target_ip, related):
    if not related:
        return "🕸️ *Campaign Graph Temporale*\nNessuna correlazione temporale significativa trovata."

    lines = []
    lines.append("🕸️ *Campaign Graph Temporale*\n")
    lines.append(f"{target_ip}")

    for r in related[:15]:
        ip = r["ip"]
        buckets = r.get("buckets", [])
        if buckets:
            lines.append(f" ├─ {ip} ({','.join(buckets)})")
        else:
            lines.append(f" ├─ {ip}")

    return "\n".join(lines)

def _build_story(target_ip, target_prof, related):
    total_events = sum(target_prof[b]["count"] for b, _, _ in BUCKETS)
    active_buckets = [name for name, _, _ in BUCKETS if target_prof[name]["count"] > 0]

    lines = []
    lines.append("📖 *Story IR Temporale*\n")

    if total_events == 0:
        lines.append(f"L'IP `{target_ip}` non presenta eventi significativi nelle ultime fasce orarie analizzate.")
        return "\n".join(lines)

    lines.append(
        f"L'IP `{target_ip}` mostra `{total_events}` eventi distribuiti nelle fasce: "
        + (", ".join(active_buckets) if active_buckets else "nessuna fascia attiva.")
    )

    if related:
        lines.append(
            f"\nSono stati identificati `{len(related)}` IP con pattern temporali simili, "
            "suggerendo possibili attività correlate o campagne comuni."
        )
        top_rel = related[0]
        lines.append(
            f"L'IP più correlato è `{top_rel['ip']}` con score `{top_rel['score']}`, "
            f"attivo nelle fasce `{','.join(top_rel.get('buckets', []))}`."
        )
    else:
        lines.append(
            "\nNon sono stati trovati altri IP con pattern temporali significativamente simili; "
            "l'attività potrebbe essere isolata o poco strutturata."
        )

    lines.append(
        "\nSi raccomanda di:\n"
        "- verificare le destinazioni contattate nelle fasce più attive;\n"
        "- analizzare le signature ricorrenti per possibili TTP ripetuti;\n"
        "- correlare questi pattern con altri log (auth, system, applicativi)."
    )

    return "\n".join(lines)

# -------------------------------
# MITRE TEMPORALE (NUOVO BLOCCO)
# -------------------------------

def _build_mitre_temporale(profiles, target_ip):
    lines = []
    lines.append("\n🧩 *MITRE ATT&CK per Fasce Temporali*")

    prof = profiles[target_ip]

    for name, _, _ in BUCKETS:
        bucket = prof.get(name, {})
        sigs = bucket.get("signatures", {})

        lines.append(f"\n🕒 {name}")

        if not sigs:
            lines.append("- Nessuna mappatura MITRE rilevata")
            continue

        counter = {}

        for sig, cnt in sigs.items():
            sig_low = sig.lower()
            for pattern, (tactic, technique, desc) in MITRE_MAP.items():
                if pattern.lower() in sig_low:
                    key = f"{technique} — {desc}"
                    counter[key] = counter.get(key, 0) + cnt

        if not counter:
            lines.append("- Nessuna mappatura MITRE rilevata")
            continue

        for k, v in sorted(counter.items(), key=lambda x: x[1], reverse=True)[:5]:
            lines.append(f"- `{k}` → `{v}` eventi")

    return "\n".join(lines)

# -------------------------------
# MAIN FUNCTION
# -------------------------------

def build_timeline_correlate(target_ip: str):
    events = load_events()
    if not events:
        return "_Nessun evento disponibile per la correlazione temporale._"

    target_events = [
        e for e in events
        if e.get("src_ip") == target_ip or e.get("dest_ip") == target_ip
    ]

    if not target_events:
        return f"_Nessun evento trovato per `{target_ip}`._"

    profiles = _build_profiles(events)

    if target_ip not in profiles:
        return f"_Nessun profilo temporale costruibile per `{target_ip}`._"

    target_prof = profiles[target_ip]

    related = []
    for ip, prof in profiles.items():
        if ip == target_ip:
            continue
        score, buckets = _score_pair(target_prof, prof)
        if score > 0:
            related.append({
                "ip": ip,
                "score": score,
                "buckets": buckets,
            })

    related = sorted(related, key=lambda x: x["score"], reverse=True)

    lines = []

    # Correlazioni
    lines.append(f"🔗 *Correlazioni temporali per `{target_ip}`*")
    if not related:
        lines.append("_Nessuna correlazione temporale significativa trovata._")
    else:
        for r in related[:20]:
            b_str = ",".join(r.get("buckets", [])) if r.get("buckets") else "-"
            lines.append(f"- `{r['ip']}` → score `{r['score']}` (fasce: `{b_str}`)")

    # Debug
    lines.append("\n" + _build_debug_block(target_ip, target_prof, related, profiles))

    # MITRE TEMPORALE (NUOVO)
    lines.append("\n" + _build_mitre_temporale(profiles, target_ip))

    # Graph
    lines.append("\n" + _build_graph(target_ip, related))

    # Story
    lines.append("\n" + _build_story(target_ip, target_prof, related))

    return "\n".join(lines)

# modules/campaign_compare.py — Versione 5.0 (SOC Threat-Intel)

from modules.intelligence_alert_es import load_events_alert_es
from modules.mitre import map_mitre
from collections import Counter
import math
from datetime import datetime

# ---------------------------------------------------------
# FEATURE EXTRACTION
# ---------------------------------------------------------

def extract_features(ip):
    events = load_events_alert_es(limit=5000)
    filtered = [e for e in events if e.get("src_ip") == ip or e.get("dest_ip") == ip]

    ports = set()
    sigs = set()
    cats = set()
    dns = set()
    asn = set()
    external_ips = set()
    timestamps = []
    directions = Counter()

    for e in filtered:
        # Porte
        if "dest_port" in e:
            ports.add(str(e["dest_port"]))

        # Signature
        if "alert" in e:
            sigs.add(e["alert"].get("signature", "<no-signature>"))
            cats.add(e["alert"].get("category", ""))

        # DNS
        if "dns" in e:
            rr = e["dns"].get("rrname")
            if rr:
                dns.add(rr)

        # ASN
        if "asn" in e:
            asn.add(str(e["asn"]))

        # IP esterni
        dst = e.get("dest_ip")
        if dst and not dst.startswith("192.168."):
            external_ips.add(dst)

        # Timestamp
        ts = e.get("timestamp")
        if ts:
            try:
                timestamps.append(datetime.fromisoformat(ts.replace("Z", "+00:00")))
            except:
                pass

        # Direzione
        src = e.get("src_ip")
        dst = e.get("dest_ip")
        if src and dst:
            directions[f"{src} → {dst}"] += 1

    pattern = len(ports) + len(sigs) + len(cats)

    return {
        "ports": sorted(list(ports)),
        "sigs": sorted(list(sigs)),
        "cats": sorted(list(cats)),
        "dns": sorted(list(dns)),
        "asn": sorted(list(asn)),
        "external": sorted(list(external_ips)),
        "timestamps": sorted(timestamps),
        "events": filtered,
        "directions": directions,
        "pattern": pattern,
    }

# ---------------------------------------------------------
# BEACONING DETECTION
# ---------------------------------------------------------

def detect_beaconing(timestamps):
    if len(timestamps) < 5:
        return 0
    intervals = []
    for i in range(1, len(timestamps)):
        delta = (timestamps[i] - timestamps[i-1]).total_seconds()
        intervals.append(delta)
    if not intervals:
        return 0
    avg = sum(intervals) / len(intervals)
    variance = sum((x - avg)**2 for x in intervals) / len(intervals)
    jitter = math.sqrt(variance)
    if jitter < 0.5 * avg:
        return 1
    return 0

# ---------------------------------------------------------
# BURST ANALYSIS
# ---------------------------------------------------------

def detect_burst(events):
    if len(events) < 10:
        return 0
    per_second = Counter()
    for e in events:
        ts = e.get("timestamp")
        if ts:
            sec = ts[:19]
            per_second[sec] += 1
    peak = max(per_second.values())
    if peak > 5:
        return 1
    return 0

# ---------------------------------------------------------
# SIMILARITY ENGINE 5.0
# ---------------------------------------------------------

def jaccard(a, b):
    if not a and not b:
        return 0
    return len(a & b) / len(a | b)

def cosine(a, b):
    if not a or not b:
        return 0
    return len(a & b) / math.sqrt(len(a) * len(b))

def temporal_overlap(t1, t2):
    if not t1 or not t2:
        return 0
    start1, end1 = t1[0], t1[-1]
    start2, end2 = t2[0], t2[-1]
    latest_start = max(start1, start2)
    earliest_end = min(end1, end2)
    if latest_start >= earliest_end:
        return 0
    overlap = (earliest_end - latest_start).total_seconds()
    total = (max(end1, end2) - min(start1, start2)).total_seconds()
    return overlap / total if total > 0 else 0

def volume_similarity(f1, f2):
    return min(len(f1["events"]), len(f2["events"])) / max(len(f1["events"]), len(f2["events"])) if f1["events"] and f2["events"] else 0

def direction_similarity(d1, d2):
    common = set(d1.keys()) & set(d2.keys())
    if not common:
        return 0
    score = 0
    for k in common:
        score += min(d1[k], d2[k])
    return score / (sum(d1.values()) + sum(d2.values()))

def weighted_similarity(f1, f2):
    score = 0
    score += jaccard(set(f1["ports"]), set(f2["ports"])) * 15
    score += jaccard(set(f1["sigs"]), set(f2["sigs"])) * 15
    score += jaccard(set(f1["cats"]), set(f2["cats"])) * 10
    score += jaccard(set(f1["dns"]), set(f2["dns"])) * 10
    score += jaccard(set(f1["asn"]), set(f2["asn"])) * 10
    score += jaccard(set(f1["external"]), set(f2["external"])) * 10
    score += temporal_overlap(f1["timestamps"], f2["timestamps"]) * 10
    score += volume_similarity(f1, f2) * 5
    score += direction_similarity(f1["directions"], f2["directions"]) * 5
    score += detect_beaconing(f1["timestamps"]) * 5
    score += detect_beaconing(f2["timestamps"]) * 5
    score += detect_burst(f1["events"]) * 5
    score += detect_burst(f2["events"]) * 5
    return min(int(score), 100)

# ---------------------------------------------------------
# EVENTI RAPPRESENTATIVI
# ---------------------------------------------------------

def representative_events(events, limit=5):
    out = []
    for e in events[:limit]:
        ts = e.get("timestamp", "")
        src = e.get("src_ip", "")
        dst = e.get("dest_ip", "")
        port = e.get("dest_port", "")
        sig = e.get("alert", {}).get("signature", "<no-signature>")
        out.append(f"- `{ts}` → {src} → {dst}:{port} — {sig}")
    return "\n".join(out)

# ---------------------------------------------------------
# MAIN COMPARE 5.0
# ---------------------------------------------------------

def build_campaign_compare(ip1, ip2):
    f1 = extract_features(ip1)
    f2 = extract_features(ip2)

    score = weighted_similarity(f1, f2)

    msg = []
    msg.append(f"🧠 *Campaign Compare 5.0 — `{ip1}` vs `{ip2}`*")
    msg.append(f"🎯 *Threat Likelihood Score:* *{score}/100*")
    msg.append("")

    # Fingerprint
    fp1 = f"{'-'.join(f1['ports'])}|{'-'.join(f1['sigs'])}|{'-'.join(f1['cats'])}|PAT{f1['pattern']}"
    fp2 = f"{'-'.join(f2['ports'])}|{'-'.join(f2['sigs'])}|{'-'.join(f2['cats'])}|PAT{f2['pattern']}"

    msg.append("📊 *Fingerprint*")
    msg.append(f"- `{ip1}` → `{fp1}`")
    msg.append(f"- `{ip2}` → `{fp2}`")
    msg.append("")

    # Similarity Matrix
    msg.append("🧮 *Similarity Matrix*")
    msg.append(f"- Porte: {jaccard(set(f1['ports']), set(f2['ports'])):.2f}")
    msg.append(f"- Signature: {jaccard(set(f1['sigs']), set(f2['sigs'])):.2f}")
    msg.append(f"- Categorie: {jaccard(set(f1['cats']), set(f2['cats'])):.2f}")
    msg.append(f"- DNS: {jaccard(set(f1['dns']), set(f2['dns'])):.2f}")
    msg.append(f"- ASN: {jaccard(set(f1['asn']), set(f2['asn'])):.2f}")
    msg.append(f"- IP esterni: {jaccard(set(f1['external']), set(f2['external'])):.2f}")
    msg.append(f"- Overlap temporale: {temporal_overlap(f1['timestamps'], f2['timestamps']):.2f}")
    msg.append(f"- Volume: {volume_similarity(f1, f2):.2f}")
    msg.append(f"- Direzione: {direction_similarity(f1['directions'], f2['directions']):.2f}")
    msg.append(f"- Beaconing `{ip1}`: {detect_beaconing(f1['timestamps'])}")
    msg.append(f"- Beaconing `{ip2}`: {detect_beaconing(f2['timestamps'])}")
    msg.append(f"- Burst `{ip1}`: {detect_burst(f1['events'])}")
    msg.append(f"- Burst `{ip2}`: {detect_burst(f2['events'])}")
    msg.append("")

    # Pivot Intelligence
    msg.append("🌐 *Pivot Intelligence*")
    msg.append(f"- Porte comuni: {', '.join(set(f1['ports']) & set(f2['ports'])) or 'nessuna'}")
    msg.append(f"- Signature comuni: {', '.join(set(f1['sigs']) & set(f2['sigs'])) or 'nessuna'}")
    msg.append(f"- Categorie comuni: {', '.join(set(f1['cats']) & set(f2['cats'])) or 'nessuna'}")
    msg.append(f"- DNS comuni: {', '.join(set(f1['dns']) & set(f2['dns'])) or 'nessuno'}")
    msg.append(f"- ASN comuni: {', '.join(set(f1['asn']) & set(f2['asn'])) or 'nessuno'}")
    msg.append(f"- IP esterni comuni: {', '.join(set(f1['external']) & set(f2['external'])) or 'nessuno'}")
    msg.append("")

    # Mini-Graph
    msg.append("🕸️ *Mini‑Graph Compare 3.0*")
    msg.append("```\n" +
               f"{ip1}\n" +
               f"  ├── Ports: {', '.join(f1['ports'])}\n" +
               f"  ├── Signatures: {', '.join(f1['sigs'])}\n" +
               f"  ├── Categories: {', '.join(f1['cats'])}\n" +
               f"  ├── DNS: {', '.join(f1['dns'])}\n" +
               f"  ├── External: {', '.join(f1['external'])}\n" +
               f"  ├── Directions: {len(f1['directions'])}\n" +
               f"  └── Events: {len(f1['events'])}\n\n" +
               f"{ip2}\n" +
               f"  ├── Ports: {', '.join(f2['ports'])}\n" +
               f"  ├── Signatures: {', '.join(f2['sigs'])}\n" +
               f"  ├── Categories: {', '.join(f2['cats'])}\n" +
               f"  ├── DNS: {', '.join(f2['dns'])}\n" +
               f"  ├── External: {', '.join(f2['external'])}\n" +
               f"  ├── Directions: {len(f2['directions'])}\n" +
               f"  └── Events: {len(f2['events'])}\n" +
               "```")
    msg.append("")

    # Eventi rappresentativi
    msg.append("🕒 *Eventi rappresentativi*")
    msg.append(f"*{ip1}:*")
    msg.append(representative_events(f1["events"]))
    msg.append("")
    msg.append(f"*{ip2}:*")
    msg.append(representative_events(f2["events"]))
    msg.append("")

    # Verdetto
    msg.append("⚖️ *Verdetto Forense*")
    if score >= 70:
        msg.append("- Alta probabilità di campagna condivisa.")
    elif score >= 40:
        msg.append("- Possibile correlazione parziale.")
    else:
        msg.append("- Correlazione debole o assente.")
    msg.append("")

    # Differenze operative
    msg.append("🧩 *Differenze Operative*")
    msg.append(f"- Porte uniche `{ip1}`: {', '.join(set(f1['ports']) - set(f2['ports'])) or 'nessuna'}")
    msg.append(f"- Porte uniche `{ip2}`: {', '.join(set(f2['ports']) - set(f1['ports'])) or 'nessuna'}")
    msg.append("")

    # Anomalie
    msg.append("🚨 *Anomalie rilevate*")
    if not f1["external"] and not f2["external"]:
        msg.append("- Nessun traffico esterno rilevato (internal-only).")
    if "<no-signature>" in f1["sigs"] and "<no-signature>" in f2["sigs"]:
        msg.append("- Nessuna signature IDS rilevata per entrambi gli host.")
    if temporal_overlap(f1["timestamps"], f2["timestamps"]) == 0:
        msg.append("- Nessun overlap temporale tra gli host.")
    msg.append("")

    return "\n".join(msg)

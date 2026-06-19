# modules/campaigngraph_v2.py
# Campaign Graph v2 — versione SOC-grade completa
# Hybrid Graph + Executive Summary + Heatmap + Story + Risk Factors + Pivot Intelligence
# + OSINT esterno + Profilazione interna + Correlazioni OSINT → MITRE

from collections import defaultdict, Counter
from ipaddress import ip_address, ip_network

from modules.intelligence import load_events
from modules.mitre import map_mitre
from modules.threat_hunting import correlate

from modules.campaigngraph_enrichment import (
    osint_enrich_ip,
    osint_badge,
    osint_color,
    osint_label,
    osint_context,
    internal_behavior_profile,
    internal_osint_color,
    internal_osint_badge,
    correlate_osint_mitre,
)

INTERNAL_NETWORKS = [
    ip_network("10.0.0.0/8"),
    ip_network("172.16.0.0/12"),
    ip_network("192.168.0.0/16"),
]


def is_internal_ip(ip: str) -> bool:
    try:
        ip_obj = ip_address(ip)
    except ValueError:
        return False
    return any(ip_obj in net for net in INTERNAL_NETWORKS)


def classify_node(ip: str, events_for_ip):
    mitre_hits = []
    for ev in events_for_ip:
        sig = ev.get("signature") or ev.get("alert", {}).get("signature")
        if not sig:
            continue
        mapped = map_mitre(sig)
        if mapped != "N/A":
            mitre_hits.append(mapped)

    tech_counter = Counter()
    for m in mitre_hits:
        tech = m.split("–", 1)[0].strip() if "–" in m else m.strip()
        tech_counter[tech] += 1

    internal = is_internal_ip(ip)

    if internal:
        if any(t.startswith("T1071") for t in tech_counter):
            return "Internal-C2"
        if "T1140" in tech_counter:
            return "Internal-Evasion"
        if any(t.startswith("T1046") for t in tech_counter):
            return "Internal-Discovery"
        return "Internal"

    if any(t.startswith("T1071") for t in tech_counter):
        return "C2"
    if "T1140" in tech_counter:
        return "Defense Evasion"
    if any(t.startswith("T1046") for t in tech_counter):
        return "Discovery"
    if not mitre_hits:
        return "External"
    return "Other"


def build_graph(ip: str, events):
    edges = defaultdict(int)
    node_events = defaultdict(list)

    for ev in events:
        src = ev.get("src_ip")
        dst = ev.get("dest_ip")
        if not src or not dst:
            continue

        if ip not in (src, dst):
            continue

        edges[(src, dst)] += 1
        node_events[src].append(ev)
        node_events[dst].append(ev)

    nodes = set()
    for (src, dst), _ in edges.items():
        nodes.add(src)
        nodes.add(dst)

    return nodes, edges, node_events


def compute_graph_score(ip: str, nodes, edges, node_labels):
    score = 0

    c2_nodes = [n for n, l in node_labels.items() if l in ("C2", "Internal-C2")]
    if c2_nodes:
        score += 3

    if any(l == "Internal-Evasion" for l in node_labels.values()):
        score += 2

    if len(edges) > 10:
        score += 1
    if len(edges) > 25:
        score += 1

    for (src, dst), count in edges.items():
        if src == ip and dst in c2_nodes and (dst, src) in edges:
            score += 2
            break

    if score >= 8:
        level = "CRITICAL"
    elif score >= 5:
        level = "HIGH"
    elif score >= 3:
        level = "MEDIUM"
    else:
        level = "LOW"

    return level, score


def render_graph(ip: str, nodes, edges, node_events):
    node_labels = {n: classify_node(n, node_events.get(n, [])) for n in nodes}
    sorted_edges = sorted(edges.items(), key=lambda x: x[1], reverse=True)

    label_emoji = {
        "C2": "🔥",
        "Internal-C2": "🧨",
        "Defense Evasion": "🟧",
        "Internal-Evasion": "🟧",
        "Discovery": "🟡",
        "Internal-Discovery": "🟡",
        "Internal": "🟦",
        "External": "⚪",
        "Other": "⚙️",
        "Unknown": "❔",
    }

    osint_cache = {}
    for n in nodes:
        raw, norm = osint_enrich_ip(n)
        osint_cache[n] = (raw, norm)

    lines = []
    lines.append(f"🌐 **Campaign Graph — {ip}**\n")

    level, score = compute_graph_score(ip, nodes, edges, node_labels)
    lines.append("📌 **Executive Summary**")
    lines.append(f"- Livello di rischio: **{level}** (score: {score})")
    lines.append(f"- Nodi totali: **{len(nodes)}**")
    lines.append(f"- Archi totali: **{len(edges)}**")
    lines.append(
        f"- C2 rilevati: **{sum(1 for l in node_labels.values() if l in ('C2','Internal-C2'))}**"
    )
    lines.append(
        f"- Internal-Evasion: **{sum(1 for l in node_labels.values() if l=='Internal-Evasion')}**"
    )
    lines.append("")

    # MITRE HEATMAP
    lines.append("🧩 **MITRE Heatmap**")
    heat = Counter(node_labels.values())
    for label, count in heat.items():
        emoji = label_emoji.get(label, "❔")
        lines.append(f"- {emoji} **{label}** → {count}")
    lines.append("")

    # OSINT → MITRE correlation
    osint_mitre = []
    for n in nodes:
        raw, norm = osint_cache.get(n, ({}, {}))
        events_for_ip = node_events.get(n, [])
        profile = internal_behavior_profile(n, events_for_ip) if is_internal_ip(n) else {}
        extra = correlate_osint_mitre(n, raw, norm, profile, events_for_ip)
        osint_mitre.extend(extra)

    if osint_mitre:
        lines.append("🧠 **OSINT → MITRE Correlations**")
        for t, count in Counter(osint_mitre).most_common():
            lines.append(f"- `{t}`")
        lines.append("")

    # OSINT OVERVIEW
    lines.append("🌐 **OSINT Overview (nodi principali)**")
    for n in nodes:
        if n == ip:
            continue
        raw, norm = osint_cache.get(n, ({}, {}))
        badge = osint_badge(raw, norm)
        lines.append(f"- `{n}` → {badge}")
    lines.append("")

    # GRAPH STORY
    lines.append("📝 **Graph Story**")
    if "C2" in heat or "Internal-C2" in heat:
        lines.append("- Il grafo mostra comunicazioni verso endpoint C2.")
    if "Internal-Evasion" in heat:
        lines.append("- Nodo interno con tecniche di evasione.")
    if len(edges) > 20:
        lines.append("- Volume di connessioni elevato.")
    if len(heat) == 1 and "External" in heat:
        lines.append("- Traffico quasi esclusivamente verso host esterni.")
    lines.append("")

    # RISK FACTORS
    lines.append("⚠️ **Risk Factors**")
    if "C2" in heat or "Internal-C2" in heat:
        lines.append("- Comunicazioni verso endpoint C2.")
    if "Internal-Evasion" in heat:
        lines.append("- Nodo interno con tecniche di evasione.")
    if any((src, dst) in edges and (dst, src) in edges for (src, dst) in edges):
        lines.append("- Traffico bidirezionale sospetto.")
    if len(nodes) > 15:
        lines.append("- Ampia superficie di comunicazione.")
    lines.append("")

    # GRAPH VIEW
    lines.append("📊 **Graph View (Hybrid + OSINT)**")
    for (src, dst), count in sorted_edges:
        if src == ip:
            direction = "──▶"
            other = dst
        elif dst == ip:
            direction = "◀──"
            other = src
        else:
            continue

        label = node_labels.get(other, "Unknown")
        emoji = label_emoji.get(label, "❔")

        raw, norm = osint_cache.get(other, ({}, {}))

        if is_internal_ip(other):
            profile = internal_behavior_profile(other, node_events.get(other, []))
            badge = internal_osint_badge(profile)
            color_icon = internal_osint_color(profile)
        else:
            badge = osint_badge(raw, norm)
            color_icon = osint_color(raw, norm)

        lines.append(
            f"- `{ip}` {direction} `{other}` {emoji} ({label}) [{count}] | {color_icon} {badge}"
        )

    lines.append("")

    # CLUSTERS
    lines.append("🧩 **Clusters**")
    c2_cluster = [n for n in nodes if node_labels[n] in ("C2", "Internal-C2") and n != ip]
    internal_cluster = [
        n for n in nodes if node_labels[n].startswith("Internal") and n != ip
    ]
    external_cluster = [
        n
        for n in nodes
        if node_labels[n] in ("External", "Other", "Defense Evasion", "Discovery")
        and n != ip
    ]

    lines.append("- **C2 Cluster:**")
    lines.extend(
        [
            f"  - `{n}` ({node_labels[n]}) | {osint_badge(*osint_cache[n])}"
            for n in c2_cluster
        ]
        or ["  - Nessuno"]
    )

    lines.append("- **Internal Cluster:**")
    lines.extend(
        [
            f"  - `{n}` ({node_labels[n]}) | "
            f"{internal_osint_badge(internal_behavior_profile(n, node_events[n]))}"
            for n in internal_cluster
        ]
        or ["  - Nessuno"]
    )

    lines.append("- **External/Other Cluster:**")
    lines.extend(
        [
            f"  - `{n}` ({node_labels[n]}) | {osint_badge(*osint_cache[n])}"
            for n in external_cluster
        ]
        or ["  - Nessuno"]
    )
    lines.append("")

    # PIVOT SUGGESTIONS
    lines.append("🎯 **Pivot Suggestions**")

    priority_order = [
        "C2",
        "Internal-C2",
        "Internal-Evasion",
        "Defense Evasion",
        "Discovery",
        "Internal-Discovery",
        "Internal",
        "External",
        "Other",
        "Unknown",
    ]

    def node_priority(n):
        label = node_labels.get(n, "Unknown")
        try:
            base = priority_order.index(label)
        except ValueError:
            base = len(priority_order)
        degree = sum(
            count for (src, dst), count in edges.items() if src == n or dst == n
        )
        return (base, -degree)

    candidates = [n for n in nodes if n != ip]
    candidates_sorted = sorted(candidates, key=node_priority)[:5]

    for n in candidates_sorted:
        label = node_labels[n]
        emoji = label_emoji.get(label, "❔")
        raw, norm = osint_cache.get(n, ({}, {}))
        badge = osint_badge(raw, norm)
        lines.append(
            f"- {emoji} `{n}` ({label}) [{badge}] → "
            f"prova `/campaignstory {n}` o `/campaigngraph {n}`"
        )

    lines.append("")

    return "\n".join(lines)


def build_campaign_graph_v2(ip: str) -> str:
    events = load_events()
    if not events:
        return "Nessun evento disponibile."

    nodes, edges, node_events = build_graph(ip, events)
    if not nodes:
        return f"Nessuna relazione trovata per {ip}"

    return render_graph(ip, nodes, edges, node_events)

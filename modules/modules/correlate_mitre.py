# modules/correlate_mitre.py

from collections import Counter
from modules.mitre import map_mitre

def classify_tactic(technique_id: str) -> str:
    if technique_id.startswith("T1071"):
        return "Command and Control"
    if technique_id == "T1140":
        return "Defense Evasion"
    if technique_id.startswith("T1046"):
        return "Discovery"
    return "Other"

def correlate_mitre(ip: str, correlated_events: dict) -> str:
    """
    correlated_events = {
        "149.154.166.110": [event1, event2, ...],
        "192.168.1.254": [...],
        ...
    }
    """
    lines = []
    lines.append(f"🔗 *MITRE Correlate — `{ip}`*")
    lines.append("")

    tactic_counter = Counter()
    technique_counter = Counter()

    for other_ip, events in correlated_events.items():
        if not events:
            continue

        # Prendi la signature più rappresentativa (la più frequente)
        sigs = [e.get("signature", "") for e in events]
        if not sigs:
            continue

        # Signature dominante
        dominant = Counter(sigs).most_common(1)[0][0]

        mapped = map_mitre(dominant)
        if mapped == "N/A":
            tech = "N/A"
            desc = "No MITRE mapping"
        else:
            if "–" in mapped:
                tech, desc = mapped.split("–", 1)
                tech = tech.strip()
                desc = desc.strip()
            else:
                tech = mapped.strip()
                desc = "Mapped via keyword"

        tactic = classify_tactic(tech)

        if tech != "N/A":
            technique_counter[tech] += 1
            tactic_counter[tactic] += 1

        lines.append(f"- `{other_ip}` → `{tactic}` / `{tech}`")

    lines.append("")
    lines.append("📊 *MITRE Cluster Summary:*")

    total = sum(technique_counter.values()) or 1

    for tactic, count in tactic_counter.most_common():
        perc = int((count / total) * 100)
        lines.append(f"- `{tactic}` — {perc}%")

    return "\n".join(lines)

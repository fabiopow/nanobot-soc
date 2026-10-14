import json
import os
import uuid
from collections import defaultdict, Counter

from modules.intelligence import load_events
from modules.correlation_data import correlate_ip_data
from modules.mitre import map_signature_to_mitre
from modules.cluster_explainer import ClusterExplainer

# ---------------------------------------------------------
# CLUSTER TEMPORALE
# ---------------------------------------------------------
def _cluster_temporal(ip: str):
    try:
        related = correlate_ip_data(ip)
        if not related:
            return [], [], {}

        cluster = [r["ip"] for r in related if r.get("score", 0) >= 5]
        data = {"related": related}
        return cluster, related, data

    except Exception as e:
        print(f"[DEBUG-CLUSTER] Errore in _cluster_temporal: {e}")
        return [], [], {}

# ---------------------------------------------------------
# CLUSTER WIDE
# ---------------------------------------------------------
def _cluster_wide(ip: str):
    try:
        events = load_events()
        if not events:
            return [], Counter()

        co = Counter()
        for e in events:
            if not isinstance(e, dict):
                continue
            src, dst = e.get("src_ip"), e.get("dest_ip")
            if src == ip and dst:
                co[dst] += 1
            if dst == ip and src:
                co[src] += 1

        cluster = [ip2 for ip2, cnt in co.items() if cnt >= 3]
        return cluster, co

    except Exception as e:
        print(f"[DEBUG-CLUSTER] Errore in _cluster_wide: {e}")
        return [], Counter()

# ---------------------------------------------------------
# MITRE SUMMARY
# ---------------------------------------------------------
def _cluster_mitre(events):
    buckets = defaultdict(int)
    if not events:
        return buckets

    for e in events:
        if not isinstance(e, dict):
            continue
        
        sig = str(e.get("signature", "") or "")
        if not sig:
            continue

        # Gestione sicura del ritorno della funzione map_signature_to_mitre
        mitre_res = map_signature_to_mitre(sig)
        
        # Inizializziamo i valori di default
        tactic, technique, desc = "Unknown", "Unknown", "No description"
        
        # Unpack dinamico in base a quanti valori restituisce effettivamente la funzione
        if isinstance(mitre_res, (list, tuple)):
            if len(mitre_res) >= 3:
                tactic, technique, desc = mitre_res[:3]
            elif len(mitre_res) == 2:
                tactic, technique = mitre_res
                desc = "N/A"
            elif len(mitre_res) == 1:
                tactic = mitre_res[0]

        if tactic and tactic != "Unknown":
            buckets[(tactic, technique, desc)] += 1

    return buckets

# ---------------------------------------------------------
# STORY IR (compatibilità)
# ---------------------------------------------------------
def _cluster_story(ip, cluster, mitre_data):
    total = len(cluster)
    risk = "High" if total > 20 else "Medium" if total > 5 else "Low"

    lines = [
        f"📚 *Cluster Story per `{ip}`*",
        f"- Host correlati: `{total}`",
        f"- Rischio stimato: *{risk}*"
    ]

    if mitre_data:
        lines.append("\n🧩 *MITRE Cluster Summary*")
        for (t, tech, desc), cnt in mitre_data.items():
            lines.append(f"- `{t}/{tech}` — {desc} ({cnt} eventi)")

    return "\n".join(lines)

# ---------------------------------------------------------
# CACHE PER /clusterexp
# ---------------------------------------------------------
def _save_cluster_for_explainer(target_ip, related_data, mode):
    try:
        cache_path = "/opt/nanobot/cache/last_cluster.json"
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)

        cluster_payload = {
            "cluster_id": str(uuid.uuid4())[:8],
            "target": target_ip,
            "mode": mode,
            "ips": []
        }

        for r in related_data:
            cluster_payload["ips"].append({
                "ip": r.get("ip"),
                "score": r.get("score", 0),
                "ja3": r.get("ja3"),
                "ua": r.get("ua") or r.get("user_agent"),
                "dst_asn": r.get("asn") or r.get("dest_asn"),
                "domains": r.get("domains", []),
                "ports": r.get("ports", []),
                "sigs": r.get("signatures") or r.get("sigs", []),
                "timestamps": r.get("timestamps", [])
            })

        with open(cache_path, "w") as f:
            json.dump(cluster_payload, f, indent=4)

        print(f"[DEBUG-CLUSTER] Cache salvata con successo per {len(related_data)} IP.")
        return cluster_payload

    except Exception as e:
        print(f"[DEBUG-CLUSTER] Errore salvataggio cache: {e}")
        return None

# ---------------------------------------------------------
# HANDLER PRINCIPALE
# ---------------------------------------------------------
def cluster_handler(parts):
    print(f"[DEBUG-CLUSTER] Handler chiamato con: {parts}")

    if len(parts) < 2:
        return "Uso: /cluster <ip> [detail|wide]"

    ip = parts[1]
    mode = parts[2].lower() if len(parts) > 2 else "temporal"

    # -----------------------------------------------------
    # WIDE MODE
    # -----------------------------------------------------
    if mode == "wide":
        cluster, co = _cluster_wide(ip)

        if not cluster and not co:
            return f"❌ Nessun cluster ampio trovato per `{ip}`."

        rel_simple = sorted(
            [{"ip": k, "score": v} for k, v in co.items() if v >= 3],
            key=lambda x: x["score"],
            reverse=True
        )

        payload = _save_cluster_for_explainer(ip, rel_simple, "wide")

        explainer = ClusterExplainer(payload)
        persona = explainer.build_cluster_persona()

        msg = [
            "🧩 *Cluster Analysis (Wide)*\n",
            f"💡 {persona}",
            "\n*Target Condivisi:*"
        ]

        for item in rel_simple[:12]:
            msg.append(f"- `{item['ip']}` → {item['score']} co-occorrenze")

        return "\n".join(msg)

    # -----------------------------------------------------
    # TEMPORAL / DETAIL MODE
    # -----------------------------------------------------
    if mode in ["temporal", "detail"]:
        print(f"[DEBUG-CLUSTER] Avvio logica {mode}...")

        cluster, related, data = _cluster_temporal(ip)

        if not related:
            return f"❌ Nessun cluster temporale trovato per `{ip}`."

        # Salvataggio in cache per eventuale approfondimento con /clusterexp
        payload = _save_cluster_for_explainer(ip, related, mode)

        # ENGINE NARRATIVO: Genera la spiegazione SOC-grade
        explainer = ClusterExplainer(payload)
        narrative = explainer.explain()

        header = (
            "🧩 *Cluster Analysis (Temporal)*"
            if mode == "temporal"
            else "🧩 *Cluster Analysis (Complete Detail)*"
        )

        msg = [f"{header}\n", narrative, "\n*Top Host Correlati:*"]

        # Mostriamo i primi 10 correlati per dare visibilità immediata
        for r in related[:10]:
            msg.append(f"- `{r.get('ip')}` → score `{r.get('score', 0)}`")

        # Logica Extra per la modalità DETAIL
        if mode == "detail":
            try:
                events = load_events()
                if events:
                    # Estraiamo gli IP coinvolti per filtrare le signature
                    cluster_ips = {r.get("ip") for r in related}
                    cluster_ips.add(ip)
                    
                    # Filtriamo gli eventi che toccano almeno uno degli IP del cluster
                    relevant_events = [
                        e for e in events 
                        if (e.get("src_ip") in cluster_ips or e.get("dest_ip") in cluster_ips)
                    ]
                    
                    if relevant_events:
                        mitre_data = _cluster_mitre(relevant_events)
                        msg.append("\n" + _cluster_story(ip, list(cluster_ips), mitre_data))
                    else:
                        msg.append("\nℹ️ *Nessuna signature IDS specifica rilevata per questo cluster.*")
                else:
                    msg.append("\n⚠️ Database eventi vuoto o non accessibile.")
            except Exception as e:
                print(f"[DEBUG-CLUSTER] Errore arricchimento MITRE: {e}")
                msg.append("\n⚠️ Dettagli MITRE non disponibili (Errore Engine).")

        return "\n".join(msg)

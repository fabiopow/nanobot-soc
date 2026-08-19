# =========================================================
#  CAMPAIGN MULTI-HOST ANALYSIS — ENTERPRISE LIGHT MAX
# =========================================================

from collections import defaultdict, Counter
from modules.net_utils import classify_ip
from modules.intelligence_alert_es import load_events_alert_es



def normalize_signature(sig):
    """Normalizza una signature Suricata (rimossa dal codebase, reimplementata)."""
    if not sig:
        return "Generic Flow"
    sig = str(sig)
    if sig.startswith("SURICATA "):
        sig = sig.replace("SURICATA ", "", 1)
    if "unable to match response" in sig:
        return "HTTP: unable to match response"
    if "packet out of window" in sig:
        return "STREAM ESTABLISHED (out of window)"
    return sig


def is_internal(ip):
    if not isinstance(ip, str):
        return False
    return ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172.")


def build_campaign_multi(target_ip):

    # ---------------------------------------------------------
    # 0. Carichiamo SOLO gli ultimi 2000 eventi Suricata
    # ---------------------------------------------------------
    events = load_events_alert_es(limit=2000)
    events = [e for e in events if e.get("event_type") in ("alert", "flow")]

    msg = []
    msg.append(f"🧠 *Correlazione Multi‑Host — Enterprise Light* — `{target_ip}`\n")

    # ---------------------------------------------------------
    # 1. Raggruppamento SOLO host interni
    # ---------------------------------------------------------
    hosts = defaultdict(list)

    for ev in events:
        src = ev.get("src_ip")
        dst = ev.get("dest_ip")

        if src and is_internal(src):
            hosts[src].append(ev)
        if dst and is_internal(dst):
            hosts[dst].append(ev)

    if target_ip not in hosts:
        msg.append("⚠️ Nessun evento interno trovato per questo host.\n")
        return "\n".join(msg)

    # ---------------------------------------------------------
    # 2. Estrazione features (light)
    # ---------------------------------------------------------
    features = {}

    for host, evlist in hosts.items():

        evlist = evlist[:50]  # limite hard

        ips = set()
        sigs = set()
        cats = set()
        ports = set()
        timeline = []

        for ev in evlist:
            # Estrazione sicura signature
            alert_data = ev.get("alert", {})
            sig = normalize_signature(ev.get("signature") or alert_data.get("signature") or "Generic Flow")
            sigs.add(sig)

            # Estrazione sicura categoria
            cat = ev.get("category") or alert_data.get("category") or "No Category"
            cats.add(cat)
            port = ev.get("dest_port")
            if port:
                ports.add(str(port))

            src = ev.get("src_ip")
            dst = ev.get("dest_ip")

            # Arricchimento rapido dell'evento per la timeline
            if ev.get("dns"):
                ev["_proto_label"] = f"DNS Query: {ev['dns'].get('rrname', 'unknown')}"
            elif ev.get("tls"):
                ev["_proto_label"] = f"TLS SNI: {ev['tls'].get('sni', 'encrypted')}"
            else:
                ev["_proto_label"] = sig
            
            timeline.append(ev)

        features[host] = {
            "ips": ips,
            "sigs": sigs,
            "cats": cats,
            "ports": ports,
            "pattern": len(timeline),
            "events": timeline[:10]
        }

    # ---------------------------------------------------------
    # 3. Correlazione avanzata (light)
    # ---------------------------------------------------------
    correlations = []
    target = features[target_ip]

    for host, data in features.items():
        if host == target_ip:
            continue

        ip_union = len(target["ips"] | data["ips"])
        ip_inter = len(target["ips"] & data["ips"])
        ip_corr = ip_inter / ip_union if ip_union > 0 else 0

        sig_union = len(target["sigs"] | data["sigs"])
        sig_inter = len(target["sigs"] & data["sigs"])
        sig_corr = sig_inter / sig_union if sig_union > 0 else 0

        cat_union = len(target["cats"] | data["cats"])
        cat_inter = len(target["cats"] & data["cats"])
        cat_corr = cat_inter / cat_union if cat_union > 0 else 0

        port_union = len(target["ports"] | data["ports"])
        port_inter = len(target["ports"] & data["ports"])
        port_corr = port_inter / port_union if port_union > 0 else 0

        p1 = target["pattern"]
        p2 = data["pattern"]
        pattern_corr = 1 - (abs(p1 - p2) / max(p1, p2)) if max(p1, p2) > 0 else 0

        score = (
            0.35 * ip_corr +
            0.25 * sig_corr +
            0.15 * cat_corr +
            0.15 * port_corr +
            0.10 * pattern_corr
        )

        correlations.append((host, score, ip_corr, sig_corr, cat_corr, port_corr, pattern_corr))

    correlations.sort(key=lambda x: x[1], reverse=True)
    correlations = correlations[:10]

    # ---------------------------------------------------------
    # 4. Output host correlati
    # ---------------------------------------------------------
    msg.append("🔗 *Host correlati (solo interni)*")
    for host, score, ip_corr, sig_corr, cat_corr, port_corr, pat_corr in correlations:
        msg.append(
            f"- `{host}` — score {score:.2f} "
            f"(IP {ip_corr:.2f}, SIG {sig_corr:.2f}, CAT {cat_corr:.2f}, PORT {port_corr:.2f}, PAT {pat_corr:.2f})"
        )
    msg.append("")

    # ---------------------------------------------------------
    # 5. Cluster Behavior & Labeling (Aggiornato v3.0)
    # ---------------------------------------------------------
    msg.append("🧩 *Cluster Behavior*")
    
    fp = features[target_ip]
    labels = []
    
    # Check per traffico verso l'esterno
    has_external = any(str(classify_ip(ip)).upper().startswith("EXTERNAL") for ip in fp["ips"])
    
    # Logica Pattern
    if "123" in fp["ports"]:
        msg.append("- Pattern: NTP-heavy")
        labels.append("NTP cluster")

    if any(ip.startswith("224.0.0.25") for ip in fp["ips"]):
        msg.append("- Pattern: mDNS/Broadcasting")
        labels.append("mDNS cluster")

    if any(ip.startswith("149.154.") for ip in fp["ips"]):
        msg.append("- Pattern: Telegram-client")
        labels.append("Telegram cluster")

    if "53" in fp["ports"]:
        msg.append("- Pattern: DNS-active")
        labels.append("DNS cluster")

    # Nuova logica Internal-only / Self-traffic
    if fp["pattern"] > 0 and not has_external:
        msg.append("- Pattern: Internal-only (Isolated)")
        labels.append("Internal-only cluster")
        
    # Rilevamento potenziale Loopback/Self-traffic (v3.0)
    # Se il target è sia sorgente che destinazione negli stessi eventi
    self_traffic = any(ev.get("src_ip") == target_ip and ev.get("dest_ip") == target_ip for ev in fp["events"])
    if self_traffic:
        msg.append("- Pattern: Self-traffic (Loopback/Local)")
        labels.append("Loopback-active")

    msg.append("")

    # Sezione Labeling (rifusa sopra per coerenza)
    msg.append("🏷️ *Cluster Labeling*")
    if labels:
        for l in set(labels): # set per evitare duplicati
            msg.append(f"- {l}")
    else:
        msg.append("- Nessuna etichetta rilevante")

    if fp["pattern"] > 40:
        msg.append("- ⚠️ High-volume anomaly")

    msg.append("")

    # ---------------------------------------------------------
    # 6. Pivot Intelligence
    # ---------------------------------------------------------
    msg.append("🕸️ *Pivot Intelligence*")

    msg.append("*Porte principali:*")
    for p in list(fp["ports"])[:5]:
        msg.append(f"- `{p}`")

    msg.append("\n*IP esterni principali:*")
    for ip in list(fp["ips"])[:5]:
        msg.append(f"- `{ip}`")

    msg.append("\n*Signature principali:*")
    for s in list(fp["sigs"])[:5]:
        msg.append(f"- `{s}`")

    msg.append("")

    # ---------------------------------------------------------
    # 6b. Pivot DNS (domini condivisi)
    # ---------------------------------------------------------
    msg.append("🌐 *Pivot DNS*")

    # Estrazione domini DNS dai flow
    def extract_domain(ev):
        dns = ev.get("dns", {})
        q = dns.get("rrname") or dns.get("query")
        if isinstance(q, str):
            return q.lower().strip(".")
        return None

    # Domini del target
    target_domains = set()
    for ev in features[target_ip]["events"]:
        d = extract_domain(ev)
        if d:
            target_domains.add(d)

    # Domini condivisi con host correlati
    shared_domains = Counter()

    for host, *_ in correlations:
        for ev in features[host]["events"]:
            d = extract_domain(ev)
            if d and d in target_domains:
                shared_domains.update([d])

    # Output
    if target_domains:
        msg.append("*Domini del target:*")
        for d in list(target_domains)[:5]:
            msg.append(f"- `{d}`")

    if shared_domains:
        msg.append("\n*Domini condivisi:*")
        for d, c in shared_domains.most_common(5):
            msg.append(f"- `{d}` → {c} host")
    else:
        msg.append("\n*Nessun dominio condiviso rilevato*")

    msg.append("")

    # ---------------------------------------------------------
    # 6c. Pivot ASN (infrastrutture condivise)
    # ---------------------------------------------------------
    msg.append("🏛️ *Pivot ASN*")

    # ASN mapping leggero basato su pattern IP
    def guess_asn(ip):
        if not ip:
            return None
        if ip.startswith("149.154."):
            return "AS62041 Telegram"
        if ip.startswith("8.8.8.") or ip.startswith("8.8.4."):
            return "AS15169 Google"
        if ip.startswith("1.1.1.") or ip.startswith("1.0.0."):
            return "AS13335 Cloudflare"
        if ip.startswith("93.43."):
            return "AS12874 Fastweb"
        if ip.startswith("23."):
            return "AS20940 Akamai"
        if ip.startswith("104."):
            return "AS13335 Cloudflare"
        return "ASN-sconosciuto"

    # ASN del target
    target_asn = set()
    for ev in features[target_ip]["events"]:
        src = ev.get("src_ip")
        dst = ev.get("dest_ip")
        if src and str(classify_ip(src)).upper().startswith("EXTERNAL"):
            target_asn.add(guess_asn(src))
        if dst and str(classify_ip(dst)).upper().startswith("EXTERNAL"):
            target_asn.add(guess_asn(dst))

    # ASN condivisi
    shared_asn = Counter()

    for host, *_ in correlations:
        for ev in features[host]["events"]:
            src = ev.get("src_ip")
            dst = ev.get("dest_ip")
            for ip in (src, dst):
                if ip and str(classify_ip(ip)).upper().startswith("EXTERNAL"):
                    asn = guess_asn(ip)
                    if asn in target_asn:
                        shared_asn.update([asn])

    # Output
    if target_asn:
        msg.append("*ASN del target:*")
        for a in list(target_asn)[:5]:
            msg.append(f"- `{a}`")

    if shared_asn:
        msg.append("\n*ASN condivisi:*")
        for a, c in shared_asn.most_common(5):
            msg.append(f"- `{a}` → {c} host")
    else:
        msg.append("\n*Nessun ASN condiviso rilevato*")

    msg.append("")

    # ---------------------------------------------------------
    # 7. Mini‑Graph
    # ---------------------------------------------------------
    msg.append("🌲 *Mini‑Graph Multi‑Host*")

    shared_ips = Counter()
    shared_sigs = Counter()
    shared_cats = Counter()
    shared_ports = Counter()

    for host, *_ in correlations:
        shared_ips.update(features[target_ip]["ips"] & features[host]["ips"])
        shared_sigs.update(features[target_ip]["sigs"] & features[host]["sigs"])
        shared_cats.update(features[target_ip]["cats"] & features[host]["cats"])
        shared_ports.update(features[target_ip]["ports"] & features[host]["ports"])

    if shared_ips:
        msg.append("*IP condivisi:*")
        for ip, c in shared_ips.most_common(5):
            msg.append(f"- `{ip}` → {c} host")

    if shared_sigs:
        msg.append("\n*Signature condivise:*")
        for s, c in shared_sigs.most_common(5):
            msg.append(f"- `{s}` → {c} host")

    if shared_cats:
        msg.append("\n*Categorie condivise:*")
        for c, n in shared_cats.most_common(5):
            msg.append(f"- `{c}` → {n} host")

    if shared_ports:
        msg.append("\n*Porte condivise:*")
        for p, n in shared_ports.most_common(5):
            msg.append(f"- `{p}` → {n} host")

    msg.append("")

    # ---------------------------------------------------------
    # 7c. Campaign Summary Dashboard
    # ---------------------------------------------------------
    msg.append("📊 *Campaign Summary*")

    # Host correlati principali
    top_corr = [h for h, *_ in correlations[:3]]

    msg.append(f"- Target: `{target_ip}` ({', '.join(fp['ports']) or 'no-ports'})")
    msg.append(f"- Host correlati: {', '.join(top_corr) if top_corr else 'nessuno'}")
    msg.append(f"- Pattern: {', '.join(fp['patterns']) if fp.get('patterns') else 'nessuno'}")
    msg.append(f"- Porte comuni: {', '.join(fp['ports']) or 'nessuna'}")
    msg.append(f"- Cluster: {', '.join(labels) if labels else 'nessuno'}")
    msg.append("")

    # ---------------------------------------------------------
    # 7d. Campaign Risk Score
    # ---------------------------------------------------------
    msg.append("🔥 *Campaign Risk Score*")

    risk = 0

    # Numero host correlati
    risk += min(len(correlations) * 5, 20)

    # Pattern DNS
    if "53" in fp["ports"]:
        risk += 10

    # Porta interna 444
    if "444" in fp["ports"]:
        risk += 15

    # Internal-only
    if len(fp["ips"]) == 0:
        risk += 5

    # Signature condivise
    risk += min(len(fp["sigs"]) * 2, 10)

    # Normalizzazione
    risk = min(risk, 100)

    msg.append(f"- Score: *{risk}/100*")
    msg.append("")

    # ---------------------------------------------------------
    # 7f. Campaign Fingerprint (firma unica della campagna)
    # ---------------------------------------------------------
    msg.append("🧬 *Campaign Fingerprint*")

    # Componenti della fingerprint
    fp_ports = "-".join(sorted(fp["ports"])) if fp["ports"] else "NOPORT"
    fp_sigs = "-".join(sorted(fp["sigs"])) if fp["sigs"] else "NOSIG"
    fp_cats = "-".join(sorted(fp["cats"])) if fp["cats"] else "NOCAT"
    fp_labels = "-".join(sorted(labels)) if labels else "NOLABEL"
    fp_pattern = f"PAT{fp['pattern']}"

    fingerprint = f"{fp_ports}|{fp_sigs}|{fp_cats}|{fp_labels}|{fp_pattern}"

    msg.append(f"`{fingerprint}`")
    msg.append("")

    # ---------------------------------------------------------
    # 7e. Campaign Graph ASCII 2.0 (raggruppato)
    # ---------------------------------------------------------
    msg.append("🕸️ *Campaign Graph ASCII 2.0*")
    msg.append("```")

    # Nodo centrale
    msg.append(f"{target_ip}")
    msg.append("  ├── Ports: " + (", ".join(fp["ports"]) or "none"))
    msg.append("  ├── Signatures: " + (", ".join(fp["sigs"]) or "none"))
    msg.append("  └── Categories: " + (", ".join(fp["cats"]) or "none"))
    msg.append("")

    # Host correlati
    for host, *_ in correlations[:5]:
        fh = features[host]
        msg.append(f"{host}")
        msg.append("  ├── Ports: " + (", ".join(fh["ports"]) or "none"))
        msg.append("  ├── Signatures: " + (", ".join(fh["sigs"]) or "none"))
        msg.append("  └── Categories: " + (", ".join(fh["cats"]) or "none"))
        msg.append("")

    msg.append("```")
    msg.append("")

    # ---------------------------------------------------------
    # 8. Campaign Graph ASCII (multi‑host)
    # ---------------------------------------------------------
    msg.append("🕸️ *Campaign Graph ASCII*")

    # Costruzione nodi
    nodes = set()
    edges = []

    # Nodo centrale = target
    nodes.add(target_ip)

    for host, *_ in correlations:
        nodes.add(host)

        # IP esterni condivisi
        for ip in features[target_ip]["ips"] & features[host]["ips"]:
            nodes.add(ip)
            edges.append((host, ip))

        # Signature condivise
        for sig in features[target_ip]["sigs"] & features[host]["sigs"]:
            nodes.add(sig)
            edges.append((host, sig))

        # Categorie condivise
        for cat in features[target_ip]["cats"] & features[host]["cats"]:
            if cat:
                nodes.add(cat)
                edges.append((host, cat))

        # Porte condivise
        for port in features[target_ip]["ports"] & features[host]["ports"]:
            nodes.add(f"port:{port}")
            edges.append((host, f"port:{port}"))

    # ASCII rendering
    msg.append("```\nGRAPH:")
    for a, b in edges[:40]:  # limite hard
        msg.append(f"{a} --> {b}")
    msg.append("```")
    msg.append("")

    # ---------------------------------------------------------
    # 7b. Mini‑Story Multi‑Host (narrativa IR)
    # ---------------------------------------------------------
    msg.append("📖 *Mini‑Story Multi‑Host*")

    story = []

    # Host principali
    top_hosts = [h for h, *_ in correlations[:3]]

    # Target summary
    story.append(
        f"L’host `{target_ip}` mostra un comportamento dominato da traffico interno "
        f"e DNS, con porte principali {', '.join(fp['ports']) or 'nessuna porta rilevante'}."
    )

    # Host 1
    if len(top_hosts) > 0:
        h1 = top_hosts[0]
        f1 = features[h1]
        story.append(
            f"L’host `{h1}` è il più correlato: condivide signature, categorie "
            f"e parte del pattern di traffico. Mostra {len(f1['events'])} eventi rilevanti."
        )

    # Host 2
    if len(top_hosts) > 1:
        h2 = top_hosts[1]
        f2 = features[h2]
        story.append(
            f"L’host `{h2}` presenta traffico simile, in particolare su porte "
            f"{', '.join(f2['ports']) or 'nessuna porta'} e con pattern compatibile."
        )

    # Host 3
    if len(top_hosts) > 2:
        h3 = top_hosts[2]
        f3 = features[h3]
        story.append(
            f"L’host `{h3}` mostra un comportamento più debole ma comunque "
            f"compatibile con la campagna, con {len(f3['events'])} eventi analizzati."
        )

    # Pattern generali
    if "53" in fp["ports"]:
        story.append("Il traffico DNS è un elemento ricorrente nella campagna.")
    if "444" in fp["ports"]:
        story.append("La porta 444 appare come vettore interno comune.")
    if any(ip.startswith("149.154.") for ip in fp["ips"]):
        story.append("È presente traffico verso infrastrutture Telegram.")
    if len(fp["ips"]) == 0:
        story.append("Il target non comunica con IP esterni: comportamento interno-only.")

    # Conclusione
    story.append(
        "Nel complesso, la campagna mostra un pattern interno-dominante con "
        "condivisione di signature e porte tra più host, suggerendo un cluster "
        "di attività correlate piuttosto che un evento isolato."
    )

    for line in story:
        msg.append(f"- {line}")

    msg.append("")

    # ---------------------------------------------------------
    # 8. Mini‑Timeline
    # ---------------------------------------------------------
    msg.append("⏱️ *Mini‑Timeline Multi‑Host*")

    for host, *_ in correlations[:3]:
        msg.append(f"\n`{host}`:")
        for ev in features[host]["events"]:
            sig = normalize_signature(ev.get("signature") or ev.get("alert", {}).get("signature", ""))
            src = ev.get("src_ip")
            dst = ev.get("dest_ip")
            port = ev.get("dest_port")
            msg.append(f"- {sig}  {src} → {dst}:{port}")

    msg.append("")

    # ---------------------------------------------------------
    # 9. Executive Summary
    # ---------------------------------------------------------
    msg.append("📌 *Executive Summary*")
    msg.append(
        f"L’host `{target_ip}` è stato analizzato con correlazione avanzata, "
        "cluster behavior, pivot intelligence, mini‑graph e mini‑timeline "
        "su un dataset limitato e sicuro (2000 eventi Suricata).\n"
    )

    return "\n".join(msg)

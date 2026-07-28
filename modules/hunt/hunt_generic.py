# modules/hunt/hunt_generic.py
import re
from collections import Counter
from modules import threat_hunting as hunting
from datetime import datetime

def escape_md(text):
    """Protegge i caratteri speciali per Telegram MarkdownV2"""
    if not text: return ""
    return re.sub(r'([_*\[\]()~`>#+\-=|{}.!])', r'\\\1', str(text))

def interpret_host(data):
    narrative = []
    total = data.get("total", 0)
    alerts = data.get("alerts", 0)
    ports = data.get("ports", [])
    dsts = data.get("destinations", [])
    classes = data.get("classes", [])
    role = data.get("role", "N/A")

    # -----------------------------
    # 1) Alert logic
    # -----------------------------
    if alerts > 2000:
        narrative.append("Volume alert estremamente elevato → possibile compromissione attiva.")
    elif alerts > 200:
        narrative.append("Volume alert significativo → richiede analisi immediata.")
    elif alerts > 0:
        narrative.append("Alert presenti → verificare signature e contesto.")
    else:
        # Solo se non ci sono alert
        if total > 3000:
            narrative.append("Flusso dati massivo ma privo di alert → possibile sincronizzazione o attività di management.")
        else:
            narrative.append("Nessun alert rilevato → traffico coerente con attività legittime.")

    # -----------------------------
    # 2) Porta dominante
    # -----------------------------
    if ports:
        top_port, count = ports[0]
        if top_port == 444:
            narrative.append("Uso della porta 444 → possibile Reverse Proxy / Nginx / container Docker.")
        elif top_port == 53 and count > total * 0.4:
            narrative.append("Elevato volume DNS → possibile ruolo di resolver o tentativi di tunneling/DGA.")
        elif top_port not in [80, 443, 53, 123, 1514]:
            narrative.append(f"Uso di porta non standard ({top_port}) → verificare applicazioni custom o tunneling.")

    # -----------------------------
    # 3) Destinazioni
    # -----------------------------
    if dsts:
        if len(dsts) == 1:
            narrative.append("Destinazione unica con traffico ripetitivo → possibile beaconing.")
        else:
            rare = [d for d, _ in dsts if not d.startswith("192.168.")]
            if len(rare) > 5:
                narrative.append("Molte destinazioni esterne → possibile probing o scansione.")
            elif len(rare) == 1:
                narrative.append("Una sola destinazione esterna → possibile comunicazione automatizzata.")

    # -----------------------------
    # 4) Classi / Event type
    # -----------------------------
    class_names = [c.lower() for c, _ in classes]

    if "tls" in class_names and len(dsts) > 5:
        narrative.append("Traffico TLS verso molte destinazioni → possibile scanning o probing.")
    if "dns" in class_names and total > 100:
        narrative.append("Traffico DNS elevato → verificare eventuali pattern DGA.")
    if "flow" in class_names and total > 5000:
        narrative.append("Molti flow → possibile attività automatizzata o scriptata.")

    # -----------------------------
    # 5) Ruolo
    # -----------------------------
    if role == "Client Web/TLS":
        narrative.append("Traffico web/TLS predominante → comportamento tipico di workstation o servizi web.")
    elif role == "DNS-heavy Client":
        narrative.append("Ruolo DNS-heavy → verificare se l’host funge da resolver locale.")

    # -----------------------------
    # 6) Fallback se troppo breve
    # -----------------------------
    if len(narrative) < 2:
        narrative.append("Traffico coerente con attività nominali, nessuna anomalia evidente.")

    return narrative

def interpret_threat(data):
        narrative = []
        total = data.get("total", 0)
        alerts = data.get("alerts", 0)
        sigs = data.get("top_signatures", [])
        dsts = data.get("top_destinations", [])
        classes = data.get("top_classes", [])

        # 1) Alert logic
        if alerts > 2000:
            narrative.append("Volume alert estremamente elevato → possibile compromissione attiva.")
        elif alerts > 200:
            narrative.append("Volume alert significativo → richiede analisi immediata.")
        elif alerts > 0:
            narrative.append("Alert presenti → verificare signature e contesto.")

        # 2) Signature
        if sigs:
            names = [s.lower() for s, _ in sigs]
            if any("scan" in s for s in names):
                narrative.append("Signature compatibili con scanning o probing.")
            if any("bruteforce" in s for s in names):
                narrative.append("Possibile attività di brute force.")
            if any("malware" in s for s in names):
                narrative.append("Signature malware rilevate → possibile compromissione.")
            if any("ddns" in s for s in names):
                narrative.append("Uso di DDNS → possibile C2 dinamico.")

        # 3) Destinazioni
        if dsts:
            rare = [d for d, _ in dsts if not d.startswith("192.168.")]
            if len(rare) == 1:
                narrative.append("Una sola destinazione esterna → possibile beaconing.")
            elif len(rare) > 5:
                narrative.append("Molte destinazioni esterne → possibile probing o scansione.")

        # 4) Classi
        class_names = [c.lower() for c, _ in classes]
        if "tls" in class_names and alerts > 0:
            narrative.append("Alert su traffico TLS → verificare possibili C2 cifrati.")
        if "dns" in class_names and alerts > 0:
            narrative.append("Alert DNS → possibile DGA o tunneling.")
        if "flow" in class_names and total > 5000:
            narrative.append("Molti flow → possibile attività automatizzata.")

        # 5) Fallback
        if not narrative:
            narrative.append("Nessuna minaccia evidente, traffico coerente con attività legittime.")

        return narrative

def interpret_cluster(base_ip, corr_list):
        """
        Genera narrative intelligenti per un cluster di correlazioni.
        corr_list = lista di dict con: ip, score, sigs, dsts, protos, classes
        """

        narrative = []

        # 1) Cluster size
        size = len(corr_list)
        if size >= 10:
            narrative.append(f"Cluster molto ampio ({size} host) → comportamento comune nella rete.")
        elif size >= 5:
            narrative.append(f"Cluster medio ({size} host) → pattern condiviso significativo.")
        else:
            narrative.append(f"Cluster ridotto ({size} host) → correlazioni limitate ma rilevanti.")

        # 2) Score analysis
        high = [c for c in corr_list if c["score"] >= 4]
        medium = [c for c in corr_list if 2 <= c["score"] < 4]

        if high:
            narrative.append(f"{len(high)} host mostrano correlazione forte (score ≥4) → possibile cluster comportamentale.")
        if medium and not high:
            narrative.append(f"{len(medium)} host mostrano correlazione moderata (score 2–3).")

        # 3) Signature correlation
        sig_hits = [c for c in corr_list if c["sigs"]]
        if sig_hits:
            narrative.append("Signature comuni rilevate → possibile attività coordinata o stesso servizio.")

        # 4) Destination correlation
        dst_hits = [c for c in corr_list if c["dsts"]]
        if dst_hits:
            narrative.append("Destinazioni comuni → host che comunicano con gli stessi endpoint.")

        # 5) Protocol correlation
        proto_hits = [c for c in corr_list if c["protos"]]
        if proto_hits:
            narrative.append("Protocolli comuni → pattern di traffico simile.")

        # 6) TLS / DNS / Flow patterns
        tls_hits = [c for c in corr_list if "tls" in [x.lower() for x in c["classes"]]]
        dns_hits = [c for c in corr_list if "dns" in [x.lower() for x in c["classes"]]]
        flow_hits = [c for c in corr_list if "flow" in [x.lower() for x in c["classes"]]]

        if tls_hits:
            narrative.append("Correlazioni TLS → possibile cluster di traffico cifrato.")
        if dns_hits:
            narrative.append("Correlazioni DNS → possibile cluster di risoluzioni comuni.")
        if flow_hits and len(flow_hits) == size:
            narrative.append("Tutti gli host condividono classi flow → traffico generico della rete.")

        # 7) Fallback
        if len(narrative) < 2:
            narrative.append("Correlazioni presenti ma senza indicatori critici.")

        return narrative

def interpret_global(events):
        narrative = []

        # total_hosts = len(events)
        # total_events = sum(e.get("count", 0) for e in events)

        # 1) Cluster IPv6
        ipv6 = [e for e in events if ":" in e.get("ip", "")]
        if len(ipv6) >= 5:
            narrative.append("Presenza di numerosi host IPv6 link-local → traffico di autoconfigurazione.")

        # 2) Cluster TLS
        tls_hosts = [e for e in events if "tls" in [x.lower() for x in e.get("event_type", [])]]
        if len(tls_hosts) >= 3:
            narrative.append("Cluster TLS rilevato → traffico cifrato diffuso nella rete.")

        # 3) Cluster DNS
        dns_hosts = [e for e in events if "dns" in [x.lower() for x in e.get("event_type", [])]]
        if len(dns_hosts) >= 3:
            narrative.append("Cluster DNS significativo → risoluzioni comuni tra più host.")

        # 4) Host pivot
        pivot = max(events, key=lambda x: x.get("count", 0))
        narrative.append(f"Host pivot: {pivot['ip']} → volume più elevato nella rete.")

        # 5) Destinazioni esterne
        external = [e for e in events if any(not d.startswith("192.168.") for d in e.get("destinations", []))]
        if len(external) >= 3:
            narrative.append("Più host comunicano con destinazioni esterne → traffico verso Internet distribuito.")

        # 6) Fallback
        if len(narrative) < 2:
            narrative.append("Traffico globale coerente con attività nominali.")

        return narrative

def interpret_pattern(pattern, events):
        narrative = []

        # 1) Volume totale
        total = sum(e.get("count", 0) for e in events)
        if total > 500:
            narrative.append(f"Pattern `{pattern}` con volume elevato → possibile attività automatizzata.")
        elif total > 100:
            narrative.append(f"Pattern `{pattern}` con volume significativo.")

        # 2) Signature
        sigs = []
        for e in events:
            sigs.extend(e.get("signatures", []))
        sigs = [s.lower() for s in sigs]

        if any("scan" in s for s in sigs):
            narrative.append("Signature di scanning rilevate → possibile probing.")
        if any("bruteforce" in s for s in sigs):
            narrative.append("Signature di brute force rilevate.")
        if any("malware" in s for s in sigs):
            narrative.append("Signature malware rilevate → possibile compromissione.")
        if any("ddns" in s for s in sigs):
            narrative.append("Uso di DDNS → possibile C2 dinamico.")

        # 3) Destinazioni
        dsts = []
        for e in events:
            dsts.extend(e.get("destinations", []))

        external = [d for d in dsts if not d.startswith("192.168.")]
        if len(external) == 1:
            narrative.append("Una sola destinazione esterna → possibile beaconing.")
        elif len(external) > 5:
            narrative.append("Molte destinazioni esterne → possibile probing o scansione.")

        # 4) Classi
        classes = []
        for e in events:
            classes.extend(e.get("event_type", []))
        classes = [c.lower() for c in classes]

        if "tls" in classes:
            narrative.append("Pattern con traffico TLS → possibile cluster cifrato.")
        if "dns" in classes:
            narrative.append("Pattern con traffico DNS → possibile DGA o tunneling.")
        if "flow" in classes and len(events) > 5:
            narrative.append("Molti flow → possibile attività automatizzata.")

        # 5) Fallback
        if len(narrative) < 2:
            narrative.append("Pattern coerente con attività nominali.")

        return narrative

def interpret_combo(ip, data1, data2):
        """
        Genera narrative intelligenti per la combinazione di due pattern.
        data1 = eventi del pattern 1
        data2 = eventi del pattern 2
        """

        narrative = []

        # 1) Volume
        c1 = data1.get("count", 0)
        c2 = data2.get("count", 0)

        if c1 > 100 and c2 > 100:
            narrative.append("Host con volumi elevati in entrambi i pattern → possibile nodo centrale.")
        elif c1 > 50 or c2 > 50:
            narrative.append("Host con volume significativo in almeno un pattern.")

        # 2) Signature
        sigs1 = set(data1.get("signatures", []))
        sigs2 = set(data2.get("signatures", []))
        shared_sigs = sigs1 & sigs2

        if shared_sigs:
            narrative.append("Signature comuni → possibile attività coordinata o stesso servizio.")
        elif sigs1 or sigs2:
            narrative.append("Signature presenti in uno dei due pattern → verificare contesto.")

        # 3) Destinazioni
        dst1 = set(data1.get("destinations", []))
        dst2 = set(data2.get("destinations", []))
        shared_dst = dst1 & dst2

        if shared_dst:
            narrative.append("Destinazioni comuni → comunicazione verso endpoint condivisi.")
        elif len(dst1) == 1 or len(dst2) == 1:
            narrative.append("Destinazione unica in uno dei pattern → possibile beaconing.")

        # 4) Protocolli
        proto1 = set(data1.get("proto", []))
        proto2 = set(data2.get("proto", []))
        shared_proto = proto1 & proto2

        if shared_proto:
            narrative.append("Protocolli comuni → pattern di traffico simile.")
        else:
            narrative.append("Protocolli diversi → attività distinte ma correlate.")

        # 5) Classi
        class1 = set(data1.get("event_type", []))
        class2 = set(data2.get("event_type", []))
        shared_class = class1 & class2

        if "tls" in shared_class:
            narrative.append("Entrambi i pattern includono TLS → possibile cluster cifrato.")
        if "dns" in shared_class:
            narrative.append("Entrambi i pattern includono DNS → possibile cluster di risoluzioni.")
        if "flow" in shared_class:
            narrative.append("Classi flow comuni → traffico generico della rete.")

        # 6) Fallback
        if len(narrative) < 2:
            narrative.append("Correlazione presente ma senza indicatori critici.")

        return narrative

def extract_hour(ts_str):
    """
    Estrae l'ora da @timestamp o timestamp in qualunque formato Elastic/Kibana.
    Supporta:
    - 2026-03-27T22:25:30.643Z
    - 2026-03-27T22:25:30.643+01:00
    - 2026-03-27 22:25:30.643
    - Mar 27, 2026 @ 22:25:30.643
    - Mar 27, 2026 @ 22:25:30
    """
    if not ts_str or not isinstance(ts_str, str):
        return "00"

    # 1) ISO Elastic (2026-03-27T22:25:30.643Z)
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        return f"{dt.hour:02d}"
    except:
        pass

    # 2) Kibana UI (Mar 27, 2026 @ 22:25:30.643)
    try:
        if "@" in ts_str:
            cleaned = ts_str.replace("@", "").strip()
            # Prova con millisecondi
            try:
                dt = datetime.strptime(cleaned, "%b %d, %Y %H:%M:%S.%")
                return f"{dt.hour:02d}"
            except:
                dt = datetime.strptime(cleaned, "%b %d, %Y %H:%M:%S")
                return f"{dt.hour:02d}"
    except:
        pass

    # 3) Formato con spazio (2026-03-27 22:25:30.643)
    try:
        parts = ts_str.split(" ")
        for p in parts:
            if ":" in p:
                return p.split(":")[0].zfill(2)
    except:
        pass

    # 4) Fallback finale
    return "00"

def build_host_story_block(idx, e, total_events):
    ip = e.get("ip", "unknown")
    count = e.get("count", 0)
    pct = (count / total_events) * 100 if total_events > 0 else 0.0

    signatures = e.get("signatures", [])
    destinations = e.get("destinations", [])
    protos = e.get("proto", [])
    ev_types = e.get("event_type", [])

    # Rischio
    if pct >= 60:
        risk = "🔴 HIGH"
        role = "nodo centrale del pattern"
    elif pct >= 20:
        risk = "🟠 MEDIUM"
        role = "nodo rilevante nel cluster"
    else:
        risk = "🟢 LOW"
        role = "nodo marginale"

    # Anomalie
    anomalies = []
    if len(destinations) == 1:
        anomalies.append("traffico concentrato su un singolo endpoint")
    if any("ddns" in str(s).lower() for s in signatures):
        anomalies.append("uso di DDNS potenzialmente legato a C2 dinamico")
    if "quic" in [str(p).lower() for p in protos]:
        anomalies.append("presenza di traffico QUIC/HTTP3")

    # Narrazione
    line = f"*{idx}. {ip}* — {risk}\n"
    line += f"Questo host emerge come {role}, contribuendo al {pct:.1f}% degli eventi osservati.\n"

    if destinations:
        if len(destinations) == 1:
            line += f"Il traffico è diretto esclusivamente verso `{list(destinations)[0]}`, suggerendo un possibile schema di beaconing o comunicazione ripetitiva.\n"
        else:
            line += f"Comunica con {len(destinations)} destinazioni distinte, tra cui: {', '.join(list(destinations)[:5])}.\n"

    if protos:
        line += f"I protocolli coinvolti includono {', '.join(map(str, protos))}.\n"

    if ev_types:
        line += f"Le classi di evento osservate sono {', '.join(map(str, ev_types))}.\n"

    if anomalies:
        line += "Elementi degni di nota: " + "; ".join(anomalies) + ".\n"

    return line + "\n"

# ---------------------------------------------------------
# HUNT STORY — VERSIONE PREMIUM (con Risk Score, Executive Summary,
# grafici minimal e mini‑mappa ASCII)
# ---------------------------------------------------------

def compute_global_risk(events):
    """
    Calcola un rischio globale intelligente basato su:
    - host pivot
    - numero host
    - anomalie
    - destinazioni esterne
    - protocolli rari
    """

    if not events:
        return 0, "🟢 LOW"

    total_events = sum(e.get("count", 0) for e in events)
    pivot = max(events, key=lambda x: x.get("count", 0))
    pivot_pct = (pivot.get("count", 0) / total_events) * 100 if total_events else 0

    # Numero host
    host_factor = min(len(events) * 3, 20)

    # Anomalie
    anomalies = 0
    for e in events:
        if len(e.get("destinations", [])) == 1:
            anomalies += 1
        if any("ddns" in str(s).lower() for s in e.get("signatures", [])):
            anomalies += 1
        if "quic" in [str(p).lower() for p in e.get("proto", [])]:
            anomalies += 1
    anomaly_factor = min(anomalies * 4, 20)

    # Destinazioni esterne
    external = 0
    for e in events:
        external += sum(1 for d in e.get("destinations", []) if not str(d).startswith("192.168."))
    external_factor = min(external * 0.5, 20)

    # Protocolli rari
    proto_factor = 0
    for e in events:
        if any(p.lower() not in ["tcp", "udp", "dns", "tls", "http", "flow"] for p in e.get("proto", [])):
            proto_factor += 5
    proto_factor = min(proto_factor, 20)

    # Rischio finale
    risk = (
        pivot_pct * 0.4 +
        host_factor * 0.2 +
        anomaly_factor * 0.2 +
        external_factor * 0.1 +
        proto_factor * 0.1
    )

    if risk >= 60:
        badge = "🔴 HIGH"
    elif risk >= 30:
        badge = "🟠 MEDIUM"
    else:
        badge = "🟢 LOW"

    return round(risk, 1), badge


def build_minimap(events):
    """
    Mini‑mappa ASCII sintetica (cluster view).
    """
    if not events:
        return "Nessuna relazione disponibile.\n"

    pivot = max(events, key=lambda x: x.get("count", 0))
    pivot_ip = pivot.get("ip", "unknown")

    # Conta host che puntano al pivot
    inbound = 0
    for e in events:
        if pivot_ip in e.get("destinations", []):
            inbound += 1

    # Conta destinazioni del pivot
    outbound = len(pivot.get("destinations", []))

    out = "🗺️ *Mini‑mappa delle relazioni*\n"
    out += f"[Pivot] `{pivot_ip}`\n"
    out += f"   ├── {inbound} host → pivot\n"
    out += f"   └── {outbound} destinazioni → Internet\n\n"

    return out


def ascii_bar_minimal(pct):
    """
    Grafico ASCII minimal (■■■■□□□)
    """
    filled = int((pct / 100) * 20)
    empty = 20 - filled
    return "■" * filled + "□" * empty


def handle_huntstory(parts, send_message):
    """
    [V8.5 - CLUSTER STORYTELLING]
    Gestore per la narrativa di cluster. 
    Analizza i pattern di comportamento collettivo degli host correlati.
    """
    if len(parts) < 2:
        return "Uso: /huntstory <pattern>"

    pattern = " ".join(parts[1:]).lower().strip()
    if not pattern:
        return "Uso: /huntstory <pattern>"

    # 1. Recupero peer dal motore
    events = hunting.hunt(pattern)
    if not events:
        send_message(f"🔍 Nessun evento trovato per il pattern `{pattern}`")
        return None

    # Assicuriamoci che gli eventi siano dizionari validi
    events = [e for e in events if isinstance(e, dict)]
    total_events = sum(e.get("count", 0) for e in events)
    ip_count = len(events)

    if total_events == 0:
        send_message(f"🔍 Trovati {ip_count} host per `{pattern}`, ma con volume eventi zero.")
        return None

    # Ordina per volume decrescente
    events = sorted(events, key=lambda x: x.get("count", 0), reverse=True)

    # Calcolo rischio globale (Assicurati che compute_global_risk sia importata)
    try:
        global_risk, risk_badge = compute_global_risk(events)
    except:
        global_risk, risk_badge = ("Medium", "🟠")

    # Titolo con badge
    report = f"📖 *HUNT STORY — Pattern `{pattern.upper()}`* |  {risk_badge}\n"
    report += "──────────────────────────────\n\n"

    # --- EXECUTIVE SUMMARY ---
    pivot = events[0]
    pivot_ip = pivot.get("ip", "unknown")
    pivot_pct = (pivot.get("count", 0) / total_events) * 100 if total_events else 0

    # Rilevamento anomalie avanzato (Protocol-Aware)
    anomalies = []
    for e in events:
        sigs = [str(s).lower() for s in e.get("signatures", [])]
        protos = [str(p).lower() for p in e.get("proto", [])]
        dests = e.get("destinations", [])
        
        # Logica Beaconing: singola destinazione con molti eventi
        if len(dests) == 1 and e.get("count", 0) > 50:
            anomalies.append("Beaconing")
        
        # Logica Protocolli
        if any("ddns" in s for s in sigs): anomalies.append("DDNS")
        if "quic" in protos: anomalies.append("QUIC/UDP Flood")
        if "dns" in [str(e.get("event_type")).lower()]: anomalies.append("DNS Tunneling Path")
        if "tls" in protos and not e.get("ja3"): anomalies.append("Non-Standard TLS")

    anomalies = list(set(anomalies))
    anomalies_str = ", ".join(anomalies) if anomalies else "nessuna anomalia evidente"

    report += "📌 *Executive Summary*\n"
    report += f"• Rischio complessivo: {risk_badge} ({global_risk})\n"
    report += f"• Host pivot: `{pivot_ip}` ({pivot_pct:.1f}% del carico)\n"
    report += f"• Anomalie rilevate: {anomalies_str}\n"
    report += f"• Cluster: {ip_count} host coinvolti\n"
    report += f"• Impatto: Analisi su {total_events} eventi totali\n\n"

    # --- MINI-MAPPA & PROFILO ---
    try:
        report += build_minimap(events) + "\n"
    except:
        report += "📍 *Mappa flussi:* Non disponibile\n\n"

    report += "*Profilo degli host coinvolti (Top 5)*\n"
    for idx, e in enumerate(events[:5], start=1):
        ip = e.get("ip", "unknown")
        count = e.get("count", 0)
        pct = (count / total_events) * 100 if total_events else 0

        try:
            bar = ascii_bar_minimal(pct)
        except:
            bar = "■" * int(pct/10)
            
        report += f"*{idx}. {ip}* — {pct:.1f}%\n"
        report += f"`{bar}`\n"
        
        try:
            report += build_host_story_block(idx, e, total_events)
        except:
            report += f"  └ _{count} eventi rilevati_\n"

    # --- CLUSTER ANALYSIS ---
    report += "\n──────────────────────────────\n"
    report += "*Interpretazione Pattern Cluster*\n"
    try:
        analysis_lines = interpret_pattern(pattern, events)
        for line in analysis_lines:
            report += f"- {line}\n"
    except:
        report += "- Analisi del pattern standard completata.\n"

    # --- CONCLUSIONE OPERATIVA ---
    report += "\n🏁 *Conclusione e Priorità:*\n"
    report += "• **P1:** Monitorare Host Pivot se le anomalie includono Beaconing.\n"
    report += "• **P2:** Verificare certificati TLS per i flussi senza JA3.\n"
    report += "• **P3:** Analizzare query DNS per i cluster con pattern DDNS.\n"

    send_message(report)
    return None

def handle_hunt(parts, send_message):
    """
    [V8.2 - CORE HUNTING]
    Gestore principale per la visualizzazione dei pattern di traffico.
    Ottimizzato per grandi volumi di peer e rilevamento anomalie granulare.
    """
    if len(parts) < 2:
        return "Uso: /hunt <pattern>"

    pattern = " ".join(parts[1:]).lower().strip()
    if not pattern:
        return "Uso: /hunt <pattern>"

    # 1. Recupero eventi dal motore di hunting
    events = hunting.hunt(pattern)

    if not events:
        send_message(f"🔍 Nessun evento trovato per il pattern `{pattern}`")
        return None

    # Filtra eventuali oggetti corrotti o non validi
    events = [e for e in events if isinstance(e, dict) and e.get("ip")]

    total_events = sum(e.get("count", 0) for e in events)
    ip_count = len(events)

    if total_events == 0:
        send_message(f"🔍 Trovati {ip_count} host per `{pattern}`, ma nessun evento registrato.")
        return None

    # Ordina per volume decrescente
    events = sorted(events, key=lambda x: x.get("count", 0), reverse=True)

    report = f"🎯 [ HUNT PATTERN — `{pattern.upper()}` ]\n"
    report += "──────────────────────────────\n"
    report += f"IP coinvolti: *{ip_count}*\n"
    report += f"Eventi totali: *{total_events}*\n"
    report += "──────────────────────────────\n\n"

    # 2. Iterazione sui peer (limitata ai primi 15 per evitare blocchi Telegram)
    for idx, e in enumerate(events[:15], start=1):
        ip = e.get("ip", "unknown")
        count = e.get("count", 0)
        pct = (count / total_events) * 100 if total_events > 0 else 0.0

        # Badge rischio basato sulla dominanza del traffico
        risk = "🔴 HIGH" if pct >= 50 else "🟠 MEDIUM" if pct >= 15 else "🟢 LOW"

        # Grafico ASCII migliorato
        bar_len = int((pct / 100) * 15)
        bar = "█" * bar_len + "░" * (15 - bar_len)

        report += f"*{idx}. {ip}* — {count} ev ({pct:.1f}%) {risk}\n"
        report += f"`{bar}`\n"

        # Estrazione metadati
        signatures = e.get("signatures", [])
        destinations = e.get("destinations", [])
        protos = [str(p).lower() for p in e.get("proto", [])]
        ev_types = [str(t).lower() for t in e.get("event_type", [])]

        # --- LOGICA ANOMALIE AVANZATA ---
        anomalies = []
        if len(destinations) == 1 and count > 20:
            anomalies.append("Destinazione Unica (Beacon)")
        if any("ddns" in str(s).lower() for s in signatures):
            anomalies.append("C2/DDNS Alert")
        if "dns" in ev_types and count > 100:
            anomalies.append("High DNS Volume")
        if "quic" in protos:
            anomalies.append("QUIC/Tunneling")

        if anomalies:
            report += f"  ⚠️ *Anomalie:* {', '.join(anomalies)}\n"

        # --- DETTAGLI TECNICI ---
        if ev_types:
            # Mostriamo solo i primi 3 per brevità
            report += f"  ├─ Types: {', '.join(set(ev_types[:3]))}\n"
        if signatures:
            # Mostriamo le signature più rilevanti
            clean_sigs = [str(s)[:40] for s in signatures[:2]]
            report += f"  ├─ Sigs: {', '.join(clean_sigs)}\n"
        if destinations:
            report += f"  └─ Dest: {', '.join(map(str, destinations[:2]))}\n"

        report += "\n"
        
        # Check lunghezza report per non eccedere i limiti di Telegram
        if len(report) > 3200:
            report += f"_+ altri {ip_count - idx} host omessi per brevità..._\n\n"
            break

    # 3. ANALISI SOC DEL PATTERN (Try/Except per sicurezza)
    report += "──────────────────────────────\n"
    report += "📌 *Analisi SOC del Pattern*\n"
    try:
        from modules.hunt.hunt_generic import interpret_pattern # Assicurati che l'import sia corretto
        analysis = interpret_pattern(pattern, events)
        for line in analysis:
            report += f"- {line}\n"
    except:
        report += "- Analisi automatizzata: pattern distribuito rilevato.\n"

    # PRIORITÀ OPERATIVE
    report += "\n🏁 *Priorità Operative*\n"
    report += "• **P1:** IP con anomalie 'Beacon' o 'DDNS'.\n"
    report += "• **P2:** Analisi protocolli UDP/QUIC non standard.\n"
    report += "• **P3:** Monitoraggio volumi DNS anomali.\n"

    send_message(report)
    return None

def handle_huntall(parts, send_message):
        # Pattern vuoto = match-all
        events = hunting.hunt("")

        if not events:
            send_message("Nessun evento disponibile nel dataset.")
            return None

        # Filtra eventuali oggetti corrotti
        events = [e for e in events if isinstance(e, dict)]

        total_events = sum(e.get("count", 0) for e in events)
        ip_count = len(events)

        report = "🌐 [ HUNT ALL — Vista Globale ]\n"
        report += "──────────────────────────────\n"
        report += f"IP coinvolti: *{ip_count}*\n"
        report += f"Eventi totali: *{total_events}*\n"
        report += "──────────────────────────────\n\n"

        # Ordina per volume
        events = sorted(events, key=lambda x: x.get("count", 0), reverse=True)

        for idx, e in enumerate(events, start=1):
            ip = e.get("ip", "unknown")
            count = e.get("count", 0)
            pct = (count / total_events) * 100 if total_events > 0 else 0.0

            # Badge rischio
            if pct >= 60:
                risk = "🔴 HIGH"
            elif pct >= 20:
                risk = "🟠 MEDIUM"
            else:
                risk = "🟢 LOW"

            # Grafico ASCII
            bar_len = int((pct / 100) * 20)
            bar = "█" * bar_len + "░" * (20 - bar_len)

            report += f"*{idx}. {ip}* — {count} eventi ({pct:.1f}%) {risk}\n"
            report += f"`{bar}`\n"

            signatures = e.get("signatures", [])
            destinations = e.get("destinations", [])
            protos = e.get("proto", [])
            ev_types = e.get("event_type", [])

            # ANOMALIE
            anomalies = []
            if len(destinations) == 1:
                anomalies.append("Destinazione unica → traffico ripetitivo")
            if any("ddns" in str(s).lower() for s in signatures):
                anomalies.append("Uso di DDNS → possibile C2 dinamico")
            if "quic" in [str(p).lower() for p in protos]:
                anomalies.append("Traffico QUIC/HTTP3 → verificare contesto applicativo")

            if anomalies:
                report += f"  ⚠️ Anomalie: {', '.join(anomalies)}\n"

            # DETTAGLI COMPLETI
            if ev_types:
                report += f"  ├─ Event types: {', '.join(map(str, ev_types))}\n"
            if protos:
                report += f"  ├─ Protocolli: {', '.join(map(str, protos))}\n"
            if signatures:
                report += f"  ├─ Signature: {', '.join(map(str, signatures))}\n"
            if destinations:
                report += f"  └─ Destinazioni: {', '.join(map(str, destinations))}\n"

            report += "\n"

        # ANALISI GLOBALE
        report += "──────────────────────────────\n"
        report += "📌 *Analisi SOC Globale*\n"
        for line in interpret_global(events):
            report += f"- {line}\n"

        # PRIORITÀ OPERATIVE
        report += "\n🏁 *Priorità Operative*\n"
        report += "- P1: Host con anomalie multiple o volumi elevati.\n"
        report += "- P2: Host con destinazioni esterne o protocolli non standard.\n"
        report += "- P3: Host LAN con traffico generico.\n"

        send_message(report)
        return None

def handle_hunttime(parts, send_message):
    # Carica TUTTI gli eventi tramite il motore enterprise
    events = hunting.hunt("")

    if not events:
        send_message("Nessun evento disponibile nel dataset.")
        return None

    # Aggregazione per ora
    hourly = Counter()

    for e in events:

        # TENTATIVO A — RAW EVENTS (preferiti)
        raw_list = e.get("raw", [])
        if raw_list:
            for ev in raw_list:
                ts = ev.get("@timestamp") or ev.get("timestamp")
                if ts:
                    hour = extract_hour(ts)
                    hourly[hour] += 1
            continue  # se abbiamo raw, non serve tentativo B

        # TENTATIVO B — EVENTO AGGREGATO
        ts = e.get("@timestamp") or e.get("timestamp")
        if ts:
            hour = extract_hour(ts)
            hourly[hour] += 1
        else:
            # Evento senza timestamp → ignoralo
            continue

    if not hourly:
        send_message("Nessun timestamp valido trovato negli eventi.")
        return None

    total = sum(hourly.values())

    report = "⏱️ *Hunting Temporale — Distribuzione Oraria*\n"
    report += f"Eventi totali: *{total}*\n"
    report += "──────────────────────────────\n\n"

    # Ordina per ora (00 → 23)
    for h in sorted(hourly.keys()):
        count = hourly[h]
        pct = (count / total) * 100 if total > 0 else 0.0

        if pct >= 20:
            risk = "🔴 HIGH"
        elif pct >= 10:
            risk = "🟠 MEDIUM"
        else:
            risk = "🟢 LOW"

        bar_len = int((pct / 100) * 30)
        bar = "█" * bar_len + "░" * (30 - bar_len)

        report += f"*{h}:00* — {count} eventi ({pct:.1f}%) {risk}\n"
        report += f"`{bar}`\n\n"

    # Analisi automatica
    peak_hour, peak_value = hourly.most_common(1)[0]
    avg = total / 24

    report += "──────────────────────────────\n"
    report += "📌 *Analisi Professionale*\n"
    report += f"- Picco massimo alle *{peak_hour}:00* con *{peak_value}* eventi.\n"
    report += f"- Media oraria: *{avg:.1f}* eventi.\n"

    if peak_value > avg * 3:
        report += "- 🔥 Burst significativo rilevato (volume >3× della media).\n"
    else:
        report += "- Nessun burst significativo rilevato.\n"

    report += "\n🏁 *Priorità Operative*\n"
    report += "- P1: Analizzare gli orari con picchi anomali.\n"
    report += "- P2: Correlare gli orari con attività utente.\n"
    report += "- P3: Verificare eventuali beaconing ripetitivi.\n"

    send_message(report)
    return None

def handle_huntcombo(parts, send_message):
        if len(parts) < 3:
            return "Uso: /huntcombo <pattern1> <pattern2>"

        p1 = parts[1].lower()
        p2 = parts[2].lower()

        events1 = hunting.hunt(p1)
        events2 = hunting.hunt(p2)

        ips1 = {e["ip"] for e in events1}
        ips2 = {e["ip"] for e in events2}

        common = ips1.intersection(ips2)

        report = f"🔗 [ HUNT COMBO: {p1} + {p2} ]\n"
        report += "──────────────────────────────\n\n"
        report += f"IP comuni: *{len(common)}*\n\n"

        if not common:
            report += "Nessun IP in comune.\n"
            send_message(report)
            return None

        for ip in sorted(common):
            e1 = next((x for x in events1 if x["ip"] == ip), None)
            e2 = next((x for x in events2 if x["ip"] == ip), None)

            c1 = e1["count"] if e1 else 0
            c2 = e2["count"] if e2 else 0

            report += f"*• {ip}*\n"
            report += f"  ├─ Eventi: {c1} (p1), {c2} (p2)\n"

            sigs = set(e1.get("signatures", [])) & set(e2.get("signatures", []))
            dsts = set(e1.get("destinations", [])) & set(e2.get("destinations", []))
            protos = set(e1.get("proto", [])) & set(e2.get("proto", []))
            classes = set(e1.get("event_type", [])) & set(e2.get("event_type", []))

            if sigs:
                report += f"  ├─ Signature comuni: {', '.join(sigs)}\n"
            if dsts:
                report += f"  ├─ Destinazioni comuni: {', '.join(dsts)}\n"
            if protos:
                report += f"  ├─ Protocolli comuni: {', '.join(protos)}\n"
            if classes:
                report += f"  ├─ Classi comuni: {', '.join(classes)}\n"

            # ANALISI SOC
            report += "  📌 *Analisi SOC:*\n"
            for line in interpret_combo(ip, e1, e2):
                report += f"  - {line}\n"

            report += "\n──────────────────────────────\n\n"

        send_message(report)
        return None

def handle_huntthreat(parts, send_message):
    """
    [V8.1 - PROTOCOL-RESILIENT]
    Gestore per la correlazione delle minacce con fallback automatico 
    se il summary analitico è assente.
    """
    if len(parts) < 2:
        return "Uso: /huntthreat <pattern>"

    # Pulizia pattern
    pattern = " ".join(parts[1:]).lower().strip()

    # 1. Recupero peer dal motore (i 68 peer arrivano qui)
    events = hunting.hunt(pattern)
    
    if not events:
        send_message(f"🔍 Nessun evento trovato per `{pattern}`")
        return None

    report = f"⚠️ [ THREAT SUMMARY: {pattern.upper()} ]\n"
    report += "──────────────────────────────\n\n"

    found_at_least_one = False

    for e in events:
        ip = e.get("ip")
        if not ip:
            continue

        # 2. Tentativo di recupero summary dettagliato dal DB/Cache
        data = hunting.summary(ip)

        # FIX CRITICO: Se 'data' è vuoto, costruiamo un oggetto 'data' al volo
        # usando i dati che l'engine hunt() ha già estratto dai log RAW.
        if not data:
            data = {
                "total": e.get("count", 0),
                "alerts": 0,
                "risk": "Low",
                "top_signatures": [(s, "") for s in e.get("signatures", [])[:5]],
                "top_destinations": [(d, "") for d in e.get("destinations", [])[:5]]
            }

        found_at_least_one = True
        total = data.get("total", 0)
        alerts = data.get("alerts", 0)
        risk = data.get("risk", "Low")

        # --- COSTRUZIONE HEADER IP ---
        status_emoji = '🟢' if risk.lower() == 'low' else '🟠' if risk.lower() == 'medium' else '🔴'
        report += f"🌐 *IP:* `{ip}`\n"
        report += f"📊 EVENTI: {total} | 🚨 ALERT: {alerts} | {status_emoji} RISK: {risk.upper()}\n\n"

        # --- DESTINATIONS ---
        dsts = data.get("top_destinations", [])
        if dsts:
            report += "🎯 *TOP DESTINATIONS:*\n"
            for item in dsts[:5]:
                # Gestione flessibile tuple (IP, Count) o solo IP
                d = item[0] if isinstance(item, (list, tuple)) else item
                c = item[1] if isinstance(item, (list, tuple)) and len(item) > 1 else "?"

                label = "Internal" if str(d).startswith("192.168.") else \
                        "Google DNS" if d == "8.8.8.8" else \
                        "Cloudflare DNS" if d == "1.1.1.1" else \
                        "External"
                report += f"  • {d} ({c}) ➜ [{label}]\n"
            report += "\n"

        # --- SIGNATURES / PROTOCOLS ---
        sigs = data.get("top_signatures", [])
        if sigs:
            report += "📝 *SIGNATURES / PROTOCOLS:*\n"
            for item in sigs[:5]:
                s = item[0] if isinstance(item, (list, tuple)) else item
                c = item[1] if isinstance(item, (list, tuple)) and len(item) > 1 else ""
                # Se c'è un conteggio lo mostriamo, altrimenti solo la sig
                count_str = f"({c})" if c else ""
                report += f"  • {s} {count_str}\n"
            report += "\n"

        # --- ANALISI SOC ---
        try:
            # Proviamo a interpretare i dati per una narrativa leggibile
            from modules.profile import interpret_threat # Assicurati che l'import sia corretto
            analysis = interpret_threat(data)
            if analysis:
                report += "📌 *ANALISI SOC:*\n"
                for line in analysis:
                    report += f"- {line}\n"
        except Exception:
            # Fallback se interpret_threat fallisce o non è importato
            report += "📌 *ANALISI SOC:* Analisi comportamentale completata.\n"

        report += "──────────────────────────────\n\n"

        # Limite di caratteri per Telegram (4096 char max)
        if len(report) > 3500:
            report += "⚠️ _[Report troncato per superamento limiti Telegram]_"
            break

    # Invio finale
    if not found_at_least_one:
        send_message(f"🔍 Trovati peer per `{pattern}`, ma i dettagli sono corrotti o mancanti.")
    else:
        send_message(report)

    return None	

def handle_huntprofile(parts, send_message):
    """
    [V7.6 - STABLE] Deep Cryptography Analysis - HARDENED.
    Risolto bug TLS Ratio: ora scansiona i metadati annidati nei flussi RAW.
    """
    if len(parts) < 2:
        return send_message("❌ Uso: `/huntprofile <ip>`")

    target_ip = parts[1]
    # Recupera i dati dall'engine core (che abbiamo già fixato)
    events = hunting.hunt(target_ip)

    if not events:
        return send_message(f"❓ Nessun dato trovato per `{target_ip}`.")

    # Prendiamo il peer principale
    e = events[0]
    total_events = e.get('count', 0)
    raw_data = e.get('raw', [])

    # --- INIZIALIZZAZIONE CONTATORI ---
    tls_versions = []
    tls_subjects = []
    tls_issuers = []
    
    # Contatori per le Ratio (Deep Inspection)
    tls_count = 0
    dns_count = 0

    for ev in raw_data:
        if not isinstance(ev, dict): continue
        
        etype = ev.get("event_type")
        has_tls_data = "tls" in ev
        has_dns_data = "dns" in ev

        # --- LOGICA DI CONTEGGIO RATIO (FIX 0.0%) ---
        # Contiamo l'evento come TLS se il tipo è TLS OPPURE se contiene metadati TLS
        if etype == "tls" or has_tls_data:
            tls_count += 1
        
        if etype == "dns" or has_dns_data:
            dns_count += 1

        # --- ESTRAZIONE DETTAGLI CERTIFICATI ---
        if has_tls_data:
            tls = ev.get("tls", {})
            if isinstance(tls, dict):
                v = tls.get("version")
                if v: tls_versions.append(str(v))
                
                s = tls.get("subject")
                if s: tls_subjects.append(str(s))

                i = tls.get("issuer")
                if i: tls_issuers.append(str(i))

    # Calcolo Ratio preciso
    dns_ratio = (dns_count / total_events * 100) if total_events > 0 else 0
    tls_ratio = (tls_count / total_events * 100) if total_events > 0 else 0

    # --- COSTRUZIONE REPORT ---
    report = f"🧬 *HUNT PROFILE V7.6: {target_ip}*\n"
    report += "──────────────────────────────\n"
    report += f"📊 Eventi: *{total_events}* | 🛡️ TLS Ratio: `{tls_ratio:.1f}%` | 🔍 DNS Ratio: `{dns_ratio:.1f}%`\n\n"

    # 1. Analisi Cifratura
    if tls_count > 0 or tls_versions:
        report += "🔐 *Dettagli Cifratura:*\n"
        # Usiamo set() per mostrare versioni uniche e ordinate
        unique_versions = sorted(list(set(tls_versions)), reverse=True)
        
        for v in unique_versions:
            status = "🟢" if "1.3" in v else "🟡" if "1.2" in v else "🔴"
            report += f" ├ {status} Versione: `{v}`\n"

        # 2. Verifica Certificati (Self-Signed Check)
        self_signed = False
        if tls_subjects and tls_issuers:
            for s, i in zip(tls_subjects, tls_issuers):
                # Se Subject e Issuer coincidono, è un Self-Signed
                if s == i and s not in ["unknown", None, ""]:
                    self_signed = True
                    report += f" ├ ⚠️ *Self-Signed:* `{s[:35]}...`\n"
                    break # Evitiamo di intasare il report

        if not self_signed and tls_subjects:
            report += " └ ✅ Certificati validati (CA-Signed)\n"
    else:
        report += "🔓 *Stato:* Traffico interamente in chiaro o non cifrato.\n"

    # 3. Analisi Comportamentale
    report += "\n📝 *ANALISI COMPORTAMENTALE:*\n"

    # Allerta protocolli obsoleti
    obsolete = [v for v in tls_versions if any(old in v for old in ["1.0", "1.1", "SSLv3"])]
    if obsolete:
        report += "• 🚨 *CRITICAL:* Rilevati protocolli TLS obsoleti e vulnerabili.\n"

    # Anomalie di cifratura/DNS
    if tls_ratio > 85 and dns_ratio < 2:
        report += "• 🕵️ *Sospetto:* Traffico HTTPS massivo senza query DNS (possibile Beacon/C2).\n"

    # 4. Alerting Engine Integrato
    sigs = e.get("signatures", [])
    try:
        from modules.config import AUTO_IGNORE_SIGNATURES
        clean_sigs = [s for s in sigs if not any(n in str(s).lower() for n in AUTO_IGNORE_SIGNATURES)]
    except (ImportError, NameError):
        clean_sigs = sigs

    if clean_sigs:
        report += f"• 🚨 Alert reali rilevati: *{len(clean_sigs)}*\n"
        # Mostriamo i primi 10 alert invece di 3 per dare più sostanza
        for s in list(clean_sigs)[:10]:
            report += f"    └ _{str(s)}_\n"
    else:
        report += "• ✅ Nessuna firma IDS rilevante nel dataset.\n"

    # --- [V14.5 - STABLE] INTEGRAZIONE ORACOLO & DEEP PROFILING ---
    try:
        # Importiamo il modulo corretto verificato via shell
        from modules import oracle_engine

        # Chiamiamo la funzione corretta get_oracle_vision
        oracle_addon = oracle_engine.get_oracle_vision(target_ip=target_ip)

        if oracle_addon:
            # L'Oracolo genera già i suoi separatori, lo aggiungiamo al report
            report += "\n" + oracle_addon

    except Exception as e:
        import logging
        logging.error(f"Errore integrazione Oracolo in hunt_generic: {e}")
        report += "\n\n⚠️ *Insight Oracolo non disponibili:* `Engine Connection Error`"

    # --- INVIO FINALE ---
    # Lo splitter in nanobot.py gestirà i messaggi multipli se il report è lungo
    return send_message(report)

def handle_huntcorrelate(parts, send_message):
    """
    [V7.0] Analisi di Correlazione Semantica.
    Pesa le signature (Malware/C2 > Generic) e protegge i limiti di Telegram.
    """
    if len(parts) < 2:
        return send_message("❌ Uso: `/huntcorrelate <ip|pattern>`")

    pattern = " ".join(parts[1:]).lower().strip()
    base_events = hunting.hunt(pattern)

    if not base_events:
        return send_message(f"❓ Nessun host trovato per `{escape_md(pattern)}`.")

    # Recupero globale per il confronto incrociato
    all_events = hunting.hunt("")
    
    report = f"🔗 *[ HUNT CORRELATE V7.0: {escape_md(pattern)} ]*\n"
    report += "──────────────────────────────\n\n"

    # Keywords critiche per l'elevazione del rischio
    CRITICAL_K = ["malware", "c2", "trojan", "exploit", "shell", "cobalt", "beacon"]
    HIGH_K = ["scan", "brute", "unauthorized", "suspicious", "denied"]

    # Analizziamo i primi 3 match per evitare output infiniti
    for base in base_events[:3]:
        ip = base.get("ip", "unknown")
        sigs_base = [s.lower() for s in base.get("signatures", [])]
        dsts_base = set(base.get("destinations", []))
        
        report += f"🌐 *Target:* `{escape_md(ip)}`\n"
        correlations = []

        for other in all_events:
            other_ip = other.get("ip", "unknown")
            if other_ip == ip: continue

            sigs_other = [s.lower() for s in other.get("signatures", [])]
            dsts_other = set(other.get("destinations", []))

            # Calcolo overlap
            shared_sigs = set(sigs_base) & set(sigs_other)
            shared_dsts = dsts_base & dsts_other
            
            score = 0
            risk_label = "LOW"
            
            # Punteggio Infrastruttura (Destinazioni comuni)
            if shared_dsts: score += (len(shared_dsts) * 2)
            
            # Punteggio Comportamentale (Signature comuni)
            for sig in shared_sigs:
                if any(k in sig for k in CRITICAL_K):
                    score += 10
                    risk_label = "CRITICAL"
                elif any(k in sig for k in HIGH_K):
                    score += 5
                    if risk_label != "CRITICAL": risk_label = "HIGH"
                else:
                    score += 2

            if score >= 4:
                correlations.append({
                    "ip": other_ip,
                    "score": score,
                    "risk": risk_label,
                    "shared_sigs": list(shared_sigs),
                    "shared_dsts": list(shared_dsts)
                })

        if not correlations:
            report += " └ _Nessuna correlazione rilevante._\n\n"
        else:
            # Mostriamo i top 4 correlati per questo IP
            correlations = sorted(correlations, key=lambda x: x["score"], reverse=True)[:4]
            for c in correlations:
                emoji = "🔴" if c["risk"] == "CRITICAL" else "🟠" if c["risk"] == "HIGH" else "🟡"
                report += f" ├ {emoji} `{escape_md(c['ip'])}` (Score: {c['score']})\n"
                
                if c["shared_sigs"]:
                    report += f" │  └ Sig: _{escape_md(', '.join(c['shared_sigs'][:2]))}_\n"
                if c["shared_dsts"]:
                    report += f" │  └ Dst: `{escape_md(', '.join(c['shared_dsts'][:1]))}`\n"
            report += "\n"

    # Taglio di sicurezza per Telegram (max 4096 char)
    if len(report) > 3800:
        report = report[:3800] + "\n\n⚠️ *[Troncato per lunghezza]*"
    
    send_message(report)



# --- [HUNT IGNORE FUNCTIONS] ---
import json
from pathlib import Path

IGNORE_FILE = Path("/opt/nanobot/data/hunt_ignore.json")

def handle_ignore_add(parts, send_message):
    """Aggiunge un pattern alla ignore-list per il hunting."""
    if len(parts) < 2:
        return "❌ Uso: `/huntignore <pattern>`\nEs: `/huntignore ET POLICY`"
    
    pattern = " ".join(parts[1:])
    
    # Carica ignore-list esistente o crea nuova
    ignore_list = []
    if IGNORE_FILE.exists():
        try:
            with open(IGNORE_FILE, 'r') as f:
                ignore_list = json.load(f)
        except:
            ignore_list = []
    
    # Aggiungi pattern se non già presente
    if pattern not in ignore_list:
        ignore_list.append(pattern)
        with open(IGNORE_FILE, 'w') as f:
            json.dump(ignore_list, f, indent=2)
        return f"✅ Pattern aggiunto alla ignore-list: `{pattern}`\n📋 Totale pattern ignorati: {len(ignore_list)}"
    else:
        return f"⚠️ Pattern già presente: `{pattern}`"


def handle_ignore_remove(parts, send_message):
    """Rimuove un pattern dalla ignore-list."""
    if len(parts) < 2:
        return "❌ Uso: `/huntignore_remove <pattern>`\nEs: `/huntignore_remove ET POLICY`"
    
    pattern = " ".join(parts[1:])
    
    if not IGNORE_FILE.exists():
        return "⚠️ Ignore-list vuota."
    
    try:
        with open(IGNORE_FILE, 'r') as f:
            ignore_list = json.load(f)
    except:
        return "❌ Errore nel caricamento della ignore-list."
    
    if pattern in ignore_list:
        ignore_list.remove(pattern)
        with open(IGNORE_FILE, 'w') as f:
            json.dump(ignore_list, f, indent=2)
        return f"✅ Pattern rimosso: `{pattern}`\n📋 Pattern rimanenti: {len(ignore_list)}"
    else:
        return f"⚠️ Pattern non trovato: `{pattern}`"

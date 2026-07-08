import sys
import os
# Aggiunge la directory 'modules' al path se non c'è già
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import json
import logging
import math
from collections import defaultdict, Counter
from modules.intelligence import load_events
from modules.campaigngraph_enrichment import osint_enrich_ip, osint_badge, osint_color
from modules.osint import osint_lookup
from hunt.hunt_filters import _build_report

# ---------------------------------------------------------
# BASIC CAMPAIGN DETECTION (LEGACY)
# ---------------------------------------------------------
def detect_campaigns(events=None):
    """
    Vista legacy delle campagne per sorgente IP:
    count, top signatures, destinazioni e porte.
    """
    from modules.cache import CACHE

    if events is None:
        return CACHE.get("campaigns", [])

    campaigns = defaultdict(lambda: {
        "count": 0,
        "signatures": Counter(),
        "destinations": Counter(),
        "ports": Counter(),
    })

    for ev in events:
        if ev.get("event_type") != "alert":
            continue

        sig = ev.get("signature") or ev.get("alert", {}).get("signature")
        src = ev.get("src_ip")
        dst = ev.get("dest_ip")
        port = ev.get("dest_port")

        if not src or not sig:
            continue

        c = campaigns[src]
        c["count"] += 1
        c["signatures"][sig] += 1
        if dst:
            c["destinations"][dst] += 1
        if port:
            c["ports"][port] += 1

    result = []
    for ip, data in campaigns.items():
        result.append({
            "ip": ip,
            "count": data["count"],
            "signatures": data["signatures"].most_common(5),
            "destinations": data["destinations"].most_common(5),
            "ports": data["ports"].most_common(5),
        })

    result.sort(key=lambda x: x["count"], reverse=True)
    return result

# import json
# import logging
import ipaddress
from modules.intelligence import load_events

def is_private(ip):
    """
    Verifica se un IP appartiene a range privati (RFC 1918).
    """
    try:
        return ipaddress.ip_address(ip).is_private
    except:
        return False

# import logging
# import json
# import ipaddress

def hunt(pattern):
    """
    [ULTRA-HARDENED v3.9.2] - Protocol-Aware, Perimeter Isolation & CTI Integration
    Versione Evoluta: Fix lookback globale 'all', patch classificazione scope e anti-loopback bypass.
    """
    pattern_clean = str(pattern).lower().strip()

    # Gestione esplicita del target globale "all"
    is_all_query = pattern_clean in ["all", "local", "any"]

    try:
        # 1. Caricamento flussi con fallback intelligente
        if is_all_query:
            # Per lo scope 'all' estendiamo a 3 ore per compensare eventuali delay di indicizzazione
            events = load_events(include_flows=True, hours=3)
        else:
            events = load_events(ip_filter=pattern_clean, include_flows=True, hours=24)

        if not events and not is_all_query:
            logging.warning(f"⚠️ [HUNT] Nessun evento con filtro diretto per {pattern_clean}. Provo fallback 2h...")
            events = load_events(include_flows=True, hours=2)

        if not events:
            logging.info(f"🔍 [HUNT] Nessun evento trovato nel backend per: {pattern_clean}")
            return []

    except Exception as e:
        logging.error(f"❌ [HUNT_CRITICAL_ERROR] Errore caricamento eventi: {e}")
        return []

    results = {}

    # Check se il pattern è un IP valido
    is_ip_query = False
    try:
        ipaddress.ip_address(pattern_clean)
        is_ip_query = True
    except:
        pass

    for e in events:
        if not isinstance(e, dict):
            continue

        # Estrazione IP e normalizzazione
        src_ip = str(e.get("src_ip", "0.0.0.0")).lower().strip()
        dest_ip = str(e.get("dest_ip", "0.0.0.0")).lower().strip()

        # ANTI SELF-TRAFFIC & LOOPBACK RIGIDO
        if src_ip == dest_ip and src_ip not in ["0.0.0.0", "127.0.0.1", "::1"]:
            continue

        # LOGICA DI FILTRAGGIO CORRETTA
        match = False
        if is_all_query:
            match = True
        elif is_ip_query:
            if pattern_clean == src_ip or pattern_clean == dest_ip:
                match = True
        else:
            event_dump = json.dumps(e).lower()
            if pattern_clean in event_dump:
                match = True

        if not match:
            continue

        # DETERMINAZIONE TARGET IP (CORRETTA PER EVITARE L'ANNEGAMENTO NEI LOG LOCALI)
        if is_ip_query and not is_all_query:
            target_ip = pattern_clean
        else:
            # Se è 'all', isoliamo l'host della LAN reale invece di aggregare su 127.0.0.1 o 0.0.0.0
            if src_ip in ["0.0.0.0", "127.0.0.1", "::1"]:
                target_ip = dest_ip
            else:
                target_ip = src_ip

        if target_ip not in results:
            results[target_ip] = {
                "ip": target_ip,
                "count": 0,
                "event_type": set(),
                "proto": set(),
                "signatures": set(),
                "destinations": set(),
                "ja3": set(),
                "ja3s": set(),
                "raw": [],
                "traffic_scope": "INTERNAL_ONLY",
                "external_hit_count": 0,
                "cti_alerts": []
            }

        r = results[target_ip]
        r["count"] += 1

        # --- CLASSIFICAZIONE AVANZATA PERIMETRO DI RETE (FIXED) ---
        if target_ip in ["127.0.0.1", "::1", "0.0.0.0"]:
            r["traffic_scope"] = "LOOPBACK"
        elif not is_private(target_ip):
            r["traffic_scope"] = "EXTERNAL"
            r["external_hit_count"] += 1
        else:
            # Se l'host della LAN sta parlando con un IP esterno nel record corrente, lo scope muta in EXTERNAL
            if dest_ip and not is_private(dest_ip) and dest_ip not in ["127.0.0.1", "0.0.0.0"]:
                r["traffic_scope"] = "EXTERNAL"
                r["external_hit_count"] += 1
            elif r["traffic_scope"] not in ["EXTERNAL", "LOOPBACK"]:
                r["traffic_scope"] = "INTERNAL_ONLY"

        # --- ESTRAZIONE METADATI ---
        ev_type = e.get("event_type")
        if ev_type: r["event_type"].add(str(ev_type))
        if e.get("proto"): r["proto"].add(str(e["proto"]))
        if e.get("dest_ip"): r["destinations"].add(str(e["dest_ip"]))

        # ALERT
        alert_data = e.get("alert")
        if isinstance(alert_data, dict):
            sig = alert_data.get("signature")
            if sig: r["signatures"].add(str(sig))
        elif e.get("signature"):
            r["signatures"].add(str(e["signature"]))

        # DNS
        dns_data = e.get("dns")
        if isinstance(dns_data, dict):
            query = dns_data.get("rrname")
            if query: r["signatures"].add(f"DNS query: {query}")

        # TLS/HTTP
        tls_data = e.get("tls")
        if isinstance(tls_data, dict):
            sni = tls_data.get("sni")
            if sni: r["signatures"].add(f"TLS SNI: {sni}")
            for key in ["ja3", "ja3s"]:
                val = tls_data.get(key)
                h = val.get("hash") if isinstance(val, dict) else val
                if h: r[key].add(str(h))

        http_data = e.get("http")
        if isinstance(http_data, dict):
            host = http_data.get("hostname")
            if host: r["signatures"].add(f"HTTP Host: {host}")

        # SALVATAGGIO RAW
        if len(r["raw"]) < 100:
            ev_copy = dict(e)
            r["raw"].append(ev_copy)

    # --- SANITIZZAZIONE FINALE CON CHECK DI ESISTENZA ---
    for ip_key in results:
        res = results[ip_key]
        for field in ["event_type", "proto", "signatures", "destinations", "ja3", "ja3s"]:
            if field in res and res[field] is not None:
                try:
                    res[field] = list(res[field])
                except Exception:
                    res[field] = []
            else:
                res[field] = []

    # Impacchettamento output ordinato
    final_output = list(results.values())
    final_output.sort(key=lambda x: x["count"], reverse=True)

    logging.info(f"✅ [HUNT v4.0.3] Elaborazione completata con successo: {len(final_output)} record.")
    return final_output

    # --- SANITIZZAZIONE FINALE CON CHECK DI ESISTENZA ---
    for ip_key in results:
        res = results[ip_key]
        for field in ["event_type", "proto", "signatures", "destinations", "ja3", "ja3s"]:
            # FIX CRITICO: Convertiamo in lista SOLO se il campo esiste ed è iterabile (not None)
            if field in res and res[field] is not None:
                try:
                    res[field] = list(res[field])
                except Exception:
                    res[field] = []
            else:
                res[field] = []

    # Impacchettamento output ordinato
    final_output = list(results.values())
    final_output.sort(key=lambda x: x["count"], reverse=True)

    logging.info(f"✅ [HUNT v4.0.1] Elaborazione completata con successo: {len(final_output)} record.")
    return final_output

# ---------------------------------------------------------
# CORRELATE
# ---------------------------------------------------------

def correlate(ip):
    """
    Correla un IP con altri IP che condividono signature, destinazioni o categorie.
    """
    events = load_events()
    alerts = [ev for ev in events if ev.get("event_type") == "alert"]

    target = [ev for ev in alerts if ev.get("src_ip") == ip or ev.get("dest_ip") == ip]
    if not target:
        return []

    target_sigs = set(ev.get("signature") for ev in target if ev.get("signature"))
    target_dst = set(ev.get("dest_ip") for ev in target if ev.get("dest_ip"))
    target_cls = set(
        ev.get("alert", {}).get("category")
        for ev in target
        if ev.get("alert", {}).get("category")
    )

    correlations = defaultdict(lambda: {
        "count": 0,
        "shared_signatures": set(),
        "shared_destinations": set(),
        "shared_classes": set(),
    })

    for ev in alerts:
        rip = ev.get("src_ip") or ev.get("dest_ip")
        if not rip or rip == ip:
            continue

        sig = ev.get("signature")
        dst = ev.get("dest_ip")
        cls = ev.get("alert", {}).get("category")

        c = correlations[rip]

        if sig in target_sigs:
            c["shared_signatures"].add(sig)
            c["count"] += 1
        if dst in target_dst:
            c["shared_destinations"].add(dst)
            c["count"] += 1
        if cls in target_cls:
            c["shared_classes"].add(cls)
            c["count"] += 1

    results = []
    for rip, data in correlations.items():
        if data["count"] > 0:
            results.append({
                "ip": rip,
                "count": data["count"],
                "shared_signatures": list(data["shared_signatures"]),
                "shared_destinations": list(data["shared_destinations"]),
                "shared_classes": list(data["shared_classes"]),
            })

    results.sort(key=lambda x: x["count"], reverse=True)
    return results


# ---------------------------------------------------------
# PROFILE
# ---------------------------------------------------------

def profile(ip):
    """
    Profilo completo per IP:
    ruolo, rischio, top signatures/destinations/ports/classes, recent alerts.
    """
    # Primo tentativo: usare il filtro nativo (se implementato in load_events)
    events = load_events(ip_filter=ip)

    # Fallback robusto: se non arriva nulla, filtro a mano su TUTTI gli eventi
    if not events:
        all_events = load_events()
        events = [
            ev for ev in all_events
            if isinstance(ev, dict) and (ev.get("src_ip") == ip or ev.get("dest_ip") == ip)
        ]

    if not events:
        return None

    # Filtra eventuali eventi corrotti
    events = [ev for ev in events if isinstance(ev, dict)]

    alerts = [ev for ev in events if ev.get("event_type") == "alert"]

    total = len(events)
    alert_count = len(alerts)

    sigs = Counter(ev.get("signature") for ev in alerts if ev.get("signature"))
    dst = Counter(ev.get("dest_ip") for ev in events if ev.get("dest_ip"))
    ports = Counter(ev.get("dest_port") for ev in events if ev.get("dest_port"))
    classes = Counter(
        ev.get("alert", {}).get("category")
        for ev in alerts
        if ev.get("alert", {}).get("category")
    )

    if ports.most_common(1):
        top_port = ports.most_common(1)[0][0]
    else:
        top_port = None

    if top_port in [80, 443]:
        role = "Client Web/TLS"
    elif top_port in [22]:
        role = "SSH Client/Server"
    elif top_port in [53]:
        role = "DNS-heavy Client"
    else:
        role = "Client generico"

    if alert_count > 20000:
        risk = "High"
    elif alert_count > 2000:
        risk = "Medium"
    else:
        risk = "Low"

    recent_alerts = sorted(
        alerts, key=lambda x: x.get("timestamp", ""), reverse=True
    )[:5]

    return {
        "ip": ip,
        "total": total,
        "alerts": alert_count,
        "role": role,
        "risk": risk,
        "signatures": sigs.most_common(5),
        "destinations": dst.most_common(5),
        "ports": ports.most_common(5),
        "classes": classes.most_common(5),
        "recent_alerts": [
            {
                "timestamp": ev.get("timestamp"),
                "signature": ev.get("signature") or "unknown",
            }
            for ev in recent_alerts
        ],
    }


# ---------------------------------------------------------
# SUMMARY
# ---------------------------------------------------------

def summary(ip):
    """
    Sintesi compatta per IP:
    rischio, top signatures/destinations/classes, eventi di campagna e correlazioni.
    """
    events = load_events(ip_filter=ip)
    if not events:
        return None

    alerts = [ev for ev in events if ev.get("event_type") == "alert"]

    total = len(events)
    alert_count = len(alerts)

    sigs = Counter(
        ev.get("signature") for ev in alerts if ev.get("signature")
    ).most_common(3)
    dst = Counter(
        ev.get("dest_ip") for ev in events if ev.get("dest_ip")
    ).most_common(3)
    classes = Counter(
        ev.get("alert", {}).get("category")
        for ev in alerts
        if ev.get("alert", {}).get("category")
    ).most_common(3)

    if alert_count > 20000:
        risk = "High"
    elif alert_count > 2000:
        risk = "Medium"
    else:
        risk = "Low"

    from modules.cache import CACHE
    campaigns = CACHE.get("campaigns", [])
    active_campaigns = [c for c in campaigns if c["ip"] == ip]
    camp_count = active_campaigns[0]["count"] if active_campaigns else 0

    corr = correlate(ip)
    corr_count = len(corr)

    # -------------------------
    # OSINT ENRICHMENT (ENTERPRISE+)
    # -------------------------
    try:
        osint_raw = osint_lookup(ip, {
            "signatures": sigs,
            "destinations": dst,
            "classes": classes,
            "alerts": alert_count,
            "total": total,
        })
    except Exception:
        osint_raw = {}

    osint_block = {
        "badge": osint_raw.get("badge", "N/A"),
        "color": osint_raw.get("color", ""),
        "confidence": osint_raw.get("confidence", "N/A"),
        "infrastructure": osint_raw.get("infrastructure", "UNKNOWN"),
        "risk_label": osint_raw.get("risk_label", "N/A"),
        "summary": osint_raw.get("summary", ""),
    }

    return {
        "ip": ip,
        "total": total,
        "alerts": alert_count,
        "risk": risk,
        "top_signatures": sigs,
        "top_destinations": dst,
        "top_classes": classes,
        "campaign_events": camp_count,
        "correlations": corr_count,
        "osint": osint_block,
    }
# ---------------------------------------------------------
# CAMPAIGN DETECTION ENGINE v2 — ENTERPRISE DELUXE
# ---------------------------------------------------------

def detect_campaigns_v2(events=None):
    """
    Motore campagne v2:
    cluster logici, cluster comportamentali, MITRE, DNS entropy,
    scoring globale, narrativa executive e vista multi-host.
    """
    try:
        from modules.asn_enterprise import classify_infrastructure as _asn_classify
    except Exception:
        _asn_classify = None

    BENIGN_DNS_PATTERNS = [
        ".ddns.net",
        ".no-ip.org",
        ".duckdns.org",
        ".cloudflare.com",
        ".google.com",
    ]

    SUSPICIOUS_IP_HINTS = [
        "149.154.",
        "185.",
        "45.79.",
        "198.251.",
    ]

    if events is None:
        events = load_events()

    alerts = [ev for ev in events if ev.get("event_type") == "alert"]

    if not alerts:
        return {
            "status": "no-alerts",
            "summary": {
                "total_alerts": 0,
                "logical_clusters": 0,
                "behavioral_clusters": 0,
                "mitre_hits": 0,
                "global_risk": 0,
            },
            "clusters": [],
            "behavioral": [],
            "mitre": [],
            "verdict": "🟢 Nessuna campagna (nessun alert).",
            "risk_overview": {"global_risk": 0},
            "anomaly_indicators": [],
            "advanced_anomaly_indicators": [],
            "multi_host_view": [],
            "top_signatures": [],
            "top_categories": [],
            "trend_24h": {},
            "dns_entropy_hits": [],
            "narrative": {},
        }

    # ---------------------------------------------------------
    # PRE-FILTRAGGIO
    # ---------------------------------------------------------

    def is_noise(ev):
        sig = (ev.get("signature") or "").lower()
        dst = ev.get("dest_ip") or ""
        if "quic failed decrypt" in sig:
            return True
        if "generic protocol command decode" in sig:
            return True
        if dst.startswith(("104.16.", "104.17.", "104.18.")):
            return True
        return False

    filtered_alerts = [ev for ev in alerts if not is_noise(ev)]
    if not filtered_alerts:
        filtered_alerts = alerts

    # ---------------------------------------------------------
    # CLUSTER LOGICI
    # ---------------------------------------------------------

    sig_clusters = defaultdict(list)
    dst_clusters = defaultdict(list)
    cls_clusters = defaultdict(list)

    for ev in filtered_alerts:
        ip = ev.get("src_ip")
        if not ip:
            continue
        sig = ev.get("signature")
        dst = ev.get("dest_ip")
        cls = ev.get("alert", {}).get("category")

        if sig:
            sig_clusters[sig].append(ip)
        if dst:
            dst_clusters[dst].append(ip)
        if cls:
            cls_clusters[cls].append(ip)

    logical_clusters = []

    def _add_cluster(ctype, key, hosts, count):
        logical_clusters.append({
            "type": ctype,
            "key": key,
            "hosts": list(sorted(set(hosts))),
            "count": count,
        })

    for sig, hosts in sig_clusters.items():
        if len(set(hosts)) >= 2:
            _add_cluster("signature", sig, hosts, len(hosts))

    for dst, hosts in dst_clusters.items():
        if len(set(hosts)) >= 2:
            _add_cluster("destination", dst, hosts, len(hosts))

    for cls, hosts in cls_clusters.items():
        if len(set(hosts)) >= 2:
            _add_cluster("category", cls, hosts, len(hosts))

    # ---------------------------------------------------------
    # BEHAVIORAL CLUSTERS
    # ---------------------------------------------------------

    hourly = defaultdict(lambda: Counter())
    for ev in filtered_alerts:
        ip = ev.get("src_ip")
        ts = ev.get("timestamp")
        if ip and ts:
            hour = ts[11:13]
            hourly[ip][hour] += 1

    behavioral_clusters = []
    for ip, hours in hourly.items():
        peak_hour, peak_val = hours.most_common(1)[0]
        avg = sum(hours.values()) / len(hours)
        if peak_val > avg * 3 and peak_val >= 10:
            behavioral_clusters.append({
                "ip": ip,
                "peak_hour": peak_hour,
                "peak_value": peak_val,
                "avg": avg,
                "burst": True,
            })

    # ---------------------------------------------------------
    # DNS ENTROPY
    # ---------------------------------------------------------

    def entropy(s):
        if not s:
            return 0
        p = [float(s.count(c)) / len(s) for c in set(s)]
        return -sum(pi * math.log(pi, 2) for pi in p)

    dns_entropy_hits = []
    for ev in filtered_alerts:
        sig = (ev.get("signature") or "").lower()
        if "dns" not in sig:
            continue
        domain = (
            sig.replace("et policy dns query to ", "")
            .replace("domain", "")
            .strip()
        )
        e = entropy(domain)
        if e > 3.5 and len(domain) > 20:
            dns_entropy_hits.append((domain, e))

    # ---------------------------------------------------------
    # TOP SIGNATURES / CATEGORIES
    # ---------------------------------------------------------

    sig_counter = Counter()
    cat_counter = Counter()

    for ev in filtered_alerts:
        s = ev.get("signature")
        if s:
            sig_counter[s] += 1
        c = ev.get("alert", {}).get("category")
        if c:
            cat_counter[c] += 1

    top_signatures = sig_counter.most_common(10)
    top_categories = cat_counter.most_common(10)

    # ---------------------------------------------------------
    # MITRE ENGINE
    # ---------------------------------------------------------

    mitre_hits = []
    dns_counter = Counter()
    tls_counter = Counter()
    tg_counter = Counter()

    def is_suspicious_public_ip(ip):
        if not ip:
            return False
        for hint in SUSPICIOUS_IP_HINTS:
            if ip.startswith(hint):
                return True
        if _asn_classify:
            try:
                info = _asn_classify(ip)
                if info and info.get("risk") in ("high", "critical"):
                    return True
            except Exception:
                pass
        return False

    for ev in filtered_alerts:
        sig = (ev.get("signature") or "").lower()
        dst = ev.get("dest_ip") or ""
        src = ev.get("src_ip") or ""

        if "dns" in sig:
            dns_counter[src] += 1

        if "tls" in sig and is_suspicious_public_ip(dst):
            tls_counter[src] += 1

        if dst.startswith("149.154."):
            tg_counter[src] += 1

    for ip, cnt in dns_counter.items():
        if cnt >= 30:
            mitre_hits.append(
                ("T1048", f"Possible DNS tunneling from {ip} ({cnt} alerts)", {"ip": ip})
            )

    for ip, cnt in tls_counter.items():
        if cnt >= 20:
            mitre_hits.append(
                ("T1071", f"Encrypted C2 channel (TLS) from {ip} ({cnt} alerts)", {"ip": ip})
            )

    for ip, cnt in tg_counter.items():
        if cnt >= 10:
            mitre_hits.append(
                ("T1008", f"Telegram C2 infrastructure from {ip} ({cnt} alerts)", {"ip": ip})
            )

    # ---------------------------------------------------------
    # RISK SCORING
    # ---------------------------------------------------------

    def score_cluster(c):
        base = 10
        base += min(c["count"] * 2, 30)
        base += min(len(c.get("hosts", [])) * 3, 20)
        if c["type"] == "destination":
            base += 10
        if c["type"] == "signature":
            base += 5
        return min(base, 100)

    cluster_scored = []
    for c in logical_clusters:
        r = score_cluster(c)
        c2 = dict(c)
        c2["risk"] = r
        cluster_scored.append(c2)

    mitre_risk = min(len(mitre_hits) * 6, 45)
    behavioral_risk = min(len(behavioral_clusters) * 8, 35)

    global_risk = min(
        max([c["risk"] for c in cluster_scored] + [0]) +
        mitre_risk +
        behavioral_risk,
        100,
    )

    # ---------------------------------------------------------
    # ANOMALY INDICATORS
    # ---------------------------------------------------------

    anomaly_indicators = []
    advanced_anomaly_indicators = []

    if dns_entropy_hits:
        anomaly_indicators.append("🔵 DNS ad alta entropia")
        advanced_anomaly_indicators.append("Possibile DGA o tunneling DNS")
    if dns_counter:
        anomaly_indicators.append("🟣 Volume DNS elevato")
    if behavioral_clusters:
        anomaly_indicators.append("🟠 Burst temporali rilevati")
    if mitre_hits:
        anomaly_indicators.append("🔴 Tecniche MITRE attive")
    if not anomaly_indicators:
        anomaly_indicators.append("🟢 Nessuna anomalia significativa")

    # ---------------------------------------------------------
    # TREND 24H
    # ---------------------------------------------------------

    hour_counts = Counter()
    for ev in filtered_alerts:
        ts = ev.get("timestamp")
        if not ts:
            continue
        h = ts[11:13]
        hour_counts[h] += 1

    trend_24h = dict(hour_counts)

    # ---------------------------------------------------------
    # MULTI HOST VIEW
    # ---------------------------------------------------------

    multi_host_view = []
    host_alerts = Counter(
        ev.get("src_ip") for ev in filtered_alerts if ev.get("src_ip")
    )
    for ip, cnt in host_alerts.most_common(10):
        multi_host_view.append({"ip": ip, "alerts": cnt})
    ############################################################
    ##### NARRATIVE ENGINE — VERSIONE MIGLIORATA (DEFINITIVA) #####
    ############################################################

    # Threat Level testuale
    if global_risk >= 80:
        threat_level = "CRITICAL"
    elif global_risk >= 50:
        threat_level = "HIGH"
    elif global_risk >= 20:
        threat_level = "MODERATE"
    else:
        threat_level = "LOW"

    # Confidence Score (0.0 – 1.0)
    confidence_score = round(
        min(
            (len(logical_clusters) * 0.12) +
            (len(mitre_hits) * 0.18) +
            (len(dns_entropy_hits) * 0.10) +
            (len(behavioral_clusters) * 0.15),
            1.0
        ), 2
    )

    # Raccomandazioni operative
    recommended_actions = [
        "Verificare i picchi orari e correlare con attività utente.",
        "Controllare eventuali DNS ad alta entropia.",
        "Analizzare gli IP con MITRE hits.",
        "Verificare eventuali burst comportamentali.",
        "Controllare i cluster logici più numerosi.",
        "Correlare i cluster con endpoint/EDR.",
        "Verificare eventuali pattern ripetitivi nelle signature."
    ]

    # Verdict testuale
    if global_risk >= 80:
        verdict = "🔴 Rischio CRITICO — campagna altamente sospetta in corso."
    elif global_risk >= 50:
        verdict = "🟠 Rischio ELEVATO — attività anomala significativa."
    elif global_risk >= 20:
        verdict = "🟡 Rischio MODERATO — segnali di possibile campagna."
    else:
        verdict = "🟢 Rischio BASSO — nessuna evidenza forte di campagna."

    # Frase di contesto automatica
    context_sentence = (
        "La campagna mostra segnali consistenti e ripetitivi su più host, "
        "con indicatori MITRE e anomalie DNS."
        if global_risk >= 50 else
        "Sono presenti segnali anomali ma non ancora sufficienti per definire una campagna strutturata."
    )

    narrative = {
        "executive": {
            "verdict": verdict,
            "global_risk": global_risk,
            "threat_level": threat_level,
            "confidence_score": confidence_score,
            "context": context_sentence,
            "recommended_actions": recommended_actions,
        },
        "clusters": cluster_scored,
        "mitre": mitre_hits,
        "anomaly_indicators": anomaly_indicators,
        "advanced_anomaly_indicators": advanced_anomaly_indicators,
        "trend_24h": trend_24h,
        "multi_host_view": multi_host_view,
        "dns_entropy_hits": [
            {"domain": d, "entropy": e} for d, e in dns_entropy_hits
        ],
    }

    # ---------------------------------------------------------
    # RETURN FINALE — UNICO E DEFINITIVO
    # ---------------------------------------------------------

    return {
        "status": "ok",
        "summary": {
            "total_alerts": len(alerts),
            "logical_clusters": len(logical_clusters),
            "behavioral_clusters": len(behavioral_clusters),
            "mitre_hits": len(mitre_hits),
            "global_risk": global_risk,
            "threat_level": threat_level,
            "confidence_score": confidence_score,
        },
        "clusters": cluster_scored,
        "behavioral": behavioral_clusters,
        "mitre": mitre_hits,
        "verdict": verdict,
        "risk_overview": {
            "global_risk": global_risk,
            "threat_level": threat_level,
            "confidence_score": confidence_score,
        },
        "anomaly_indicators": anomaly_indicators,
        "advanced_anomaly_indicators": advanced_anomaly_indicators,
        "multi_host_view": multi_host_view,
        "top_signatures": top_signatures,
        "top_categories": top_categories,
        "trend_24h": trend_24h,
        "dns_entropy_hits": dns_entropy_hits,
        "narrative": narrative,
    }


# ---------------------------------------------------------
# ANALYZE SIGNATURE — DETTAGLIO PER FIRMA
# ---------------------------------------------------------

def analyze_signature(signature):
    events = load_events()
    sig_events = [
        ev for ev in events
        if (ev.get("signature") or ev.get("alert", {}).get("signature")) == signature
    ]

    if not sig_events:
        return None

    src_ips = Counter(ev.get("src_ip") for ev in sig_events if ev.get("src_ip")).most_common(5)
    dst_ips = Counter(ev.get("dest_ip") for ev in sig_events if ev.get("dest_ip")).most_common(5)
    categories = Counter(
        ev.get("alert", {}).get("category")
        for ev in sig_events
        if ev.get("alert", {}).get("category")
    ).most_common(5)

    recent = sorted(sig_events, key=lambda x: x.get("timestamp", ""), reverse=True)[:5]

    return {
        "signature": signature,
        "count": len(sig_events),
        "src_ips": src_ips,
        "dst_ips": dst_ips,
        "categories": categories,
        "recent": recent,
    }


# ---------------------------------------------------------
# CAMPAIGN DRILLDOWN
# ---------------------------------------------------------

def campaign_drilldown(ip, events=None):
    if events is None:
        events = load_events(ip_filter=ip)

    if not events:
        return {"ip": ip, "status": "no-data"}

    alerts = [ev for ev in events if ev.get("event_type") == "alert"]

    sigs = Counter(ev.get("signature") for ev in alerts if ev.get("signature"))
    dst = Counter(ev.get("dest_ip") for ev in alerts if ev.get("dest_ip"))
    ports = Counter(ev.get("dest_port") for ev in alerts if ev.get("dest_port"))
    cats = Counter(
        ev.get("alert", {}).get("category")
        for ev in alerts
        if ev.get("alert", {}).get("category")
    )

    recent = sorted(alerts, key=lambda x: x.get("timestamp", ""), reverse=True)[:20]

    mitre = []
    for ev in alerts:
        sig = (ev.get("signature") or "").lower()
        dst_ip = ev.get("dest_ip") or ""

        if "dns" in sig:
            mitre.append(("T1048", "Possible DNS tunneling", ev))
        if "tls" in sig:
            mitre.append(("T1071", "Encrypted C2 channel", ev))
        if dst_ip.startswith("149.154."):
            mitre.append(("T1008", "Telegram C2 infrastructure", ev))

    return {
        "ip": ip,
        "status": "ok",
        "total_alerts": len(alerts),
        "top_signatures": sigs.most_common(10),
        "top_categories": cats.most_common(10),
        "top_destinations": dst.most_common(10),
        "top_ports": ports.most_common(10),
        "recent_alerts": recent,
        "mitre_hits": mitre,
    }


# ---------------------------------------------------------
# TIMELINE — EVENTI CONTESTUALI PER IP
# ---------------------------------------------------------

def timeline(ip):
    events = load_events(ip_filter=ip)
    events.sort(key=lambda x: x.get("timestamp", ""))

    alerts = [i for i, ev in enumerate(events) if ev.get("event_type") == "alert"]

    timeline_output = []

    for idx in alerts:
        ev = events[idx]

        timeline_output.append({
            "timestamp": ev.get("timestamp"),
            "type": "ALERT",
            "signature": ev.get("signature") or "unknown",
        })

        start = max(0, idx - 5)
        end = min(len(events), idx + 6)

        for ctx in events[start:end]:
            if ctx is ev:
                continue

            timeline_output.append({
                "timestamp": ctx.get("timestamp"),
                "type": ctx.get("event_type", "event").upper(),
                "signature": (
                    ctx.get("signature")
                    or ctx.get("alert", {}).get("signature")
                    or ctx.get("event_type")
                ),
            })

        if len(timeline_output) >= 30:
            break

    return timeline_output[:30]

# ---------------------------------------------------------
# EXPLAIN SIGNATURE (Aggiornato con Knowledge Base Locale)
# ---------------------------------------------------------
def explain_signature(signature):
    import sqlite3
    import os
    import json

    sig_clean = signature.strip()
    base_path = "/opt/nanobot"
    db_path = os.path.join(base_path, "data/signatures.db")
    kb_path = os.path.join(base_path, "data/local_kb.json")

    # 0. KNOWLEDGE BASE LOCALE (Priorità 1 - Match parziale intelligente)
    if os.path.exists(kb_path):
        try:
            with open(kb_path, 'r') as f:
                kb = json.load(f)
            
            # Cerchiamo una chiave che contenga la tua ricerca
            for key, desc in kb.items():
                if sig_clean.lower() in key.lower():
                    return f"📓 **Knowledge Base Locale**: {desc} (Match su: `{key}`)"
        except Exception as e:
            print(f"Errore caricamento KB locale: {e}")

    # 1. MITRE MAPPING (Opzionale)
    mapping_path = os.path.join(base_path, "modules/mitre_mapping.json")
    if os.path.exists(mapping_path):
        try:
            with open(mapping_path, 'r') as f:
                mapping = json.load(f)
            if sig_clean in mapping:
                m = mapping[sig_clean]
                return f"🛡️ **MITRE**: {m['tactic']} | {m['name']} ({m['technique']})"
        except:
            pass

    # 2. DATABASE INTELLIGENCE (Emerging Threats)
    if os.path.exists(db_path):
        try:
            conn = sqlite3.connect(db_path)
            cur = conn.cursor()

            noise = ["MALWARE", "TROJAN", "ET", "INFO", "Win32", "Win64", "ADWARE", "CNC"]
            words = [w for w in sig_clean.split() if len(w) > 3 and w.upper() not in noise]
            keyword = words[-1] if words else sig_clean.split()[-1]

            cur.execute("SELECT ref FROM sigs WHERE ? LIKE '%' || name || '%' OR name LIKE ? LIMIT 1",
                        (sig_clean, f"%{keyword}%"))
            res = cur.fetchone()
            conn.close()
            
            if res and res[0] and res[0] != "N/A":
                ref_raw = res[0]
                link = ref_raw if ref_raw.startswith("http") else f"https://doc.emergingthreats.net/bin/view/Main/{ref_raw}"
                return f"🔍 **Intelligence**: Emerging Threats\n🔗 **Approfondimento**: {link}"
            else:
                # Fallback Google intelligente
                search_query = sig_clean.replace(" ", "+")
                link = f"https://www.google.com/search?q=Suricata+rule+{search_query}"
                return f"🔍 **Intelligence**: Emerging Threats\n🔗 **Approfondimento**: {link}"
        except Exception as e:
            print(f"Errore SQL: {e}")
            pass

    # 3. FALLBACK SEMANTICO
    s = sig_clean.lower()
    if "malware" in s: return "⚠️ Rilevato traffico associato a software malevolo noto."
    if "trojan" in s: return "🛡️ Rilevata attività di Trojan/Backdoor."
    if "exploit" in s: return "🔥 Tentativo di sfruttamento vulnerabilità rilevato."
    if "suspicious" in s or "potential" in s: return "🧐 Rilevata attività sospetta da approfondire."

    return "❓ Signature non riconosciuta nel database locale. Analisi manuale richiesta."

# ---------------------------------------------------------
# TOP SIGNATURES PER IP
# ---------------------------------------------------------

def top_signatures(ip):
    events = load_events(ip_filter=ip)
    if not events:
        return None

    alerts = [ev for ev in events if ev.get("event_type") == "alert"]
    sigs = Counter(ev.get("signature") for ev in alerts if ev.get("signature"))

    return sigs.most_common(10)


# ---------------------------------------------------------
# BEHAVIOR — ANALISI COMPORTAMENTALE PER IP
# ---------------------------------------------------------

def behavior(ip):
    events = load_events(ip_filter=ip)
    if not events:
        return None

    alerts = [ev for ev in events if ev.get("event_type") == "alert"]

    hourly = Counter()
    categories = Counter()
    signatures = Counter()

    for ev in alerts:
        ts = ev.get("timestamp")
        if ts:
            hourly[ts[11:13]] += 1

        cat = ev.get("alert", {}).get("category")
        if cat:
            categories[cat] += 1

        sig = ev.get("signature")
        if sig:
            signatures[sig] += 1

    # -------------------------
    # OSINT ENRICHMENT
    # -------------------------
    raw_osint, norm_osint = osint_enrich_ip(ip)
    osint_profile = osint_badge(raw_osint, norm_osint)
    osint_color_icon = osint_color(raw_osint, norm_osint)

    osint_conf = norm_osint.get("confidence", "N/A")
    osint_infra = norm_osint.get("infra", "UNKNOWN")

    return {
        "ip": ip,
        "hourly_distribution": hourly.most_common(),
        "top_categories": categories.most_common(5),
        "top_signatures": signatures.most_common(5),
    }

def handle_huntcountry(parts, offset=0):
    """
    [V4.2] Cerca traffico verso specifiche nazioni (ISO Code).
    Uso: /huntcountry IT
    """
    try:
        from modules import intelligence as intel
        from modules import geoip
    except ImportError:
        return "❌ Errore moduli geoip/intel.", None

    if len(parts) < 2:
        return "⚠️ Uso: `/huntcountry <ISO_CODE>` (es: RU, IT, US)", None

    target_country = parts[1].upper()
    events = intel.load_events(hours=24)
    aggregator = {}

    for e in events:
        dest_ip = e.get("dest_ip")
        if not dest_ip: continue
        
        # Lookup geografico veloce (grazie ai reader persistenti)
        geo = geoip.get_params(dest_ip)
        
        if geo["code"] == target_country:
            src_ip = e.get("src_ip", "unknown")
            if src_ip not in aggregator:
                aggregator[src_ip] = {"ip": src_ip, "count": 0, "details": {"Sig": set(), "City": geo["city"]}}
            
            aggregator[src_ip]["count"] += 1
            sig = e.get("alert", {}).get("signature") or e.get("app_proto") or "Flow"
            aggregator[src_ip]["details"]["Sig"].add(str(sig))

    if not aggregator:
        return f"🔍 Nessun traffico rilevato verso `{target_country}`.", None

    results = []
    for item in sorted(aggregator.values(), key=lambda x: x['count'], reverse=True):
        item["details"]["Sig"] = list(item["details"]["Sig"])[:2]
        results.append(item)

    return _build_report(
        f"🌍 *HUNTING COUNTRY — {target_country}*",
        results,
        offset,
        cmd_context=f"huntcountry:{target_country}"
    )

# =========================================================
# TOP LISTS — ENTERPRISE EDITION (VERSIONE DEFINITIVA)
# =========================================================

from collections import Counter
# ---------------------------------------------------------
# LOAD EVENTS — MODIFICATO PER HEATMAP (24 ORE)
# ---------------------------------------------------------
from modules.intelligence_alert_es import load_events_alert_es

def load_events():
    # Passiamo un limite più alto (es. 10.000) per coprire l'intera giornata
    # Non passiamo since_ts per far sì che ES prenda gli ultimi disponibili
    return load_events_alert_es(limit=10000)

# ---------------------------------------------------------
# TOP IP — ENTERPRISE EDITION (FULL SOC)
# ---------------------------------------------------------
import ipaddress
import os

try:
    import geoip2.database
except ImportError:
    geoip2 = None

ASN_DB_PATH = "/usr/share/GeoIP/GeoLite2-ASN.mmdb"
COUNTRY_DB_PATH = "/usr/share/GeoIP/GeoLite2-Country.mmdb"

_asn_reader = None
_country_reader = None


def get_asn_for_ip(ip: str) -> str:
    global _asn_reader
    if geoip2 is None:
        return "UNKNOWN"

    if _asn_reader is None:
        try:
            _asn_reader = geoip2.database.Reader(ASN_DB_PATH)
        except Exception:
            return "UNKNOWN"

    try:
        resp = _asn_reader.asn(ip)
        if resp and resp.autonomous_system_organization:
            return resp.autonomous_system_organization
        if resp and resp.autonomous_system_number:
            return f"AS{resp.autonomous_system_number}"
    except Exception:
        return "UNKNOWN"

    return "UNKNOWN"


def get_country_for_ip(ip: str) -> str:
    global _country_reader
    if geoip2 is None:
        return "UNKNOWN"

    if _country_reader is None:
        try:
            _country_reader = geoip2.database.Reader(COUNTRY_DB_PATH)
        except Exception:
            return "UNKNOWN"

    try:
        resp = _country_reader.country(ip)
        if resp and resp.country and resp.country.iso_code:
            return resp.country.iso_code
    except Exception:
        return "UNKNOWN"

    return "UNKNOWN"


def classify_ip_scope(ip: str) -> str:
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private:
            return "PRIVATE"
        return "PUBLIC"
    except ValueError:
        return "UNKNOWN"

# ---------------------------------------------------------
# BANDIERE — FULL SOC
# ---------------------------------------------------------

FLAG_MAP = {
    "US": "🇺🇸",
    "GB": "🇬🇧",
    "IT": "🇮🇹",
    "NL": "🇳🇱",
    "DE": "🇩🇪",
    "FR": "🇫🇷",
    "ES": "🇪🇸",
    "RU": "🇷🇺",
    "CN": "🇨🇳",
    "JP": "🇯🇵",
    "IN": "🇮🇳",
    "BR": "🇧🇷",
    "CA": "🇨🇦",
    "AU": "🇦🇺",
}

# Paesi considerati "rischiosi" (esempio, puoi modificarli)
HIGH_RISK_COUNTRIES = {"RU", "CN", "IR", "KP"}

# ASN sospetti (esempio, puoi aggiungere)
HIGH_RISK_ASN_KEYWORDS = ["botnet", "malware", "anonymizer", "tor", "vpn"]


def get_flag(country: str, scope: str, asn: str) -> str:
    # IP privati → bandiera casa
    if scope == "PRIVATE":
        return "🏠"

    # ASN sospetto → bandiera pirata
    if any(k.lower() in asn.lower() for k in HIGH_RISK_ASN_KEYWORDS):
        return "☠️"

    # Paese ad alto rischio → bandiera pirata
    if country in HIGH_RISK_COUNTRIES:
        return "☠️"

    # Paese noto → bandiera nazionale
    if country in FLAG_MAP:
        return FLAG_MAP[country]

    # Paese sconosciuto → bandiera bianca
    if country == "UNKNOWN":
        return "🏳️"

    # Default → warning
    return "⚠️"

def handle_topip():
    print("[DEBUG] handle_topip() — INIZIO (Context Aware + ASN Aggregation)", flush=True)

    # Tentativo di importazione del Naming Engine
    try:
        from modules.naming_engine import get_asset_info
    except ImportError:
        get_asset_info = None

    events = load_events()
    print(f"[DEBUG] handle_topip() — eventi caricati: {len(events)}", flush=True)

    counter = Counter()
    asn_aggregator = Counter() # Per la statistica riassuntiva

    for e in events:
        src = e.get("src_ip")
        dst = e.get("dest_ip")
        
        for ip in filter(None, [src, dst]):
            counter[ip] += 1
            
            # Aggregazione per ASN (Deduplicazione)
            scope = classify_ip_scope(ip)
            if scope == "PRIVATE":
                asn_aggregator["Internal Infrastructure (LAN)"] += 1
            else:
                asn_name = get_asn_for_ip(ip)
                asn_aggregator[asn_name] += 1

    if not counter:
        return "ℹ️ Nessun evento disponibile per calcolare i Top IP."

    items = counter.most_common(10)
    total = sum(counter.values())
    max_count = items[0][1]

    msg = "📡 *Top IP — Enterprise Edition (Full SOC)*\n\n"

    # --- TOP 10 IP LIST ---
    for i, (ip, count) in enumerate(items, 1):
        perc = (count / total) * 100 if total else 0
        scope = classify_ip_scope(ip)
        name_label = ""
        
        if scope == "PRIVATE":
            asn = "Internal Infrastructure"
            country = "LAN"
            flag = "🏠"
            if get_asset_info:
                asset = get_asset_info(ip)
                if asset and asset.get('name'):
                    name_label = f" ({asset['name']})"
        else:
            asn = get_asn_for_ip(ip)
            country = get_country_for_ip(ip)
            flag = get_flag(country, scope, asn)

        bars = "█" * max(1, int((count / max_count) * 20))

        msg += (
            f"{i}) {flag} `{ip}`{name_label} *[{scope}]*\n"
            f"    🛰 ASN: `{asn}`\n"
            f"    🌍 Country: `{country}`\n"
            f"    📈 Eventi: {count} ({perc:.1f}%)\n"
            f"    {bars}\n\n"
        )

    # --- ENTITY SUMMARY (ASN DEDUPLICATION) ---
    msg += "📊 *Entity Summary (Aggregated ASN)*\n"
    top_entities = asn_aggregator.most_common(5)
    
    for entity, e_count in top_entities:
        e_perc = (e_count / total) * 100 if total else 0
        # Mini barra orizzontale per il riassunto
        e_bars = "▬" * max(1, int((e_count / total) * 10))
        msg += f"`{e_perc:4.1f}%` {entity}\n"

    return msg

# ---------------------------------------------------------
# TOP ASN — ENTERPRISE (V3.0 DEDUPLICATED & INFRA-AWARE)
# ---------------------------------------------------------
from modules.asn_engine import lookup_asn  # Usa MaxMind locale

def handle_topasn():
    print("[DEBUG] handle_topasn() — INIZIO (Deduplication Mode)", flush=True)

    try:
        events = load_events()
        print(f"[DEBUG] handle_topasn() — eventi caricati: {len(events)}", flush=True)
    except Exception as e:
        print(f"[ERROR] handle_topasn() — errore load_events: {e}", flush=True)
        return "❌ Errore nel caricamento degli eventi."

    asn_counter = Counter()
    asn_unique_ips = {}  # ASN -> set(ips) per contare quanti IP diversi usa l'entità
    asn_metadata = {}    # ASN -> {country, sample_ip}

    for e in events:
        # Analizziamo entrambi per avere una mappa completa dell'infrastruttura
        for ip in filter(None, [e.get("src_ip"), e.get("dest_ip")]):
            # Logica di classificazione rapida IP privati (RFC 1918 + IPv6 Link-Local)
            if ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
                              "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                              "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                              "172.30.", "172.31.", "fe80:")):
                asn_name = "INTERNAL-LAN"
                country = "PRIVATE"
            else:
                asn_name = lookup_asn(ip) or "UNKNOWN"
                country = lookup_country(ip) or "UNKNOWN"

            # Aggiornamento Counter
            asn_counter[asn_name] += 1
            
            # Tracciamento IP Unici per ASN
            if asn_name not in asn_unique_ips:
                asn_unique_ips[asn_name] = set()
            asn_unique_ips[asn_name].add(ip)

            # Metadata per il report
            if asn_name not in asn_metadata:
                asn_metadata[asn_name] = {"country": country, "sample": ip}

    if not asn_counter:
        return "📡 *Top ASN*\n\nNessun dato disponibile."

    items = asn_counter.most_common(10)
    total = sum(asn_counter.values())
    max_count = items[0][1]

    msg = "🏢 *Top Entities — Infrastructure Map (V3.0)*\n\n"

    for i, (asn, count) in enumerate(items, 1):
        meta = asn_metadata.get(asn, {})
        country = meta.get("country", "UNKNOWN")
        ip_count = len(asn_unique_ips[asn])
        
        # --- LOGICA ICONE INTELLIGENTI ---
        asn_lower = asn.lower()
        if asn == "INTERNAL-LAN":
            flag = "🏠"
            asn_display = "Internal Infrastructure (LAN)"
        else:
            # Bandiera del paese + Icona tipo infrastruttura
            base_flag = FLAG_MAP.get(country, "🏳️")
            if any(x in asn_lower for x in ["google", "amazon", "cloudflare", "microsoft", "akamai", "fastly"]):
                flag = f"{base_flag} ☁️"  # Cloud Giant
            elif any(x in asn_lower for x in ["vpn", "tor", "mullvad", "hosting", "digitalocean"]):
                flag = f"{base_flag} 🕵️"  # Proxy/Hosting sospetto
            else:
                flag = f"{base_flag} 🏢"  # Corporate standard
            
            # Formattazione nome ASN (rimuoviamo AS se già presente nel lookup)
            asn_display = asn if asn.startswith("AS") else f"AS{asn}"

        perc = (count / total) * 100
        bars = "█" * max(1, int((count / max_count) * 15))

        msg += (
            f"{i}) {flag} *{asn_display}*\n"
            f"    🌍 Country: `{country}`\n"
            f"    🌐 IP Unici: `{ip_count}`\n"
            f"    📈 Eventi: {count} ({perc:.1f}%)\n"
            f"    {bars}\n\n"
        )

    return msg

# ---------------------------------------------------------
# TOP COUNTRY — ENTERPRISE (CENTRALIZED BRIDGE)
# ---------------------------------------------------------

def lookup_country(ip: str):
    """
    Lookup Country tramite il modulo geoip centrale.
    Restituisce il country code (es. 'US', 'IT') o 'PRIVATE' per LAN.
    """
    try:
        # Importazione locale per evitare conflitti di importazione circolare
        from modules.geoip import get_params
        
        # Gestione manuale rapida per velocizzare il loop delle toplists
        if not ip or ip.startswith(("127.", "192.168.", "10.", "172.16.")):
            return "PRIVATE"

        geo_data = get_params(ip)
        
        # Estraiamo il codice ISO (es. 'IT')
        # get_params nel tuo geoip.py restituisce 'code' per l'ISO
        code = geo_data.get("code")

        # Se il codice è sconosciuto o è rete locale, restituiamo il fallback
        if not code or code in ["UN", "Local Network"]:
            return "UNKNOWN"
            
        return code
    except Exception:
        return "UNKNOWN"

def handle_topcountry():
    print("[DEBUG] handle_topcountry() — INIZIO", flush=True)

    events = load_events()
    print(f"[DEBUG] handle_topcountry() — eventi caricati: {len(events)}", flush=True)

    counter = Counter()

    for e in events:
        ip = e.get("src_ip") or e.get("dest_ip")
        if not ip:
            continue

        if ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
                          "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                          "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                          "172.30.", "172.31.")):
            country = "PRIVATE"
        else:
            country = lookup_country(ip) or "UNKNOWN"

        counter[country] += 1

    items = counter.most_common(10)
    print(f"[DEBUG] handle_topcountry() — items: {items}", flush=True)

    msg = "🌍 *Top Country — Enterprise Edition (Local MaxMind + Private)*\n\n"

    if not items:
        return msg + "Nessun dato disponibile."

    max_count = items[0][1]
    total = sum(counter.values())

    for i, (country, count) in enumerate(items, 1):
        perc = (count / total) * 100 if total else 0
        bars = "█" * max(1, int((count / max_count) * 20))

        msg += (
            f"{i}) `{country}`\n"
            f"   📈 Eventi: {count} ({perc:.1f}%)\n"
            f"   {bars}\n\n"
        )

    return msg

# ---------------------------------------------------------
# TOP SIGNATURE — ENTERPRISE (CATEGORIE + GRAFICO + %)
# ---------------------------------------------------------

def classify_signature(sig: str) -> str:
    """
    Classificazione semplice delle signature in categorie SOC.
    """
    s = sig.lower()

    if any(x in s for x in ["scan", "nmap", "probe", "recon"]):
        return "Recon"
    if any(x in s for x in ["brute", "password", "login", "auth"]):
        return "Brute Force"
    if any(x in s for x in ["malware", "trojan", "worm", "botnet"]):
        return "Malware"
    if any(x in s for x in ["sql", "xss", "overflow", "exploit"]):
        return "Exploit"
    if any(x in s for x in ["dos", "ddos"]):
        return "DoS/DDoS"
    if any(x in s for x in ["policy", "suspicious"]):
        return "Policy"
    return "Other"

def severity_badge(sev):
    sev = int(sev) if sev is not None else 3
    if sev == 1:
        return "🔴 Critical"
    if sev == 2:
        return "🟠 High"
    if sev == 3:
        return "🟡 Medium"
    return "🟢 Low"

def spotlight_signature(counter):
    if not counter:
        return None

    values = list(counter.values())
    avg = sum(values) / len(values)
    top_sig, top_val = counter.most_common(1)[0]

    if avg == 0:
        return None

    delta = ((top_val - avg) / avg) * 100
    if delta < 80:
        return None

    return top_sig, delta

def correlate_signature(events, signature):
    ips = Counter()
    asns = Counter()
    countries = Counter()

    for e in events:
        if e.get("alert", {}).get("signature") != signature:
            continue

        src = e.get("src_ip")
        dst = e.get("dest_ip")

        if src:
            ips[src] += 1
            asns[lookup_asn(src)] += 1
            countries[lookup_country(src)] += 1

        if dst:
            ips[dst] += 1
            asns[lookup_asn(dst)] += 1
            countries[lookup_country(dst)] += 1

    return ips.most_common(3), asns.most_common(3), countries.most_common(3)

def generate_heatmap(value, max_value, length=10):
    if max_value == 0:
        return "░" * length
    filled = int((value / max_value) * length)
    return "█" * filled + "░" * (length - filled)

# ---------------------------------------------------------
# TOP SIGNATURES 3.0 — ULTRA EDITION (INTELLIGENCE & TARGETING)
# ---------------------------------------------------------

def handle_topsig():
    print("[DEBUG] handle_topsig() — ULTRA EDITION V3.0 — INIZIO", flush=True)

    try:
        events = load_events()
        print(f"[DEBUG] eventi caricati: {len(events)}", flush=True)
    except Exception as e:
        print(f"[ERROR] handle_topsig() — load_events: {e}", flush=True)
        return "❌ Errore durante il caricamento degli eventi."

    counter = Counter()
    categories = Counter()
    sig_metadata = {} # Cache per Severity e Target

    # Singolo pass ottimizzato sugli eventi
    for e in events:
        if e.get("event_type") != "alert":
            continue

        alert = e.get("alert", {})
        sig = alert.get("signature")
        if not sig: continue

        counter[sig] += 1
        
        # Salva metadati (solo la prima volta per efficienza)
        if sig not in sig_metadata:
            cat = alert.get("category", "Unknown")
            sev = alert.get("severity", 3)
            sig_metadata[sig] = {"cat": cat, "sev": sev, "targets": Counter()}
            categories[cat] += 1
        
        # Tracciamento target (dest_ip)
        dst = e.get("dest_ip")
        if dst:
            sig_metadata[sig]["targets"][dst] += 1

    if not counter:
        return "📭 Nessuna signature disponibile negli ultimi eventi."

    top10 = counter.most_common(10)
    max_count = top10[0][1]
    total = sum(counter.values())

    msg = "🛡️ *Top Signatures — Ultra Edition V3.0*\n\n"

    # --- TOP 10 BLOCK ---
    for i, (sig, count) in enumerate(top10, 1):
        meta = sig_metadata[sig]
        perc = (count / total) * 100
        heat = generate_heatmap(count, max_count)
        sev_badge = severity_badge(meta["sev"])

        # Identificazione Main Target (usando Naming Engine se disponibile)
        top_target_ip = meta["targets"].most_common(1)[0][0] if meta["targets"] else "N/A"
        
        msg += (
            f"{i}) `{sig}`\n"
            f"   {sev_badge} | 🎯 Target: `{top_target_ip}`\n"
            f"   📈 Eventi: {count} ({perc:.1f}%)\n"
            f"   {heat}\n"
        )

        # Correlazioni (IP, ASN, Country)
        ips, asns, countries = correlate_signature(events, sig)
        if ips:
            msg += "   🌐 IP Sorgenti: " + ", ".join([f"{ip} ({c})" for ip, c in ips[:3]]) + "\n"
        if countries:
            msg += "   🌍 Countries: " + ", ".join([f"{ct} ({c})" for ct, c in countries[:3]]) + "\n"
        
        msg += f"   🔍 `/explain {sig.replace(' ', '_')}`\n\n"

    # --- OTHER CATEGORIES ---
    other_count = len(counter) - 10
    if other_count > 0:
        msg += f"📦 *Other Categories* ({other_count} signature)\n"
        for cat, c in categories.most_common(5):
            msg += f"- {cat}: {c}\n"
        msg += "\n"

    # --- SPOTLIGHT & SUMMARY ---
    spot = spotlight_signature(counter)
    if spot:
        s_name, delta = spot
        msg += f"🔍 *Threat Spotlight*: `{s_name}` (+{delta:.1f}% anomalie)\n\n"

    msg += "📘 *Executive Summary*\n"
    msg += f"Analizzati {total} alert. Le minacce critiche sono prioritizzate per severità e volume."

    print("[DEBUG] handle_topsig() — FINE", flush=True)
    return msg

def handle_topsigip(target_ip):
    """
    Analizza le signature IDS correlate a un singolo IP specifico.
    """
    print(f"[DEBUG] handle_topsigip({target_ip}) — INIZIO", flush=True)

    try:
        events = load_events()
    except Exception as e:
        return f"❌ Errore caricamento eventi: {e}"

    sig_counter = Counter()
    sig_severity = {}
    total_for_ip = 0

    for e in events:
        if e.get("event_type") != "alert":
            continue
        
        # Filtro: l'IP deve essere sorgente o destinazione
        if target_ip == e.get("src_ip") or target_ip == e.get("dest_ip"):
            alert = e.get("alert", {})
            sig = alert.get("signature")
            if sig:
                sig_counter[sig] += 1
                total_for_ip += 1
                if sig not in sig_severity:
                    sig_severity[sig] = alert.get("severity", 3)

    if not sig_counter:
        return f"✅ *Threat Profile: {target_ip}*\n\nNessuna signature IDS rilevata per questo host."

    items = sig_counter.most_common(10)
    msg = f"🛡️ *Signature Profile per `{target_ip}`*\n"
    msg += f"Rilevati {total_for_ip} alert totali.\n\n"

    for i, (sig, count) in enumerate(items, 1):
        sev = sig_severity.get(sig, 3)
        icon = "🔴" if sev == 1 else "🟡" if sev == 2 else "🔵"
        msg += f"{i}) {icon} `{count:3d}x` — {sig}\n"

    msg += f"\n🔍 Per un'analisi profonda: `/profile {target_ip}`"
    
    return msg

# ---------------------------------------------------------
# TOP SIGNATURES PER IP — ENTERPRISE EDITION
# ---------------------------------------------------------

def top_signatures(ip: str):
    """
    Versione compatibile col dispatcher.
    Ritorna una lista di tuple (signature, count).
    """
    events = load_events()
    counter = Counter()

    for e in events:
        src = e.get("src_ip")
        dst = e.get("dest_ip")
        if ip not in (src, dst):
            continue

        sig = e.get("alert", {}).get("signature")
        if sig:
            counter[sig] += 1

    return counter.most_common(10)

def handle_top_signatures_ip(ip: str):
    """
    FULL‑SOC EDITION:
    - Signature ranking con ASCII bars
    - Categoria SOC e Severity badge
    - MITRE mapping (Tactic/Technique)
    - Correlazioni esterne (ASN, Country)
    - Flow, Destination & Port summary
    - Executive summary tecnico
    """
    print(f"[DEBUG] handle_top_signatures_ip({ip}) — FULL-SOC — INIZIO", flush=True)

    events = load_events()
    sig_counter = Counter()
    sev_map = {}
    flows = Counter()
    dst_ports = Counter()
    dst_ips = Counter()

    # --- MITRE (se disponibile) ---
    try:
        from modules.mitre import map_mitre
        mitre_enabled = True
    except Exception as e:
        mitre_enabled = False

    # --- Raccolta dati ---
    for e in events:
        src = e.get("src_ip")
        dst = e.get("dest_ip")

        if ip not in (src, dst):
            continue

        alert = e.get("alert", {})
        sig = alert.get("signature")
        sev = alert.get("severity")

        if sig:
            sig_counter[sig] += 1
            if sig not in sev_map:
                sev_map[sig] = sev

        # Flow summary (chi parla con chi)
        if src and dst:
            flows[f"{src} → {dst}"] += 1

        # Destinazioni esterne correlate
        if dst:
            dst_ips[dst] += 1

        # Porte coinvolte
        port = e.get("dest_port")
        if port:
            dst_ports[port] += 1

    if not sig_counter:
        return None # Ritorna None per permettere al dispatcher di mostrare il messaggio di errore

    total = sum(sig_counter.values())
    top10 = sig_counter.most_common(10)
    max_count = top10[0][1]

    # --- Header ---
    msg = f"🔍 *Top Signatures per IP* `{ip}` — *FULL‑SOC Edition*\n\n"

    # --- Signature Block ---
    for i, (sig, count) in enumerate(top10, 1):
        perc = (count / total) * 100
        bars = "█" * max(1, int((count / max_count) * 15))
        cat = classify_signature(sig)
        sev_badge = severity_badge(sev_map.get(sig))

        # MITRE Mapping
        mitre_line = ""
        if mitre_enabled:
            mitre = map_mitre(sig)
            if mitre:
                mitre_line = f"   🧠 MITRE: *{mitre}*\n"

        # Correlazioni (IP, ASN, Country sorgenti)
        ips, asns, countries = correlate_signature(events, sig)

        msg += (
            f"{i}) `{sig}`\n"
            f"   {sev_badge} | 🏷 Categoria: *{cat}*\n"
            f"   📈 Eventi: {count} ({perc:.1f}%)\n"
            f"   {bars}\n"
            f"{mitre_line}"
        )

        if ips:
            msg += "   🌐 IP: " + ", ".join([f"{ipx} ({c})" for ipx, c in ips[:3]]) + "\n"
        if asns:
            msg += "   🛰 ASN: " + ", ".join([f"{asn} ({c})" for asn, c in asns[:2]]) + "\n"
        if countries:
            msg += "   🌍 Country: " + ", ".join([f"{ct} ({c})" for ct, c in countries[:2]]) + "\n"

        msg += f"   🔍 `/explain {sig.replace(' ', '_')}`\n\n"

    # --- Contextual Summaries ---
    if flows:
        msg += "📡 *Flow Summary (Top 3)*\n"
        for flow, c in flows.most_common(3):
            msg += f"- `{flow}` → {c}\n"
        msg += "\n"

    if dst_ips:
        msg += "🎯 *Destinazioni (Top 3)*\n"
        for dip, c in dst_ips.most_common(3):
            msg += f"- `{dip}` → {c}\n"
        msg += "\n"

    if dst_ports:
        msg += "🔌 *Porte (Top 3)*\n"
        for p, c in dst_ports.most_common(3):
            msg += f"- `{p}` → {c}\n"
        msg += "\n"

    # --- Executive Summary ---
    msg += "📘 *Executive Summary*\n"
    msg += (
        "Le signature rilevate mostrano correlazioni con pattern di flusso ricorrenti. "
        "L'analisi tecnica evidenzia possibili vettori d'attacco o violazioni di policy "
        "mappate secondo il framework MITRE ATT&CK.\n"
    )

    return msg

def handle_top_signatures_ip_exec(ip: str):
    """
    EXECUTIVE MODE — Sintesi manageriale delle signature per IP.
    Calcola un Risk Score dinamico basato su severità e volume.
    """
    print(f"[DEBUG] handle_top_signatures_ip_exec({ip}) — INIZIO", flush=True)
    
    events = load_events()
    sig_counter = Counter()
    sev_map = {}
    flows = Counter()
    dst_ports = Counter()
    dst_ips = Counter()

    try:
        from modules.mitre import map_mitre
        mitre_enabled = True
    except Exception as e:
        mitre_enabled = False

    # Raccolta dati
    for e in events:
        src = e.get("src_ip")
        dst = e.get("dest_ip")

        if ip not in (src, dst):
            continue

        alert = e.get("alert", {})
        sig = alert.get("signature")
        sev = alert.get("severity")

        if sig:
            sig_counter[sig] += 1
            if sig not in sev_map:
                sev_map[sig] = sev

        if src and dst:
            flows[f"{src} → {dst}"] += 1
        if dst:
            dst_ips[dst] += 1
        port = e.get("dest_port")
        if port:
            dst_ports[port] += 1

    if not sig_counter:
        return f"✅ *Executive Report: {ip}*\n\nNessuna minaccia rilevata nel periodo analizzato."

    total = sum(sig_counter.values())
    top3 = sig_counter.most_common(3)
    
    # Calcolo Risk Score Executive (0-100)
    # Media severità (pesata 60%) + Volume eventi (pesato 40%)
    avg_sev = sum((sev_map.get(sig) or 3) for sig, _ in top3) / len(top3)
    # Severity in Suricata è invertita (1 alta, 3 bassa), quindi usiamo (4 - avg_sev)
    risk = int(((4 - avg_sev) / 3) * 60 + min(40, (total / 10))) 
    risk = min(100, risk)

    if risk >= 80: risk_badge = "🔴 CRITICAL"
    elif risk >= 60: risk_badge = "🟠 HIGH"
    elif risk >= 40: risk_badge = "🟡 MEDIUM"
    else: risk_badge = "🟢 LOW"

    msg = (
        f"🛡️ *Executive Risk Report for `{ip}`*\n"
        f"Status: {risk_badge} — **Score: {risk}/100**\n\n"
        "📌 *Top Security Insights*\n"
    )

    for sig, count in top3:
        sev_badge = severity_badge(sev_map.get(sig))
        cat = classify_signature(sig)
        mitre = map_mitre(sig) if mitre_enabled else None

        msg += f"- `{count}x` *{sig}* ({cat}) {sev_badge}"
        if mitre:
            msg += f" \n  🧠 MITRE: {mitre}"
        msg += "\n"

    # Sintesi Risorse (Flows/Ports)
    msg += "\n📡 *Infrastruttura*\n"
    if flows:
        main_flow = flows.most_common(1)[0][0]
        msg += f"• Traffico prevalente: `{main_flow}`\n"
    if dst_ports:
        main_port = dst_ports.most_common(1)[0][0]
        msg += f"• Porta più utilizzata: `{main_port}`\n"

    # Executive summary
    msg += (
        "\n📘 *Executive Summary*\n"
        "L'host presenta pattern di comunicazione che richiedono attenzione. "
        "L'elevato numero di alert su specifiche categorie indica una possibile "
        "compromissione o un uso improprio delle risorse di rete. Si consiglia "
        "un'ispezione approfondita dei flussi criptati."
    )

    return msg

# ---------------------------------------------------------
# TOP FLOWS — ENTERPRISE (V3.0 PROTOCOL-AWARE) - ELITE VERSION
# ---------------------------------------------------------
def handle_topflows():
    print("[DEBUG] handle_topflows() — INIZIO (Elite Integration)", flush=True)

    # Importazione dinamica motori di naming e triage
    try:
        from modules.naming_engine import get_asset_info
        from modules.profile import add_triage_links
    except ImportError:
        get_asset_info = None
        add_triage_links = lambda ip, s: ""

    try:
        events = load_events()
        print(f"[DEBUG] handle_topflows() — eventi caricati: {len(events)}", flush=True)
    except Exception as e:
        print(f"[ERROR] handle_topflows() — errore load_events: {e}", flush=True)
        return "❌ Errore durante il caricamento degli eventi."

    counter = Counter()
    flow_meta = {}

    try:
        for e in events:
            src = e.get("src_ip")
            dst = e.get("dest_ip")

            if not src or not dst:
                continue

            flow_key = f"{src} → {dst}"
            counter[flow_key] += 1

            # --- ESTRAZIONE DETTAGLI PROTOCOLLO ---
            app_proto = str(e.get("app_proto", "")).lower()
            detail = None

            if app_proto == "dns":
                dns_data = e.get("dns", {})
                rrname = dns_data.get("rrname") or (dns_data.get("query", [{}])[0].get("rrname") if dns_data.get("query") else None)
                if rrname: detail = f"🏷 DNS: {rrname}"
            elif app_proto == "tls":
                sni = e.get("tls", {}).get("sni")
                if sni: detail = f"🔒 SNI: {sni}"
            elif app_proto == "http":
                host = e.get("http", {}).get("hostname")
                if host: detail = f"🌐 Host: {host}"

            # --- POPOLAMENTO META ---
            if flow_key not in flow_meta:
                src_scope = classify_ip_scope(src)
                dst_scope = classify_ip_scope(dst)

                # Naming degli asset
                src_name = f" ({get_asset_info(src)['name']})" if get_asset_info and src_scope == "PRIVATE" and get_asset_info(src) else ""
                dst_name = f" ({get_asset_info(dst)['name']})" if get_asset_info and dst_scope == "PRIVATE" and get_asset_info(dst) else ""

                try:
                    src_country = lookup_country(src) if src_scope == "PUBLIC" else "LAN"
                    dst_country = lookup_country(dst) if dst_scope == "PUBLIC" else "LAN"
                except: src_country = dst_country = "UNKNOWN"

                try:
                    src_asn = lookup_asn(src) if src_scope == "PUBLIC" else "Internal"
                    dst_asn = lookup_asn(dst) if dst_scope == "PUBLIC" else "Internal"
                except: src_asn = dst_asn = "UNKNOWN"

                flow_meta[flow_key] = {
                    "src": src, "dst": dst,
                    "src_name": src_name, "dst_name": dst_name,
                    "src_scope": src_scope, "dst_scope": dst_scope,
                    "src_country": src_country or "UNKNOWN",
                    "dst_country": dst_country or "UNKNOWN",
                    "src_asn": src_asn or "UNKNOWN",
                    "dst_asn": dst_asn or "UNKNOWN",
                    "proto": app_proto.upper() or e.get("proto", "L4"),
                    "details": set()
                }

            if detail:
                flow_meta[flow_key]["details"].add(detail)

    except Exception as e:
        print(f"[ERROR] handle_topflows() — errore durante parsing: {e}", flush=True)
        return "❌ Errore durante l'analisi dei flussi."

    items = counter.most_common(10)
    msg = "🔀 *Top Flows — Elite Mapping (V3.1)*\n\n"

    if not items:
        return msg + "Nessun dato disponibile."

    max_count = items[0][1]
    total = sum(counter.values())

    try:
        for i, (flow_key, count) in enumerate(items, 1):
            meta = flow_meta.get(flow_key)
            if not meta: continue

            p = meta["proto"]
            emoji = "🔍" if p == "DNS" else "🔒" if p == "TLS" else "🌐" if p == "HTTP" else "🔄"
            
            src_flag = get_flag(meta["src_country"], meta["src_scope"], meta["src_asn"])
            dst_flag = get_flag(meta["dst_country"], meta["dst_scope"], meta["dst_asn"])

            perc = (count / total) * 100
            bars = "▬" * max(1, int((count / max_count) * 15))

            msg += (
                f"{i}) {emoji} {src_flag} `{meta['src']}`{meta['src_name']}\n"
                f"    ➔ {dst_flag} `{meta['dst']}`{meta['dst_name']} *[{p}]*\n"
                f"    🛰 `ASN: {meta['dst_asn']}`\n"
                f"    📈 Eventi: {count} ({perc:.1f}%) {bars}\n"
            )

            if meta["details"]:
                for d in sorted(list(meta["details"]))[:2]:
                    msg += f"    📝 `{d}`\n"
            
            # Triage link se la destinazione è pubblica o interessante
            if meta["dst_scope"] == "PUBLIC":
                msg += f"    ⚡ {add_triage_links(meta['dst'], 0.0)}\n"

            msg += "\n"

    except Exception as e:
        print(f"[ERROR] handle_topflows() — errore formattazione: {e}", flush=True)
        return "❌ Errore report."

    return msg

# ---------------------------------------------------------
# TOP PORTS — ENTERPRISE (V3.0 SERVICE-AWARE)
# ---------------------------------------------------------
def handle_topports():
    print("[DEBUG] handle_topports() — INIZIO", flush=True)

    events = load_events()
    port_counter = Counter()
    port_top_talker = {} # Per ogni porta, memorizziamo l'IP più attivo

    for e in events:
        # Consideriamo sia sorgente che destinazione per avere una visione d'insieme
        # ma diamo priorità alla Dest Port (che definisce il servizio)
        p = e.get("dest_port")
        ip = e.get("src_ip")
        
        if p:
            port_counter[p] += 1
            # Teniamo traccia del "Top Talker" per quella porta
            if p not in port_top_talker:
                port_top_talker[p] = Counter()
            if ip: port_top_talker[p][ip] += 1

    if not port_counter:
        return "ℹ️ Nessun dato sulle porte disponibile."

    items = port_counter.most_common(10)
    max_count = items[0][1]
    total = sum(port_counter.values())

    # Dizionario rapido per i servizi comuni
    common_services = {
        53: "DNS", 80: "HTTP", 443: "HTTPS", 22: "SSH", 23: "Telnet",
        25: "SMTP", 123: "NTP", 161: "SNMP", 389: "LDAP", 445: "SMB",
        3389: "RDP", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 5060: "SIP"
    }

    msg = "🔌 *Top Services — Enterprise Edition (V3.0)*\n\n"

    for i, (port, count) in enumerate(items, 1):
        try:
            # Logica di classificazione porta
            service = common_services.get(port, "Unknown / Dynamic")
            p_type = "🟢 Well-Known" if port < 1024 else "🟡 Registered" if port < 49152 else "🔴 Dynamic/Ephemeral"

            perc = (count / total) * 100
            bars = "█" * max(1, int((count / max_count) * 20))

            # Identifichiamo il principale utilizzatore di questa porta
            top_ip = port_top_talker[port].most_common(1)[0][0] if port in port_top_talker else "N/A"
            scope = classify_ip_scope(top_ip)

            msg += (
                f"{i}) Porta `{port}` — *{service}*\n"
                f"    🏷 Tipo: {p_type}\n"
                f"    🏆 Top Talker: `{top_ip}` [{scope}]\n"
                f"    📈 Volumi: {count} ({perc:.1f}%)\n"
                f"    {bars}\n\n"
            )
        except Exception:
            # Gestione silenziosa per evitare il blocco del bot
            msg += f"{i}) Porta `{port}` — *Errore analisi*\n\n"

    return msg

# ---------------------------------------------------------
# TOP PROTOCOLS — ENTERPRISE
# ---------------------------------------------------------

def handle_topproto():
    import requests
    import json
    try:
        # Query di aggregazione diretta a Elasticsearch (istantanea e accurata)
        url = "https://localhost:9200/.ds-logs-suricata.eve-*/_search"
        headers = {"Content-Type": "application/json"}
        query = {
            "size": 0,
            "aggs": {
                "protocols": {
                    "terms": {
                        "field": "proto",
                        "size": 10
                    }
                }
            }
        }
        
        # Credenziali e configurazione (allineate alla tua curl di successo)
        resp = requests.post(
            url, 
            headers=headers, 
            auth=('elastic', os.environ.get('ELASTIC_PASS', 'changeme')), 
            json=query, 
            verify=False, 
            timeout=10
        )
        
        if resp.status_code != 200:
            return f"❌ Errore Elasticsearch: {resp.status_code}"
        
        data = resp.json()
        buckets = data.get("aggregations", {}).get("protocols", {}).get("buckets", [])
        
        if not buckets:
            return "🚦 Nessun protocollo trovato negli eventi recenti."
        
        # Calcolo totale per le percentuali
        total_events = sum(b["doc_count"] for b in buckets)
        max_count = buckets[0]["doc_count"] if buckets else 1
        
        lines = ["📡 *Top Protocols — Enterprise Edition*\n"]
        
        for i, b in enumerate(buckets, 1):
            proto = b["key"]
            count = b["doc_count"]
            pct = (count / total_events) * 100 if total_events > 0 else 0
            bar_len = int((count / max_count) * 20)
            bar = "█" * bar_len
            
            lines.append(f"{i}) 🔹 Protocollo `{proto}`")
            lines.append(f"   📈 Eventi: {count} ({pct:.1f}%)")
            lines.append(f"   {bar}\n")
        
        return "\n".join(lines)
        
    except Exception as e:
        return f"❌ Errore durante l'analisi dei protocolli: {e}"


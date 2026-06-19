# modules/hunt/hunt_filters.py

from modules.intelligence import load_events
from modules.enrichment import geoip_lookup
import json
import geoip2.database

def escape_md(text):
    if not text: return ""
    return str(text).replace('_', '\\_').replace('*', '\\*').replace('`', '\\`').replace('[', '\\[')

def _build_report(title, results, offset=0, limit=15, cmd_context=None):
    if not isinstance(results, list) or not results:
        return "⚠️ Nessun dato trovato per questo criterio.", None

    # FORZIAMO i tipi a intero per evitare l'errore 'int' and 'str'
    try:
        offset = int(offset)
        limit = int(limit)
    except:
        offset = 0
        limit = 15

    total_all = len(results)
    total_events = sum(r.get("count", 0) for r in results)

    results_sorted = sorted(results, key=lambda x: x.get("count", 0), reverse=True)
    page_results = results_sorted[offset : offset + limit]

    current_page = (offset // limit) + 1
    total_pages = (total_all + limit - 1) // limit

    report = f"{title}\n"
    report += f"📄 Pagina: *{current_page}* / *{total_pages}*\n"
    report += f"Host: *{total_all}* | Eventi: *{total_events}*\n"
    report += "──────────────────────────────\n\n"

    for idx, r in enumerate(page_results, start=offset + 1):
        ip = r.get("ip", "N/D")
        count = r.get("count", 0)
        pct = (count / total_events) * 100 if total_events else 0
        bar_size = int(pct / 5)
        bar = "█" * bar_size + "░" * (20 - bar_size)

        report += f"*{idx}. {escape_md(ip)}* — {count} ev\n`{bar[:20]}`\n"
        
        details = r.get("details", {})
        sigs = details.get("Sig", []) or details.get("Query", [])
        unique_sigs = list(dict.fromkeys([str(s) for s in sigs if s]))[:2]
        
        if unique_sigs:
            report += f"  └ {', '.join([escape_md(s) for s in unique_sigs])}\n"
        report += "\n"

    kb = {"inline_keyboard": [[]]}
    if cmd_context:
        # Qui usiamo somme tra interi sicuri
        if offset > 0:
            kb["inline_keyboard"][0].append({"text": "⬅️", "callback_data": f"page:{cmd_context}:{max(0, offset-limit)}"})
        if offset + limit < total_all:
            kb["inline_keyboard"][0].append({"text": "➡️", "callback_data": f"page:{cmd_context}:{offset+limit}"})

    return report, (kb if kb["inline_keyboard"][0] else None)

def handle_huntdomain(parts, offset=0):
    if len(parts) < 2: 
        return "Uso: /huntdomain <domain>", None
    
    target = parts[1].lower()
    
    # 🚨 FORZIAMO il caricamento dei flussi per trovare i domini (DNS, TLS, HTTP)
    events = load_events(include_flows=True)

    if not events:
        return "⚠️ Nessun evento caricato dai log (verifica permessi o traffico).", None

    aggregator = {}

    for e in events:
        if not e or not isinstance(e, dict): 
            continue

        # Inizializzazione vettori di ricerca
        rrname = ""
        sni = ""
        http_host = ""

        # 1. Estrazione DNS
        dns_data = e.get("dns")
        if isinstance(dns_data, dict):
            rrname = str(dns_data.get("rrname") or "").lower()
        elif isinstance(dns_data, list) and len(dns_data) > 0:
            if isinstance(dns_data[0], dict):
                rrname = str(dns_data[0].get("rrname") or "").lower()

        # 2. Estrazione TLS (Server Name Indication)
        tls_data = e.get("tls")
        if isinstance(tls_data, dict):
            sni = str(tls_data.get("sni") or "").lower()

        # 3. Estrazione HTTP Hostname
        http_data = e.get("http")
        if isinstance(http_data, dict):
            http_host = str(http_data.get("hostname") or "").lower()

        # --- LOGICA DI MATCH ---
        # Verifichiamo se il target è presente in uno dei tre campi
        if target in rrname or target in sni or target in http_host:
            # Chi ha generato la richiesta? (Priorità a src_ip)
            src_ip = e.get("src_ip") or e.get("dest_ip") or "unknown"

            if src_ip not in aggregator:
                aggregator[src_ip] = {
                    "ip": src_ip, 
                    "count": 0, 
                    "details": {"Sig": []}
                }

            aggregator[src_ip]["count"] += 1

            # Identifichiamo quale stringa esatta ha causato il match per il report
            found_name = next((name for name in [rrname, sni, http_host] if target in name), "")
            
            # Aggiungiamo ai dettagli se non già presente (max 5 dettagli per host)
            if found_name and found_name not in aggregator[src_ip]["details"]["Sig"]:
                if len(aggregator[src_ip]["details"]["Sig"]) < 5:
                    aggregator[src_ip]["details"]["Sig"].append(found_name)

    # Conversione per il builder del report
    results = list(aggregator.values())

    if not results:
        return f"🔍 Nessun riscontro per `{escape_md(target)}` negli ultimi log (OMNI-SCAN completato).", None

    return _build_report(
        f"🌐 *Hunting Domain — {target}*", 
        results, 
        offset, 
        cmd_context=f"huntdomain:{target}"
    )

def handle_huntasn(parts, offset=0):
    """
    [V4.1 - LOCAL DB POWERED] 
    Incrocia i log di Suricata con il DB MaxMind locale via asn_engine.
    """
    try:
        from modules import intelligence as intel
        from modules.asn_engine import lookup_asn  # Importiamo il tuo motore
    except ImportError:
        return "❌ Errore: Modulo intelligence o asn_engine non trovato.", None

    if len(parts) < 2:
        return "⚠️ Uso: `/huntasn <Nome/ID>`", None

    # Pulizia input (es. "AS15169" -> "15169", "google" -> "GOOGLE")
    query = " ".join(parts[1:]).upper()
    clean_query = query.replace("AS", "").strip()
    
    events = intel.load_events(hours=24)
    aggregator = {}

    for e in events:
        if not isinstance(e, dict): continue
        
        # Prendiamo l'IP di destinazione (esterno) per capire l'ASN
        dest_ip = e.get("dest_ip")
        if not dest_ip: continue

        # --- IL CUORE DELLA LOGICA ---
        # Chiediamo al tuo DB locale a chi appartiene questo IP
        found_asn = lookup_asn(dest_ip) # Ritorna es. "15169"
        
        # Facciamo il match:
        # 1. Se l'ASN numerico coincide con la query
        # 2. O se (fallback) la query testuale è in SNI/Hostname
        match = False
        if clean_query == found_asn:
            match = True
        else:
            # Fallback per ricerca testuale (es. "GOOGLE")
            sni = str(e.get("tls", {}).get("sni", "")).upper()
            if query in sni:
                match = True

        if match:
            src_ip = e.get("src_ip") or "unknown"
            if src_ip not in aggregator:
                aggregator[src_ip] = {"ip": src_ip, "count": 0, "details": {"Sig": set()}}
            
            aggregator[src_ip]["count"] += 1
            sig = e.get("alert", {}).get("signature") or e.get("app_proto") or "Flow"
            aggregator[src_ip]["details"]["Sig"].add(str(sig))

    if not aggregator:
        return f"🔍 Nessun evento trovato per ASN `{query}` nelle ultime 24 ore.", None

    # Builder
    results = []
    for item in sorted(aggregator.values(), key=lambda x: x['count'], reverse=True):
        item["details"]["Sig"] = list(item["details"]["Sig"])[:3]
        results.append(item)

    return _build_report(
        f"🏢 *HUNTING ASN — {query}*",
        results,
        offset,
        cmd_context=f"huntasn:{clean_query}"
    )

def handle_huntcountry(parts, offset=0):
    if len(parts) < 2: return "Uso: /huntcountry <CC>", None
    cc = parts[1].upper()
    events = load_events()
    aggregator = {}
    try:
        with geoip2.database.Reader("/opt/nanobot/data/GeoLite2-Country.mmdb") as reader:
            for e in events:
                if not e: continue
                ip = e.get("dest_ip") or e.get("src_ip")
                if not ip or ip.startswith(("192.168.", "10.")): continue
                try:
                    if reader.country(ip).country.iso_code == cc:
                        src = e.get("src_ip") or "unknown"
                        if src not in aggregator: aggregator[src] = {"ip": src, "count": 0, "details": {"Sig": []}}
                        aggregator[src]["count"] += 1
                        aggregator[src]["details"]["Sig"].append(e.get("signature"))
                except: continue
    except Exception as err: return f"Errore DB: {err}", None
    return _build_report(f"🌍 *Hunting Country — {cc}*", list(aggregator.values()), offset, f"huntcountry:{cc}")

def handle_huntproto(parts, offset=0):
    """
    [V7.9 - STABLE] Deep Protocol Inspection.
    Gestione avanzata per Suricata EVE JSON con supporto a liste di query.
    """
    if len(parts) < 2:
        return "Uso: /huntproto <proto>", None

    proto = parts[1].upper()
    # include_flows=True è vitale per i protocolli senza alert (DNS/TLS)
    events = load_events(include_flows=True)
    aggregator = {}

    for e in events:
        if not e or not isinstance(e, dict):
            continue

        e_proto = str(e.get("proto") or "").upper()
        e_app = str(e.get("app_proto") or "").upper()

        if proto == e_proto or proto == e_app:
            ip = e.get("src_ip") or "unknown"
            if ip not in aggregator:
                aggregator[ip] = {"ip": ip, "count": 0, "details": {"Sig": []}}

            aggregator[ip]["count"] += 1

            # --- ESTRAZIONE DETTAGLIO PROFONDO ---
            detail = ""

            if e_app == "HTTP":
                h = e.get("http", {})
                detail = h.get('hostname') or h.get('url') or 'Host Ignoto'

            elif e_app == "DNS":
                dns = e.get("dns", {})
                d_name = None
                # Se Suricata restituisce una lista (molto comune per query multiple)
                if isinstance(dns, list) and len(dns) > 0:
                    first = dns[0]
                    d_name = first.get("rrname") or first.get("query") if isinstance(first, dict) else None
                elif isinstance(dns, dict):
                    d_name = dns.get("rrname") or dns.get("query")
                
                detail = f"{d_name}" if d_name else "DNS Query"

            elif e_app == "TLS":
                tls = e.get("tls", {})
                detail = tls.get('sni') or 'No SNI'

            elif e_app == "SMB":
                smb = e.get("smb", {})
                detail = f"SMB: {smb.get('filename') or 'Accesso Share'}"

            else:
                detail = e.get("signature") or f"Flow {e_proto}/{e_app}"

            # Aggiunta e pulizia
            if detail and detail not in aggregator[ip]["details"]["Sig"]:
                if len(aggregator[ip]["details"]["Sig"]) < 3:
                    # Sanitize per Telegram Markdown
                    clean_detail = str(detail).strip()
                    aggregator[ip]["details"]["Sig"].append(clean_detail[:50])

    results = list(aggregator.values())
    if not results:
        return f"🔍 Nessun flusso `{proto}` trovato.", None

    return _build_report(
        f"🔌 *Deep Proto Hunting — {proto}*",
        results,
        offset,
        cmd_context=f"huntproto:{proto}"
    )

def handle_huntja3(parts, offset=0):
    """
    [V4.4] Cerca impronte digitali JA3/JA3S in TLS e QUIC con gestione dizionari.
    """
    try:
        from modules import intelligence as intel
    except ImportError:
        return "❌ Errore modulo intelligence.", None

    if len(parts) < 2:
        return "⚠️ Uso: `/huntja3 <hash>`", None

    target_hash = parts[1].lower().strip()
    events = intel.load_events(hours=24)
    aggregator = {}

    for e in events:
        # Estrazione dati TLS e QUIC
        tls_data = e.get("tls", {})
        quic_data = e.get("quic", {})
        
        # LOGICA DI ESTRAZIONE SICURA
        raw_ja3 = None
        
        # 1. Controlla TLS (standard)
        raw_ja3 = tls_data.get("ja3") or tls_data.get("ja3s")
        
        # 2. Controlla QUIC (spesso un dizionario nei nuovi log)
        if not raw_ja3:
            q_ja3 = quic_data.get("ja3") or quic_data.get("ja3s")
            if isinstance(q_ja3, dict):
                raw_ja3 = q_ja3.get("hash") # Estrae solo l'hash dal dizionario
            else:
                raw_ja3 = q_ja3 # Se è già stringa, lo prende così

        # VALIDAZIONE E MATCHING
        if raw_ja3 and isinstance(raw_ja3, str):
            if raw_ja3.lower() == target_hash:
                src_ip = e.get("src_ip", "unknown")
                if src_ip not in aggregator:
                    aggregator[src_ip] = {"ip": src_ip, "count": 0, "details": {"Dest": set()}}
                
                aggregator[src_ip]["count"] += 1
                dest_ip = e.get("dest_ip", "Unknown")
                aggregator[src_ip]["details"]["Dest"].add(dest_ip)

    if not aggregator:
        return f"🔍 Nessun match per l'hash `{target_hash[:12]}...`", None

    results = []
    for item in sorted(aggregator.values(), key=lambda x: x['count'], reverse=True):
        item["details"]["Dest"] = list(item["details"]["Dest"])[:2]
        results.append(item)

    return _build_report(
        f"🔐 *HUNTING JA3/JA3S — {target_hash[:8]}*",
        results,
        offset,
        cmd_context=f"huntja3:{target_hash}"
    )

def handle_huntflow(parts, offset=0):
    if len(parts) < 2: return "Uso: /huntflow <ip>", None
    target_ip = parts[1]
    
    # Carichiamo TUTTO per quell'IP
    events = load_events(ip_filter=target_ip, include_flows=True) 
    
    if not events: 
        return f"❌ Nessun dato trovato per `{escape_md(target_ip)}` nelle ultime 24h.", None

    # Ordiniamo per timestamp decrescente (più recenti in alto)
    events = sorted(events, key=lambda x: x.get("timestamp", ""), reverse=True)
    
    total = len(events)
    limit = 20
    page = events[offset : offset + limit]
    
    report = f"🔄 *Timeline Investigation — {escape_md(target_ip)}*\n"
    report += f"Eventi totali: {total} | Mostrando {offset+1}-{min(offset+limit, total)}\n\n"
    
    for f in page:
        # Parsing ora leggibile [HH:MM:SS]
        ts = f.get('timestamp', '').split('T')[-1][:8] if 'T' in str(f.get('timestamp')) else "00:00:00"
        
        etype = str(f.get('event_type', 'flow')).upper()
        proto = str(f.get('app_proto') or f.get('proto') or 'TCP').upper()
        
        # Direzione del traffico
        if f.get('src_ip') == target_ip:
            direction = f"→ {f.get('dest_ip')}:{f.get('dest_port') or ''}"
        else:
            direction = f"← {f.get('src_ip')}"

        report += f"`[{ts}]` *{etype}* ({proto}) {escape_md(direction)}\n"

    # Paginazione
    kb = {"inline_keyboard": [[]]}
    if offset > 0:
        kb["inline_keyboard"][0].append({"text": "⬅️", "callback_data": f"page:huntflow:{target_ip}:{max(0, offset-limit)}"})
    if offset + limit < total:
        kb["inline_keyboard"][0].append({"text": "➡️", "callback_data": f"page:huntflow:{target_ip}:{offset+limit}"})
        
    return report, (kb if kb["inline_keyboard"][0] else None)

def handle_huntseverity(parts, offset=0):
    """
    [V3.9 - SOC VIEW] Ritorno alla visualizzazione espansa con firme immediate.
    """
    try:
        from modules import intelligence as intel
    except ImportError:
        return "❌ Errore: Modulo intelligence non trovato.", None

    if len(parts) < 2:
        return "⚠️ Uso: `/huntseverity <1-3>`", None

    try:
        target_sev = int(parts[1])
    except:
        return "❌ Errore: Inserisci un numero (1, 2 o 3).", None

    events = intel.load_events(hours=24)
    aggregator = {}
    total_found = 0

    for e in events:
        if not isinstance(e, dict): continue
        alert = e.get("alert", {})
        if alert.get("severity") != target_sev: continue

        ip = e.get("src_ip") or "unknown"
        if ip not in aggregator:
            aggregator[ip] = {"ip": ip, "count": 0, "sigs": []}
        
        aggregator[ip]["count"] += 1
        total_found += 1
        
        sig = alert.get("signature")
        if sig and sig not in aggregator[ip]["sigs"] and len(aggregator[ip]["sigs"]) < 3:
            aggregator[ip]["sigs"].append(sig)

    if not aggregator:
        return f"✅ Nessun alert Severity {target_sev} trovato.", None

    # Prepariamo i risultati per il builder mantenendo la tua struttura 'details'
    results = []
    sorted_hosts = sorted(aggregator.values(), key=lambda x: x['count'], reverse=True)
    
    for item in sorted_hosts:
        # Ricostruiamo esattamente il campo che il tuo builder leggeva bene
        item["details"] = {"Sig": item["sigs"]} 
        results.append(item)

    return _build_report(
        f"🚨 *HUNTING SEVERITY — LIVELLO {target_sev}*",
        results,
        offset,
        cmd_context=f"huntseverity:{target_sev}"
    )

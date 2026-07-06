# modules/suricata_narrative.py
import geoip2.database
from collections import Counter
import os

# Percorsi database di sistema (MaxMind)
GEOIP_PATH = "/usr/share/GeoIP/GeoLite2-City.mmdb"
ASN_PATH = "/usr/share/GeoIP/GeoLite2-ASN.mmdb"

def find_dns_query(data):
    """
    [V3.1] Deep DNS Scraper & Normalizer.
    Scansione ricorsiva ottimizzata per intercettare domini in log DNS, TLS (SNI) e Alert.
    """
    if not isinstance(data, dict): 
        return None

    # 1. Accesso Diretto (Percorsi comuni e performanti)
    # Cerchiamo nei campi flat o annidati standard
    targets = [
        data.get("dns", {}).get("rrname"),
        data.get("dns", {}).get("query"),
        data.get("tls", {}).get("sni"),
        data.get("alert", {}).get("metadata", {}).get("tls_sni"),
    ]
    
    for t in targets:
        if t and isinstance(t, str):
            return t.rstrip('.')

    # 2. Scansione Alert Specifici
    # Spesso gli alert di Suricata includono i dettagli DNS in strutture diverse
    alert_obj = data.get("alert")
    if isinstance(alert_obj, dict):
        # Cerchiamo info DNS annidate nell'alert
        a_dns = alert_obj.get("dns", {})
        if isinstance(a_dns, dict):
            q = a_dns.get("rrname") or a_dns.get("query")
            if q: return str(q).rstrip('.')

    # 3. Fallback Ricorsivo (Deep Search)
    # Se non abbiamo trovato nulla, scaviamo nei valori del dizionario
    for k, v in data.items():
        # Ottimizzazione: se è una stringa e sembra un dominio sospetto (es. DDNS)
        if isinstance(v, str):
            if ".ddns.net" in v or ".onion" in v:
                return v.rstrip('.')
        
        # Scansione ricorsiva delle sotto-strutture
        if isinstance(v, dict):
            res = find_dns_query(v)
            if res: 
                return res.rstrip('.')
                
    return None

def get_flow_narrative(ip, flows):
    """
    [V3.1] Deep Correlation Timeline.
    Implementa un DNS-to-IP Resolver interno per correlare flussi e domini.
    Raggruppa eventi simili in finestre temporali per una lettura SOC-grade.
    """
    if not flows:
        return "❓ _Nessun dato di flusso disponibile._"

    lan_prefixes = ("192.168.", "10.", "172.16.", "127.", "fe80:", "::1")
    groups = []
    WINDOW_SECONDS = 45 # Finestra di correlazione ottimizzata
    
    # --- MOTORE DI CORRELAZIONE DNS (V3.1) ---
    # Mappiamo gli IP alle risoluzioni DNS trovate nel set di dati
    dns_resolver = {}
    for f in flows:
        if f.get("event_type") == "dns":
            query = find_dns_query(f)
            if query:
                # Se il log DNS ha risposte, mappiamo ogni IP al dominio
                answers = f.get("dns", {}).get("answers", [])
                for ans in answers:
                    ip_resolved = ans.get("rdata")
                    if ip_resolved and not ip_resolved.startswith(lan_prefixes):
                        dns_resolver[ip_resolved] = query.rstrip('.')

    # Inizializzazione GeoIP
    reader_city, reader_asn = None, None
    try:
        if os.path.exists(GEOIP_PATH): reader_city = geoip2.database.Reader(GEOIP_PATH)
        if os.path.exists(ASN_PATH): reader_asn = geoip2.database.Reader(ASN_PATH)
    except: pass

    # Ordinamento temporale garantito
    flows.sort(key=lambda x: x.get("timestamp", ""))

    for f in flows:
        # 1. Parsing Tempo
        raw_ts = f.get("timestamp", "")
        ts_hhmmss = raw_ts.split('T')[-1][:8]
        try:
            h, m, s = map(int, ts_hhmmss.split(':'))
            current_total_sec = h * 3600 + m * 60 + s
        except: continue

        # 2. Estrazione Info
        etype = f.get("event_type")
        proto = str(f.get("app_proto") or f.get("network.protocol") or f.get("proto") or "TCP").upper()
        dst_ip = str(f.get("dest_ip", ""))
        dport = f.get("dest_port")

        info = ""
        severity_icon = "🔹"

        # LOGICA DI ARRICCHIMENTO NARRATIVO
        if etype == "alert":
            alert_data = f.get("alert", {})
            sig = alert_data.get("signature", "Unknown Signature")
            sev = alert_data.get("severity", 3)
            severity_icon = "🔴" if sev == 1 else "🟠" if sev == 2 else "🟡"
            info = f"*ALERT:* `{sig}`"
        
        elif etype == "dns":
            query = find_dns_query(f)
            if query:
                info = f"Query DNS per `{query.rstrip('.')}`"
                severity_icon = "🏷️"

        elif etype == "tls" or "tls" in f:
            tls_data = f.get("tls", {})
            sni = f.get("tls.sni") or (tls_data.get("sni") if isinstance(tls_data, dict) else None)
            # Se non c'è lo SNI, usiamo il resolver interno
            domain = sni or dns_resolver.get(dst_ip)
            if domain:
                info = f"Sessione TLS su `{domain}`"
                severity_icon = "🔐"
            else:
                info = f"Sessione TLS verso `{dst_ip}`"
                severity_icon = "🔒"

        if not info:
            # Fallback per flussi generici o porte note
            domain_resolved = dns_resolver.get(dst_ip)
            if domain_resolved:
                info = f"Connessione a `{domain_resolved}`"
            elif dport == 444:
                info = "Interfaccia Proxy (NPM Admin)"
                severity_icon = "🟡"
            elif dport == 53: 
                continue # Spesso ridondante se abbiamo già i log DNS
            else:
                info = f"Traffico su porta `{dport}`"

        # 3. GeoIP Labeling
        if dst_ip and not any(dst_ip.startswith(p) for p in lan_prefixes):
            label = "🌐 WAN"
            if reader_city:
                try: 
                    country = reader_city.city(dst_ip).country.name
                    if country: label = f"🌐 {country}"
                except: pass
            if reader_asn:
                try: 
                    asn_org = reader_asn.asn(dst_ip).autonomous_system_organization
                    if asn_org: label += f" ({asn_org[:15]})"
                except: pass
        else:
            label = "🏠 LAN"

        # 4. Windowing (Grouping)
        flow_key = f"{label}|{proto}|{info}"
        is_merged = False
        if groups:
            last_g = groups[-1]
            if last_g['key'] == flow_key and (current_total_sec - last_g['last_sec']) <= WINDOW_SECONDS:
                last_g['end_time'] = ts_hhmmss
                last_g['count'] += 1
                last_g['last_sec'] = current_total_sec
                is_merged = True

        if not is_merged:
            groups.append({
                'key': flow_key,
                'start_time': ts_hhmmss,
                'end_time': ts_hhmmss,
                'label': label,
                'proto': proto,
                'info': info,
                'icon': severity_icon,
                'count': 1,
                'last_sec': current_total_sec
            })

    if reader_city: reader_city.close()
    if reader_asn: reader_asn.close()

    # --- 5. Analisi Comportamentale & Formattazione Finale (V3.1) ---
    # Recuperiamo il behavior basandoci sui flussi analizzati
    behavior = get_behavior_narrative(flows)

    narrative = [
        f"🌊 *Timeline Investigativa Correlata: {ip}*",
        f"{behavior}",
        "" # Spazio per leggibilità
    ]

    # Limitata agli ultimi 15 gruppi
    for g in groups[-15:]:
        # PROTEZIONE TOTALE: Estrazione sicura dei dati del gruppo
        start = g.get('start_time', '00:00:00')
        end = g.get('end_time', start)
        count = g.get('count', 1)
        
        time_display = f"[{start}]" if count == 1 else f"[{start} - {end}]"
        count_display = f" 🔄 `x{count}`" if count > 1 else ""

        # Costruzione della riga con get() sicuri
        try:
            line = f"• `{time_display}` {g.get('icon', '🔹')} {g.get('label', 'Log')} | {g.get('proto', 'TCP')} {g.get('info', '')}{count_display}"
            narrative.append(line)
        except Exception as ex:
            # Se ancora fallisce, logghiamo esattamente cosa manca
            print(f"DEBUG CRASH TOTALE: g keys={list(g.keys())}")
            narrative.append(f"• `{time_display}` ⚠️ Errore di rendering")

    return "\n".join(narrative)

def get_stats_narrative(events, alerts, filter_dns=True):
    """
    [V3.1] Report SOC Executive - Protocol-Aware & Visibility Focus.
    Analizza la natura del traffico (Cifrato vs Chiaro) e segmenta il perimetro.
    """
    if not events:
        return "❓ _Dati insufficienti per generare statistiche._"

    lan_prefixes = ("192.168.", "10.", "172.16.", "127.", "fe80:", "::1")
    public_dns = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"}

    # Contatori e Accumulatori
    stats = {"internal": 0, "outbound": 0, "inbound": 0}
    wan_countries, wan_orgs, protocols = [], [], []
    ip_talkers = Counter()
    
    # Metriche di Visibilità (V3.1)
    encrypted_count = 0
    total_analyzed = 0

    # Inizializzazione GeoIP
    r_city, r_asn = None, None
    try:
        if os.path.exists(GEOIP_PATH): r_city = geoip2.database.Reader(GEOIP_PATH)
        if os.path.exists(ASN_PATH): r_asn = geoip2.database.Reader(ASN_PATH)
    except:
        pass

    for e in events:
        src, dst = str(e.get("src_ip", "")), str(e.get("dest_ip", ""))
        total_analyzed += 1

        # 1. Filtro DNS
        if filter_dns and (dst in public_dns or src in public_dns):
            continue

        # 2. Visibilità Protocollo (TLS/QUIC Detection)
        app_proto = str(e.get("app_proto") or "").upper()
        event_type = str(e.get("event_type") or "").upper()
        if app_proto in ["TLS", "QUIC"] or event_type == "TLS":
            encrypted_count += 1

        # 3. Classificazione Perimetro
        is_src_lan = src.startswith(lan_prefixes)
        is_dst_lan = dst.startswith(lan_prefixes)

        if is_src_lan:
            ip_talkers[src] += 1

        if is_src_lan and is_dst_lan:
            stats["internal"] += 1
        elif is_src_lan:
            stats["outbound"] += 1
        elif is_dst_lan:
            stats["inbound"] += 1

        # 4. Intelligence WAN
        if not is_dst_lan or not is_src_lan:
            # FIX: usa event_type come fallback se app_proto è vuoto
            # Questo permette di vedere TLS, DNS, HTTP invece di solo TCP
            event_type_raw = str(e.get("event_type") or "").upper()
            if app_proto and app_proto not in ["", "UNKNOWN"]:
                proto = app_proto
            elif event_type_raw in ["TLS", "DNS", "HTTP", "QUIC", "SSH", "SMTP"]:
                proto = event_type_raw
            else:
                proto = (e.get("proto") or "TCP").upper()
            protocols.append(proto)
            target = dst if is_src_lan else src

            if target and not target.startswith(lan_prefixes):
                if r_city:
                    try:
                        c = r_city.city(target).country.name
                        if c: wan_countries.append(c)
                    except: pass
                if r_asn:
                    try:
                        o = r_asn.asn(target).autonomous_system_organization
                        if o: wan_orgs.append(o)
                    except: pass

    # Chiusura database
    if r_city: r_city.close()
    if r_asn: r_asn.close()

    eff_total = sum(stats.values())
    if eff_total == 0:
        return "🧹 _Statistiche vuote dopo il filtraggio DNS._"

    # --- CALCOLO METRICHE V3.1 ---
    ratio_alert = (len(alerts) / eff_total * 100) if eff_total > 0 else 0
    # Protezione divisione per zero se non ci sono eventi analizzabili
    ratio_enc = (encrypted_count / total_analyzed * 100) if (total_analyzed and total_analyzed > 0) else 0

    # --- FORMATTAZIONE OUTPUT (V3.1 con Behavior Integration) ---
    # Definizione Visibilità e Behavior
    visibility_status = "🟢 ALTA" if ratio_enc < 45 else "🟠 MEDIA" if ratio_enc < 75 else "🔴 BASSA"
    behavior = get_behavior_narrative(events)

    p_int = (stats['internal'] / eff_total) * 10
    p_out = (stats['outbound'] / eff_total) * 10
    bar_dist = "🏠" * int(p_int) + "📤" * int(p_out) + "📥" * max(0, 10 - int(p_int) - int(p_out))
    bar_alert = "█" * max(1, int(ratio_alert / 10)) if ratio_alert > 0 else "░" * 10

    msg = [
        "📊 **SURICATA EXECUTIVE SUMMARY V3**",
        f"_(Analizzati {eff_total} eventi significativi)_",
        "",
        f"{behavior}", # Il contesto comportamentale ora è in primo piano
        f"👁️ **Visibilità SOC**: `{visibility_status}` ({ratio_enc:.1f}% Cifrato)",
        f"⚠️ **Threat Level**: `[{bar_alert[:10]}]` {ratio_alert:.1f}%",
        f"🗺️ **Distribuzione**: `[{bar_dist[:10]}]`",
        f"  • Locale: `{stats['internal']}` | Internet: `{stats['outbound'] + stats['inbound']}`",
        "",
        f"📡 **Protocolli**: `{' | '.join([f'{p}: {int(n/len(protocols)*100)}%' for p, n in Counter(protocols).most_common(3)])}`" if protocols else "📡 **Protocolli**: `N/D`",
        f"🌍 **Top Geo**: `{' | '.join([f'{c}' for c, _ in Counter(wan_countries).most_common(2)])}`" if wan_countries else "🌍 **Top Geo**: `Locale`",
        f"🏢 **Top ASN**: `{' | '.join([f'{o[:20]}' for o, _ in Counter(wan_orgs).most_common(2)])}`" if wan_orgs else "🏢 **Top ASN**: `Privato`",
        "",
        f"🚨 **Firma Top**: `{Counter(a.get('alert',{}).get('signature') for a in alerts).most_common(1)[0][0][:50] if alerts else '✅ Nessun Alert rilevato'}...`",
        "",
        "🔝 **Top IP Talkers**",
    ]

    for ip, count in ip_talkers.most_common(4):
        msg.append(f"- `{ip}` → {count} ev.")

    return "\n".join(msg)

def get_behavior_narrative(events):
    """
    [V3.1] Analisi Comportamentale Euristica Blindata.
    Traduce i flussi e gli SNI in attività umane riconoscibili.
    """
    try:
        # Estrazione sicura degli SNI
        snis = []
        for e in events:
            if isinstance(e, dict) and e.get('event_type') == 'tls':
                # Accesso protetto ai campi nidificati
                tls_data = e.get('tls')
                if isinstance(tls_data, dict):
                    sni = tls_data.get('sni')
                    if sni:
                        snis.append(str(sni).lower())
        
        snis = [s for s in snis if s]

        if not snis:
            # Fallback sicuro sui protocolli
            protos = Counter([e.get("app_proto", "unknown") for e in events if isinstance(e, dict)]).most_common(1)
            if protos and protos[0][0] != "unknown":
                return f"🔌 **Attività**: Traffico prevalente via protocollo `{str(protos[0][0]).upper()}`."
            return "🕵️ **Attività**: Traffico grezzo o non identificato (possibile tunneling o scansione)."

        # Conteggio occorrenze per determinare l'attività dominante
        top_sni = Counter(snis).most_common(1)[0][0]

        # Mapping Euristico
        if any(x in top_sni for x in ["microsoft", "windowsupdate", "bing", "msn"]):
            return "🖥️ **Attività**: Manutenzione/Aggiornamento sistema Windows."
        if any(x in top_sni for x in ["google", "gstatic", "youtube", "googleapis"]):
            return "🌐 **Attività**: Navigazione Ecosystem Google (Search/Video/Cloud)."
        if any(x in top_sni for x in ["telegram", "t.me"]):
            return "💬 **Attività**: Comunicazione via Telegram Desktop/Web."
        if any(x in top_sni for x in ["netflix", "disney", "spotify", "amazon.video"]):
            return "🍿 **Attività**: Streaming Media / Intrattenimento."
        if any(x in top_sni for x in ["github", "gitlab", "stack"]):
            return "👨‍💻 **Attività**: Sviluppo Software / Coding."
        if any(x in top_sni for x in ["duckduckgo", "bing", "yahoo"]):
            return "🔍 **Attività**: Ricerca informazioni sul web."

        return f"📡 **Attività**: Navigazione prevalente verso `{top_sni}`."
        
    except Exception as e:
        # Se qualcosa fallisce a livello logico, restituiamo un feedback neutro invece di crashare
        return "📡 **Attività**: Analisi comportamentale in corso (dati in elaborazione)."

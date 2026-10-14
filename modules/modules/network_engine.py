# /opt/nanobot/modules/network_engine.py

import json
import subprocess
import shlex
from datetime import datetime, timedelta
import geoip2.database  # pip install geoip2

# ============================================================
# 🛠️ CONFIGURAZIONE MAXMIND LOCALE (OFFLINE)
# ============================================================
ASN_DB_PATH = '/usr/share/GeoIP/GeoLite2-ASN.mmdb'
CITY_DB_PATH = '/usr/share/GeoIP/GeoLite2-City.mmdb'

def get_local_geoip(ip_address):
    """Interroga i database MaxMind locali e genera la bandierina automatica."""
    # Aggiunto il campo "flag" di default
    data = {"asn": "N/A", "org": "Unknown", "geo": "Local/Unknown", "flag": "🌐"}
    
    if not ip_address or ip_address.startswith(("192.168.", "10.", "172.16.", "127.", "169.254.")):
        return data

    try:
        # Estrazione ASN e Organizzazione
        with geoip2.database.Reader(ASN_DB_PATH) as reader:
            response_asn = reader.asn(ip_address)
            data["asn"] = f"AS{response_asn.autonomous_system_number}"
            data["org"] = response_asn.autonomous_system_organization

        # Estrazione Paese e generazione Emoji Bandiera
        with geoip2.database.Reader(CITY_DB_PATH) as reader:
            response_geo = reader.city(ip_address)
            country_name = response_geo.country.name or "Unknown"
            iso_code = response_geo.country.iso_code # Prende il codice (IT, US, NL...)
            
            data["geo"] = country_name
            
            # Trasforma il codice ISO (es. "IT") nella bandierina corrispondente (🇮🇹)
            if iso_code:
                data["flag"] = "".join(chr(127397 + ord(c)) for c in iso_code)
            
    except Exception:
        pass

    return data

# ============================================================
# 🟦 FLOW READER (UTC FIX)
# ============================================================
def get_recent_network_flows(minutes=60):
    """Recupera i flussi di rete recenti da Suricata eve.json."""
    eve_path = "/var/log/suricata/eve.json"
    flows = []
    
    # FIX: Suricata scrive in UTC → usiamo UTC
    threshold = datetime.utcnow() - timedelta(minutes=minutes)

    try:
        cmd = ["tail", "-n", "5000", eve_path]
        result = subprocess.run(cmd, capture_output=True, text=True)

        for line in result.stdout.splitlines():
            try:
                data = json.loads(line)
            except:
                continue

            # FIX: accetta flow, dns, tls, http (non solo flow)
            event_type = data.get("event_type", "")
            if event_type not in ["flow", "dns", "tls", "http"]:
                continue

            ts_raw = data.get("timestamp", "").split(".")[0]

            try:
                flow_time = datetime.strptime(ts_raw, "%Y-%m-%dT%H:%M:%S")
            except:
                continue

            if flow_time < threshold:
                continue

            # FIX: bytes può venire da flow, http.length, o root bytes
            flow_data = data.get("flow", {}) or {}
            http_data = data.get("http", {}) or {}
            byte_count = (
                flow_data.get("bytes_toclient", 0) +
                flow_data.get("bytes_toserver", 0) +
                http_data.get("length", 0) +
                data.get("bytes", 0)
            )
            
            # Per eventi non-flow, usa app_proto o event_type
            app_proto = data.get("app_proto") or event_type or "unknown"
            
            flows.append({
                "timestamp": ts_raw.split("T")[1],
                "src_ip": data.get("src_ip"),
                "src_port": data.get("src_port"),
                "dest_ip": data.get("dest_ip"),
                "dest_port": data.get("dest_port"),
                "proto": data.get("proto"),
                "app_proto": app_proto,
                "bytes": byte_count
            })

    except Exception as e:
        return f"Error: {str(e)}"

    return flows


# ============================================================
# 🔥 ULTRA NETWORK CORRELATION — /network_correlate <IP>
# ============================================================
def network_correlate_ip(target_ip):
    """Correlazione ULTRA con MaxMind Locale + Suricata + MITRE + Beaconing."""

    flows = get_recent_network_flows(minutes=60)
    if isinstance(flows, str) or not flows:
        return "🌐 Nessun flusso recente disponibile."

    # Filtro bidirezionale
    matched = [
        f for f in flows
        if f["dest_ip"] == target_ip or f["src_ip"] == target_ip
    ]

    if not matched:
        return f"🔍 Nessun flusso verso/da `{target_ip}` nell'ultima ora."

    # ============================================================
    # 🟦 MAXMIND OFFLINE
    # ============================================================
    geo_info = get_local_geoip(target_ip)
    asn = geo_info["asn"]
    org = geo_info["org"]
    location = geo_info["geo"]
    flag = geo_info["flag"]

    # ============================================================
    # 🟦 STATISTICHE
    # ============================================================
    total_bytes = sum(f["bytes"] for f in matched)
    proto_count = {}
    port_count = {}

    for f in matched:
        proto_count[f["app_proto"]] = proto_count.get(f["app_proto"], 0) + 1
        port_count[f["dest_port"]] = port_count.get(f["dest_port"], 0) + 1

    top_proto = sorted(proto_count.items(), key=lambda x: x[1], reverse=True)
    top_ports = sorted(port_count.items(), key=lambda x: x[1], reverse=True)

    # ============================================================
    # 🟦 MITRE MAPPING
    # ============================================================
    mitre = []
    if "tls" in proto_count:
        mitre.append("T1041 Exfiltration Over C2 Channel")
    if "dns" in proto_count:
        mitre.append("T1071.004 DNS Tunneling")
    if any(p in [80, 8080, 8000] for p in port_count):
        mitre.append("T1071.001 Web C2 Channel")
    if not mitre:
        mitre.append("N/A")

    # ============================================================
    # 🟦 PEER ANALYSIS
    # ============================================================
    peers = {}
    for f in flows:
        if f["dest_ip"] == target_ip or f["src_ip"] == target_ip:
            src = f.get("src_ip", "unknown")
            peers[src] = peers.get(src, 0) + 1

    # ============================================================
    # 🟦 SURICATA ALERTS + JA3 + SNI + DOMAINS
    # ============================================================
    alerts_set = set()
    ja3_set = set()
    sni_set = set()
    domain_set = set()

    try:
        safe_ip = shlex.quote(target_ip)
        cmd = f"LC_ALL=C tail -n 5000 /var/log/suricata/eve.json | grep -F {safe_ip}"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)

        for line in result.stdout.splitlines():
            try:
                data = json.loads(line)

                if data.get("event_type") == "alert":
                    sig = data.get("alert", {}).get("signature")
                    if sig:
                        alerts_set.add(sig)

                tls = data.get("tls", {})
                ja3 = tls.get("ja3")
                ja3s = tls.get("ja3s")
                if ja3:
                    ja3_set.add(ja3)
                if ja3s:
                    ja3_set.add(ja3s)

                sni = tls.get("sni")
                if sni:
                    sni_set.add(sni)
                    domain_set.add(sni)

                if data.get("event_type") == "dns":
                    rrname = data.get("dns", {}).get("rrname")
                    if rrname:
                        domain_set.add(rrname)

            except:
                continue
    except Exception:
        pass

    # ============================================================
    # 🟦 BEACONING DETECTION
    # ============================================================
    times = []
    for f in matched:
        try:
            t = datetime.strptime(f["timestamp"], "%H:%M:%S")
            times.append(t)
        except:
            continue

    beaconing = "N/A"
    if len(times) >= 3:
        times_sorted = sorted(times)
        deltas = []
        for i in range(1, len(times_sorted)):
            delta = (times_sorted[i] - times_sorted[i - 1]).total_seconds()
            if delta > 0:
                deltas.append(delta)

        if deltas:
            avg_delta = sum(deltas) / len(deltas)
            var = sum((d - avg_delta) ** 2 for d in deltas) / len(deltas)

            if var < 5 and 20 <= avg_delta <= 600:
                beaconing = f"Possibile beaconing: intervallo medio ~{int(avg_delta)}s (varianza bassa)"
            else:
                beaconing = "Nessun pattern di beaconing evidente"
        else:
            beaconing = "Dati insufficienti per analizzare il beaconing"

    # ============================================================
    # 🟦 EXFIL SPIKE
    # ============================================================
    avg_bytes = total_bytes / len(matched)
    exfil_flag = "Nessun picco evidente"
    if avg_bytes > 1000000:
        exfil_flag = f"Possibile exfiltration: media per flusso ~{int(avg_bytes)} bytes"

    # ============================================================
    # 🟦 OUTPUT SOC-GRADE
    # ============================================================
    out = (
        f"{flag} **ULTRA NETWORK CORRELATION — {target_ip}**\n"
        f"ASN: `{asn}` | Org: `{org}` | Geo: `{location}` {flag}\n"
        f"Flussi rilevati: `{len(matched)}` | Volume totale: `{total_bytes} bytes`\n"
        f"MITRE: {', '.join(mitre)}\n"
        f"Beaconing: {beaconing}\n"
        f"Exfiltration: {exfil_flag}\n"
        "────────────────────────────\n"
    )

    for proto, count in top_proto[:5]:
        out += f"• {proto}: {count} flussi\n"

    out += "\n🔌 **Porte più usate**\n"
    for port, count in top_ports[:5]:
        out += f"• {port}: {count} connessioni\n"

    out += "\n👥 **Peer interni che parlano con questo IP**\n"
    for src, count in peers.items():
        out += f"• {src}: {count} flussi\n"

    if alerts_set:
        out += "\n🚨 **Suricata Alerts (deduplicati)**\n"
        for sig in list(alerts_set)[:5]:
            out += f"• {sig}\n"
    else:
        out += "\n🚨 Nessun alert IDS rilevato.\n"

    if ja3_set:
        out += "\n🧬 **JA3/JA3S fingerprint**\n"
        for j in list(ja3_set)[:5]:
            out += f"• {j}\n"

    if sni_set:
        out += "\n🔐 **TLS SNI**\n"
        for s in list(sni_set)[:5]:
            out += f"• {s}\n"

    if domain_set:
        out += "\n🌐 **Domini correlati (DNS/TLS)**\n"
        for d in list(domain_set)[:5]:
            out += f"• {d}\n"

    out += "\n────────────────────────────\n"
    out += "📜 **Ultimi 10 flussi**\n"

    for f in matched[-10:]:
        out += (
            f"• `{f['timestamp']}` → `{f['dest_ip']}:{f['dest_port']}` "
            f"({f['app_proto']}, {f['proto']}) | `{f['bytes']} bytes`\n"
        )

    return out[:4000]

def network_top_ultra(minutes=10, limit=10):
    """Mostra gli IP più contattati negli ultimi X minuti (ULTRA MODE)."""

    # Recupera i flussi (usa la finestra temporale UTC che abbiamo fissato)
    flows = get_recent_network_flows(minutes=minutes)
    if isinstance(flows, str) or not flows:
        return "🌐 Nessun flusso recente disponibile."

    # Aggregazione per IP di destinazione
    stats = {}

    for f in flows:
        ip = f["dest_ip"]
        if not ip:
            continue

        if ip not in stats:
            stats[ip] = {
                "count": 0,
                "bytes": 0,
                "proto": {},
            }

        stats[ip]["count"] += 1
        stats[ip]["bytes"] += f["bytes"]
        stats[ip]["proto"][f["app_proto"]] = stats[ip]["proto"].get(f["app_proto"], 0) + 1

    # Ordina per numero di flussi (i più "chiacchieroni" in alto)
    top = sorted(stats.items(), key=lambda x: x[1]["count"], reverse=True)[:limit]

    if not top:
        return "🌐 Nessun traffico verso IP esterni negli ultimi minuti."

    out = f"🌐 **ULTRA NETWORK TOP — ultimi {minutes} minuti**\n"
    out += "────────────────────────────\n"

    for ip, data in top:
        # Recuperiamo GeoIP e Bandierina con la funzione che abbiamo già ottimizzato
        geo = get_local_geoip(ip)
        asn = geo["asn"]
        org = geo["org"]
        country = geo["geo"]
        flag = geo["flag"] # <--- Eccola qui, pulita e veloce!

        # Protocollo dominante
        proto_sorted = sorted(data["proto"].items(), key=lambda x: x[1], reverse=True)
        main_proto = proto_sorted[0][0]

        # MITRE euristico (semplificato)
        mitre_map = {
            "tls": "T1041",
            "dns": "T1071.004",
            "http": "T1071.001",
            "unknown": "T1071.001"
        }
        mitre = mitre_map.get(main_proto, "N/A")

        out += (
            f"• **{ip}** {flag}\n"
            f"  Flussi: `{data['count']}` | Vol: `{data['bytes']} bytes`\n"
            f"  ASN: `{asn}` | Org: `{org}`\n"
            f"  Geo: `{country}` {flag} | MITRE: `{mitre}`\n"
            "────────────────────────────\n"
        )

    return out[:4000] # Limite Telegram

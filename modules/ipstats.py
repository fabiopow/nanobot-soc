from collections import Counter
from modules.osint import osint_lookup
from modules.intel_otx import otx_enrich
from modules.intelligence_alert_es import load_events_alert_es

# ---------------------------------------------------------
# FUNZIONI DI UTILITÀ GLOBALI
# ---------------------------------------------------------

def is_private_ip(ip):
    return ip.startswith(('192.168.', '10.', '172.16.', '172.17.', '172.18.', '172.19.', '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.', '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.'))

def get_flag_emoji(country_name):
    flags = {"Italy": "🇮🇹", "United States": "🇺🇸", "France": "🇫🇷", "Canada": "🇨🇦", "Netherlands": "🇳🇱", "Ireland": "🇮🇪"}
    return flags.get(country_name, "🏳️")

def get_ip_info(target_ip):
    data = osint_lookup(target_ip)
    geo = data.get('geo', {})
    asn = data.get('asn', {})
    
    country = geo.get('country', 'Unknown')
    # Forza una stringa: se è None o vuoto, usa l'emoji di default
    raw_flag = geo.get('flag')
    flag = raw_flag if (raw_flag and raw_flag != 'None') else get_flag_emoji(country)
    
    return (country, flag, asn.get('asn', 'N/A'), asn.get('isp', 'Unknown ISP'))

def get_otx_safe(target_ip):
    return otx_enrich(target_ip) if not is_private_ip(target_ip) else "N/A (Rete Locale)"

# ---------------------------------------------------------
# LOGICA PRINCIPALE
# ---------------------------------------------------------

def get_ip_stats(ip):
    try:
        from modules.cache import CACHE
        
        # 1) FALLBACK ES
        if not CACHE.get("loaded", False):
            events = load_events_alert_es(limit=1000)
            filtered = [e for e in events if e.get("src_ip") == ip or e.get("dest_ip") == ip]

            country, flag, asn, isp = get_ip_info(ip)
            rep = get_otx_safe(ip)

            if not filtered:
                return {"total": 0, "msg": "Nessun evento.", "osint": {"country": country, "flag": flag, "asn": asn, "isp": isp, "otx": rep}}

            sigs, dests, ports = Counter(), Counter(), Counter()
            for e in filtered:
                sigs[e.get("alert", {}).get("signature", "N/A")] += 1
                dst = e.get("dest_ip") if e.get("dest_ip") != ip else e.get("src_ip")
                dests[dst if dst else "0.0.0.0"] += 1
                ports[e.get("dest_port", 0)] += 1

            enriched_dest = []
            for dst, count in dests.most_common(10):
                d_c, d_f, d_a, d_i = get_ip_info(dst)
                enriched_dest.append({"ip": dst, "count": count, "country": d_c, "flag": d_f, "asn": d_a, "isp": d_i, "otx": get_otx_safe(dst)})

            return {"total": len(filtered), "top_signatures": sigs.most_common(10), "top_dest": enriched_dest, "top_ports": ports.most_common(10), "osint": {"country": country, "flag": flag, "asn": asn, "isp": isp, "otx": rep}}

        # 2) CACHE CARICATA
        ip_index = CACHE.get("ip_index", {})
        country, flag, asn, isp = get_ip_info(ip)
        rep = get_otx_safe(ip)
        
        if ip not in ip_index:
            return {"total": 0, "msg": "IP non in cache.", "osint": {"country": country, "flag": flag, "asn": asn, "isp": isp, "otx": rep}}

        data = ip_index[ip]
        enriched_dest = []
        for dst, count in data["dest"].most_common(10):
            d_c, d_f, d_a, d_i = get_ip_info(dst)
            enriched_dest.append({"ip": dst, "count": count, "country": d_c, "flag": d_f, "asn": d_a, "isp": d_i, "otx": get_otx_safe(dst)})

        return {"total": data.get("total", 0), "top_signatures": data["signatures"].most_common(10), "top_dest": enriched_dest, "top_ports": data["ports"].most_common(10), "osint": {"country": country, "flag": flag, "asn": asn, "isp": isp, "otx": rep}}

    except Exception as e:
        return {"total": 0, "msg": f"Errore interno: {str(e)}", "osint": {}}


import copy
from config import API_KEYS_PATH
import time
import threading
import ipaddress
import json
import httpx
import asyncio
import geoip2.database
import sys
# Aggiungi il path principale al sys.path per importare config.py
sys.path.append("/opt/nanobot")
from config import ES_HOST, ES_USER, ES_PASS
# Elasticsearch (configurazione centralizzata)
ES_URL = ES_HOST # Ora usa ES_HOST preso da config.py
# ES_USER e ES_PASS sono già pronti dall'import
# ============================================================
# CONFIG
# ============================================================
CITY_DB = "/opt/nanobot/data/GeoLite2-City.mmdb"
ASN_DB = "/opt/nanobot/data/GeoLite2-ASN.mmdb"
# ============================================================
# API KEYS
# ============================================================
API_KEYS = {
    "abuseipdb": None,
    "virustotal": None,
    "otx": None,
    "urlscan": None,
    "threatfox": None,
}

try:
    with open(API_KEYS_PATH, "r") as f:
        data = json.load(f)
        API_KEYS["abuseipdb"] = data.get("abuseipdb") or None
        API_KEYS["virustotal"] = data.get("virustotal") or None
        API_KEYS["otx"] = data.get("otx") or None
        API_KEYS["urlscan"] = data.get("urlscan") or None
        API_KEYS["threatfox"] = data.get("threatfox") or None
except Exception:
    pass

# ============================================================
# GEOIP READER (APERTO UNA SOLA VOLTA)
# ============================================================
city_reader = None
asn_reader = None
reader_lock = threading.Lock()

def init_readers():
    global city_reader, asn_reader
    with reader_lock:
        if city_reader is None:
            try:
                city_reader = geoip2.database.Reader(CITY_DB)
            except Exception:
                city_reader = None

        if asn_reader is None:
            try:
                asn_reader = geoip2.database.Reader(ASN_DB)
            except Exception:
                asn_reader = None

init_readers()

# ============================================================
# CACHE
# ============================================================

CACHE = {}
CACHE_TTL = 3600  # 1 ora

def cache_get(ip):
    entry = CACHE.get(ip)
    if not entry:
        return None
    ts, data = entry
    if time.time() - ts > CACHE_TTL:
        return None
    return data

def cache_set(ip, data):
    CACHE[ip] = (time.time(), data)

# ============================================================
# GEOIP LOOKUP (CON ANTI‑CRASH)
# ============================================================

def geoip_lookup(ip: str):
    if city_reader is None or asn_reader is None:
        return None

    try:
        if not ip or str(ip).strip().upper() == 'IP':
            return None
        _addr = ipaddress.ip_address(str(ip).strip())
        if not _addr.is_global:
            return {
                "country": "Internal",
                "city": "N/A",
                "latitude": None,
                "longitude": None,
                "asn": 0,
                "org": "Internal Network"
            }
    except:
        return None

    try:
        city = city_reader.city(ip)
        asn = asn_reader.asn(ip)

        return {
            "country": city.country.iso_code,
            "city": city.city.name,
            "latitude": city.location.latitude,
            "longitude": city.location.longitude,
            "asn": asn.autonomous_system_number,
            "org": asn.autonomous_system_organization
        }

    except Exception:
        return None

# ============================================================
# ABUSEIPDB
# ============================================================

async def abuseipdb_lookup(ip: str):
    api_key = API_KEYS["abuseipdb"]
    if not api_key:
        return None

    url = "https://api.abuseipdb.com/api/v2/check"
    params = {"ipAddress": ip, "maxAgeInDays": 90, "verbose": "true"}
    headers = {"Key": api_key, "Accept": "application/json"}

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(url, params=params, headers=headers)
            if r.status_code != 200:
                return None
            data = r.json().get("data", {})
            return {
                "abuseConfidenceScore": data.get("abuseConfidenceScore"),
                "totalReports": data.get("totalReports"),
                "lastReportedAt": data.get("lastReportedAt"),
                "isWhitelisted": data.get("isWhitelisted"),
                "countryCode": data.get("countryCode"),
                "usageType": data.get("usageType"),
                "isp": data.get("isp"),
                "domain": data.get("domain"),
                "hostnames": data.get("hostnames"),
                "categories": data.get("categories"),
            }
    except:
        return None

# ============================================================
# VIRUSTOTAL
# ============================================================

async def virustotal_lookup(ip: str):
    api_key = API_KEYS["virustotal"]
    if not api_key:
        return None

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": api_key}

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(url, headers=headers)
            if r.status_code != 200:
                return None
            attrs = r.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "harmless": stats.get("harmless"),
                "malicious": stats.get("malicious"),
                "suspicious": stats.get("suspicious"),
                "undetected": stats.get("undetected"),
                "timeout": stats.get("timeout"),
                "country": attrs.get("country"),
                "as_owner": attrs.get("as_owner"),
                "asn": attrs.get("asn"),
                "reputation": attrs.get("reputation"),
            }
    except:
        return None

# ============================================================
# OTX (AlienVault)
# ============================================================

async def otx_lookup(ip: str):
    api_key = API_KEYS["otx"]
    if not api_key:
        return None

    url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
    headers = {"X-OTX-API-KEY": api_key}

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(url, headers=headers)
            if r.status_code != 200:
                return None
            pulses = r.json().get("pulse_info", {}).get("pulses", [])
            return {
                "pulse_count": len(pulses),
                "pulses": [
                    {
                        "name": p.get("name"),
                        "created": p.get("created"),
                        "tags": p.get("tags"),
                        "TLP": p.get("TLP"),
                    }
                    for p in pulses
                ]
            }
    except:
        return None

# ============================================================
# URLSCAN.IO
# ============================================================

async def urlscan_lookup(ip: str):
    api_key = API_KEYS["urlscan"]
    if not api_key:
        return None

    url = "https://urlscan.io/api/v1/search/"
    params = {"q": ip}
    headers = {"API-Key": api_key}

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(url, params=params, headers=headers)
            if r.status_code != 200:
                return None
            results = r.json().get("results", [])
            return {
                "total": len(results),
                "scans": [
                    {
                        "task": res.get("task", {}),
                        "page": res.get("page", {}),
                        "result": res.get("result"),
                    }
                    for res in results[:10]
                ]
            }
    except:
        return None

# ============================================================
# THREATFOX (abuse.ch)
# ============================================================

async def threatfox_lookup(ip: str):
    api_key = API_KEYS["threatfox"]
    if not api_key:
        return None

    url = "https://threatfox-api.abuse.ch/api/v1/"
    payload = {"query": "search_ioc", "search_term": ip, "api_key": api_key}

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.post(url, json=payload)
            if r.status_code != 200:
                return None
            data = r.json()
            return {
                "count": len(data.get("data", [])),
                "iocs": data.get("data", [])
            }
    except:
        return None

# ============================================================
# DNS/FLOW CORRELATION (Corretta per struttura nidificata)
# ============================================================
async def dns_flow_correlation(ip: str):
    if not ES_URL:
        return None

    auth = (ES_USER, ES_PASS) if (ES_USER and ES_PASS) else None

    # Base query
    query_body = {
        "size": 20,
        "query": {
            "bool": {
                "must": [{"match": {"event.module": "suricata"}}],
                "filter": [{
                    "bool": {
                        "should": [
                            {"match": {"src_ip": ip}},
                            {"match": {"dest_ip": ip}}
                        ]
                    }
                }]
            }
        },
        "sort": [{"@timestamp": {"order": "desc"}}]
    }

    # Creiamo due query indipendenti usando deepcopy
    dns_query = copy.deepcopy(query_body)
    dns_query["query"]["bool"]["must"].append({"match": {"event_type": "dns"}})

    flow_query = copy.deepcopy(query_body)
    flow_query["query"]["bool"]["must"].append({"match": {"event_type": "flow"}})

    dns_hits = []
    flow_hits = []

    try:
        async with httpx.AsyncClient(timeout=8.0, auth=auth, verify=False) as client:
            # Eseguiamo le chiamate in parallelo
            dns_res, flow_res = await asyncio.gather(
                client.post(f"{ES_URL}/logs-suricata.eve-*/_search", json=dns_query),
                client.post(f"{ES_URL}/logs-suricata.eve-*/_search", json=flow_query),
            )

            if dns_res.status_code == 200:
                dns_data = dns_res.json()
                dns_hits = [h.get("_source", {}) for h in dns_data.get("hits", {}).get("hits", [])]

            if flow_res.status_code == 200:
                flow_data = flow_res.json()
                flow_hits = [h.get("_source", {}) for h in flow_data.get("hits", {}).get("hits", [])]

    except Exception as e:
        print(f"DEBUG: Errore durante dns_flow_correlation: {e}")
        return None

    return {
        "dns_seen": len(dns_hits) > 0,
        "flow_seen": len(flow_hits) > 0,
        "dns_events": dns_hits,
        "flow_events": flow_hits,
    }

# ============================================================
# THREAT SCORE (AGGIORNATO)
# ============================================================
def compute_threat_score(geo, abuse, vt, otx_data, urlscan, threatfox):
    score = 0

    if abuse:
        acs = abuse.get("abuseConfidenceScore") or 0
        if acs >= 90: score += 40
        elif acs >= 50: score += 25
        elif acs >= 10: score += 10

    if vt:
        mal = vt.get("malicious") or 0
        susp = vt.get("suspicious") or 0
        if mal >= 5: score += 30
        elif mal >= 1: score += 15
        if susp >= 3: score += 10

    if otx_data:
        pulses = otx_data.get("pulse_count") or 0
        if pulses >= 5: score += 20
        elif pulses >= 1: score += 10

    if urlscan:
        if urlscan.get("total", 0) > 0:
            score += 10

    if threatfox:
        if threatfox.get("count", 0) > 0:
            score += 20

    return max(0, min(score, 100))

# ============================================================
# THREAT PERSONA ENGINE
# ============================================================

def build_threat_persona(ip, geo, abuse, vt, otx_data, urlscan, threatfox, threat_score):
    tags = []
    severity = "low"
    label = "Benign / Low-Risk"
    confidence = "low"

    if geo and geo.get("country") == "Internal":
        tags.append("internal")
    elif geo and geo.get("country"):
        tags.append(f"geo:{geo.get('country')}")

    if abuse and (abuse.get("abuseConfidenceScore") or 0) >= 50:
        tags.append("abuse:high")
    if vt and (vt.get("malicious") or 0) >= 3:
        tags.append("vt:malicious")
    if threatfox and threatfox.get("count", 0) > 0:
        tags.append("threatfox:ioc")
    if otx_data and (otx_data.get("pulse_count") or 0) > 0:
        tags.append("otx:pulses")
    if urlscan and urlscan.get("total", 0) > 0:
        tags.append("urlscan:seen")

    if threat_score >= 80:
        severity = "critical"
        label = "Active Threat Actor / High-Risk IOC"
        confidence = "high"
    elif threat_score >= 50:
        severity = "high"
        label = "Suspicious / Likely Malicious"
        confidence = "medium"
    elif threat_score >= 20:
        severity = "medium"
        label = "Under Observation / Low Confidence IOC"
        confidence = "medium"

    return {
        "ip": ip,
        "label": label,
        "severity": severity,
        "confidence": confidence,
        "score": threat_score,
        "tags": tags,
    }

# ============================================================
# MITRE MAPPING AVANZATO
# ============================================================

def build_mitre_mapping(abuse, otx_data, threatfox):
    tactics = set()
    techniques = set()

    cats = []
    if abuse and abuse.get("categories"):
        cats = abuse.get("categories") or []

    for c in cats:
        c_str = str(c).lower()
        if "ssh" in c_str or "bruteforce" in c_str:
            tactics.add("TA0006 - Credential Access")
            techniques.add("T1110 - Brute Force")
        if "dos" in c_str or "ddos" in c_str:
            tactics.add("TA0040 - Impact")
            techniques.add("T1499 - Endpoint Denial of Service")
        if "web" in c_str or "sql" in c_str:
            tactics.add("TA0001 - Initial Access")
            techniques.add("T1190 - Exploit Public-Facing Application")

    if otx_data:
        for p in otx_data.get("pulses", []):
            for t in p.get("tags", []) or []:
                t_str = str(t).lower()
                if "ransom" in t_str:
                    tactics.add("TA0040 - Impact")
                    techniques.add("T1486 - Data Encrypted for Impact")
                if "botnet" in t_str:
                    tactics.add("TA0011 - Command and Control")
                    techniques.add("T1071 - Application Layer Protocol")

    if threatfox:
        for ioc in threatfox.get("iocs", []):
            itype = str(ioc.get("ioc_type", "")).lower()
            if "c2" in itype or "c2_server" in itype:
                tactics.add("TA0011 - Command and Control")
                techniques.add("T1071 - Application Layer Protocol")
            if "phishing" in itype:
                tactics.add("TA0001 - Initial Access")
                techniques.add("T1566 - Phishing")

    return {
        "tactics": sorted(tactics),
        "techniques": sorted(techniques),
    }

# ============================================================
# THREAT SUMMARY (PRONTO PER TELEGRAM)
# ============================================================

def build_threat_summary(ip, geo, threat_score, persona, mitre, abuse, vt, otx_data, urlscan, threatfox, dns_flow):
    country = geo.get("country") if geo else "Unknown"
    city = geo.get("city") if geo else "N/A"

    lines = []
    lines.append(f"🔎 IP: {ip}")
    lines.append(f"🌍 Geo: {country} / {city}")
    lines.append(f"🔥 Threat Score: {threat_score}/100")
    lines.append(f"🎭 Persona: {persona.get('label')} (sev: {persona.get('severity')}, conf: {persona.get('confidence')})")

    if mitre.get("tactics"):
        lines.append("🧩 MITRE Tactics:")
        for t in mitre["tactics"]:
            lines.append(f"  • {t}")

    if abuse and (abuse.get("abuseConfidenceScore") is not None):
        lines.append(f"🚨 AbuseIPDB: score={abuse.get('abuseConfidenceScore')} reports={abuse.get('totalReports')}")

    if vt and (vt.get("malicious") is not None):
        lines.append(f"🧪 VirusTotal: malicious={vt.get('malicious')} suspicious={vt.get('suspicious')}")

    if otx_data and otx_data.get("pulse_count"):
        lines.append(f"🛰 OTX Pulses: {otx_data.get('pulse_count')}")

    if urlscan and urlscan.get("total"):
        lines.append(f"🔍 URLScan: {urlscan.get('total')} scans")

    if threatfox and threatfox.get("count"):
        lines.append(f"🕷 ThreatFox IOCs: {threatfox.get('count')}")

    if dns_flow:
        dns_seen = dns_flow.get("dns_seen")
        flow_seen = dns_flow.get("flow_seen")
        lines.append(f"📡 DNS seen: {dns_seen} | Flow seen: {flow_seen}")

    return "\n".join(lines)

# ============================================================
# INTERNAL FAST-PATH
# ============================================================

def build_internal_response(ip: str):
    return {
        "timestamp": time.time(),
        "negative": True,
        "geoip": {
            "country": "Internal",
            "city": "N/A",
            "latitude": None,
            "longitude": None,
            "asn": 0,
            "org": "Internal Network"
        },
        "abuseipdb": None,
        "virustotal": None,
        "otx": None,
        "urlscan": None,
        "threatfox": None,
        "dns_flow": None,
        "threat_score": 0,
        "persona": {
            "ip": ip,
            "label": "Internal Address",
            "severity": "low",
            "confidence": "high",
            "score": 0,
            "tags": ["internal"]
        },
        "mitre": {
            "tactics": [],
            "techniques": []
        },
        "summary": f"IP {ip} è un indirizzo interno (RFC1918). Nessuna analisi TI esterna necessaria."
    }

# ============================================================
# FUNZIONE PRINCIPALE (CON PARALLELISMO)
# ============================================================
async def get_threat_intel(ip: str):
    # 0) IP privato → ritorno immediato, niente API esterne
    try:
        if ipaddress.ip_address(ip).is_private:
            return build_internal_response(ip)
    except:
        pass

    cached = cache_get(ip)
    if cached:
        return cached

    geo = geoip_lookup(ip)

    tasks = [
        abuseipdb_lookup(ip),
        virustotal_lookup(ip),
        otx_lookup(ip),
        urlscan_lookup(ip),
        threatfox_lookup(ip),
        dns_flow_correlation(ip),
    ]

    abuse, vt, otx_data, urlscan, tfox, dns_flow = await asyncio.gather(*tasks)

    threat_score = compute_threat_score(geo, abuse, vt, otx_data, urlscan, tfox)
    persona = build_threat_persona(ip, geo, abuse, vt, otx_data, urlscan, tfox, threat_score)
    mitre = build_mitre_mapping(abuse, otx_data, tfox)
    summary = build_threat_summary(ip, geo, threat_score, persona, mitre, abuse, vt, otx_data, urlscan, tfox, dns_flow)

    data = {
        "timestamp": time.time(),
        "negative": False if threat_score > 0 else True,
        "geoip": geo,
        "abuseipdb": abuse,
        "virustotal": vt,
        "otx": otx_data,
        "urlscan": urlscan,
        "threatfox": tfox,
        "dns_flow": dns_flow,
        "threat_score": threat_score,
        "persona": persona,
        "mitre": mitre,
        "summary": summary,
    }

    cache_set(ip, data)
    return data

async def correlate_timeline(ip: str):
    if not ES_URL:
        return []

    auth = None
    if ES_USER and ES_PASS:
        auth = (ES_USER, ES_PASS)

    # Query DNS
    dns_query = {
        "size": 50,
        "query": {
            "bool": {
                "must": [
                    {"term": {"event.module": "suricata"}},
                    {"term": {"event_type": "dns"}}
                ],
                "filter": [
                    {"bool": {"should": [
                        {"term": {"src_ip": ip}},
                        {"term": {"dest_ip": ip}}
                    ]}}
                ]
            }
        },
        "sort": [{"@timestamp": {"order": "desc"}}]
    }

    # Query FLOW
    flow_query = {
        "size": 50,
        "query": {
            "bool": {
                "must": [
                    {"term": {"event.module": "suricata"}},
                    {"term": {"event_type": "flow"}}
                ],
                "filter": [
                    {"bool": {"should": [
                        {"term": {"src_ip": ip}},
                        {"term": {"dest_ip": ip}}
                    ]}}
                ]
            }
        },
        "sort": [{"@timestamp": {"order": "desc"}}]
    }

    # Query ALERT
    alert_query = {
        "size": 50,
        "query": {
            "bool": {
                "must": [
                    {"term": {"event.module": "suricata"}},
                    {"term": {"event_type": "alert"}}
                ],
                "filter": [
                    {"bool": {"should": [
                        {"term": {"src_ip": ip}},
                        {"term": {"dest_ip": ip}}
                    ]}}
                ]
            }
        },
        "sort": [{"@timestamp": {"order": "desc"}}]
    }

    events = []

    try:
        async with httpx.AsyncClient(timeout=8.0, auth=auth) as client:
            dns_res, flow_res, alert_res = await asyncio.gather(
                client.post(f"{ES_URL}/logs-suricata.eve-*/_search", json=dns_query),
                client.post(f"{ES_URL}/logs-suricata.eve-*/_search", json=flow_query),
                client.post(f"{ES_URL}/logs-suricata.eve-*/_search", json=alert_query),
            )

            # DNS
            if dns_res.status_code == 200:
                for h in dns_res.json().get("hits", {}).get("hits", []):
                    src = h["_source"]
                    events.append({
                        "type": "dns",
                        "timestamp": src.get("@timestamp"),
                        "src_ip": src.get("src_ip"),
                        "dest_ip": src.get("dest_ip"),
                        "rrname": src.get("dns", {}).get("rrname"),
                        "answers": src.get("dns", {}).get("answers", []),
                    })

            # FLOW
            if flow_res.status_code == 200:
                for h in flow_res.json().get("hits", {}).get("hits", []):
                    src = h["_source"]
                    events.append({
                        "type": "flow",
                        "timestamp": src.get("@timestamp"),
                        "src_ip": src.get("src_ip"),
                        "dest_ip": src.get("dest_ip"),
                        "proto": src.get("proto"),
                        "bytes_toserver": src.get("flow", {}).get("bytes_toserver"),
                        "bytes_toclient": src.get("flow", {}).get("bytes_toclient"),
                        "state": src.get("flow", {}).get("state"),
                        "ja3": src.get("tls", {}).get("ja3"),
                    })

            # ALERT
            if alert_res.status_code == 200:
                for h in alert_res.json().get("hits", {}).get("hits", []):
                    src = h["_source"]
                    events.append({
                        "type": "alert",
                        "timestamp": src.get("@timestamp"),
                        "signature": src.get("alert", {}).get("signature"),
                        "severity": src.get("alert", {}).get("severity"),
                        "src_ip": src.get("src_ip"),
                        "dest_ip": src.get("dest_ip"),
                    })

    except Exception as e:
        print("Timeline error:", e)
        return []

    # Ordina cronologicamente
    events.sort(key=lambda x: x["timestamp"], reverse=True)

    return events

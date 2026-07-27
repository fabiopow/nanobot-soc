# modules/ja3_enricher.py
import sys
sys.path.insert(0, "/opt/nanobot")

import subprocess
import json
import os
import requests
import base64
import time
from datetime import datetime

from modules.ja3_alert_engine import should_alert, trigger_ja3_alert
from modules.persona_engine import load_persona_cache
from modules.secret_loader import get_elastic_user, get_elastic_pass, get_elastic_url

EVE_PATH = "/opt/nanobot/logs/ja3_raw_sniff.log"
INTEL_PATH = "/opt/nanobot/data/ja3_threat_intel.json"
CACHE_PATH = "/opt/nanobot/data/ja3_api_cache.json"
ES_INDEX = "nanobot-ja3-enriched"
ALERT_LOG_PATH = "/opt/nanobot/logs/ja3_alerts.log"

es_user = get_elastic_user()
es_pass = get_elastic_pass()
es_url = get_elastic_url()

auth_string = f"{es_user}:{es_pass}"
encoded_auth = base64.b64encode(auth_string.encode('utf-8')).decode('utf-8')

# --- SAFETY CONTROLS ---
JA3_THROTTLE = 50              # max eventi per ciclo
JA3_BATCH = []                 
JA3_BATCH_MAX = 50
JA3_BATCH_FLUSH_SECONDS = 2
JA3_BATCH_LAST_FLUSH = 0
JA3_EVENT_CACHE_TIME = {}
JA3_EVENT_CACHE_SECONDS = 30   

def load_ja3_intel():
    try:
        if os.path.exists(INTEL_PATH):
            with open(INTEL_PATH, 'r') as f:
                return json.load(f)
    except Exception:
        pass
    return {"known_malware": {}, "known_tor": {}, "known_benign": {}}

def load_cache():
    try:
        if os.path.exists(CACHE_PATH):
            with open(CACHE_PATH, 'r') as f:
                return json.load(f)
    except Exception:
        pass
    return {}

def save_cache(cache_data):
    try:
        with open(CACHE_PATH, 'w') as f:
            json.dump(cache_data, f, indent=2)
    except Exception:
        pass

def lookup_ja3_api(ja3_hash, cache):
    if ja3_hash in cache:
        return cache[ja3_hash]
    try:
        response = requests.get(f"https://ja3er.com/search/{ja3_hash}", timeout=3)
        if response.status_code == 200:
            data = response.json()
            if isinstance(data, list) and len(data) > 0:
                tags = data[0].get("tags", [])
                count = data[0].get("count", 0)
                name = data[0].get("name", "Unknown")
                if isinstance(name, list): name = ", ".join(name)
                result = {"status": "WARN", "name": f"API: {name}" if name != "Unknown" else "Known Fingerprint", "type": "api_lookup", "api_count": count, "tags": tags}
            else:
                result = {"status": "UNKNOWN", "name": "Unknown", "type": "unknown", "api_count": 0, "tags": []}
        else:
            result = {"status": "UNKNOWN", "name": "API Error", "type": "unknown", "api_count": 0, "tags": []}
    except Exception:
        result = {"status": "UNKNOWN", "name": "API Unreachable", "type": "unknown", "api_count": 0, "tags": []}
    cache[ja3_hash] = result
    save_cache(cache)
    return result

def check_ja3(ja3, ja3s, intel, cache):
    for j in [ja3, ja3s]:
        if not j: continue
        if j in intel.get("known_malware", {}):
            return {"status": "CRIT", "name": intel["known_malware"][j], "type": "malware", "api_count": 0, "tags": ["malware", "c2"]}
        if j in intel.get("known_tor", {}):
            return {"status": "WARN", "name": intel["known_tor"][j], "type": "tor", "api_count": 0, "tags": ["tor", "anonymizer"]}
        if j in intel.get("known_benign", {}):
            return {"status": "OK", "name": intel["known_benign"][j], "type": "benign", "api_count": 0, "tags": ["benign", "browser"]}
    if ja3:
        return lookup_ja3_api(ja3, cache)
    return {"status": "UNKNOWN", "name": "No JA3 Hash", "type": "unknown", "api_count": 0, "tags": []}

def get_mitre_techniques(description):
    try:
        with open("/opt/nanobot/data/ja3_mitre_map.json", "r") as f:
            mapping = json.load(f)
        desc_lower = description.lower() if description else ""
        for key, techniques in mapping.items():
            if key.lower() in desc_lower:
                return techniques
        return []
    except Exception:
        return []

def enrich_with_persona(ip):
    try:
        if not ip: return {}
        persona = load_persona_cache(ip)
        if not persona or not isinstance(persona, dict): return {}
        result = {}
        if persona.get("asset_label"): result["persona_process"] = persona["asset_label"]
        if persona.get("score") is not None: result["persona_risk_score"] = persona["score"]
        if persona.get("dns_ratio") is not None: result["persona_dns_ratio"] = persona["dns_ratio"]
        if persona.get("persona_reasons"): result["persona_behavior_tags"] = persona["persona_reasons"]
        elif persona.get("reasons"): result["persona_behavior_tags"] = persona["reasons"]
        if persona.get("persona_status") is not None: result["persona_status"] = persona["persona_status"]
        return result
    except Exception:
        return {}

def tail_eve(lines=50):
    if not os.path.exists(EVE_PATH):
        return []
    try:
        out = subprocess.check_output(['tail', '-n', str(lines), EVE_PATH], text=True, timeout=3)
        return [json.loads(x) for x in out.strip().split('\n') if x.strip()]
    except Exception:
        return []

def _flush_batch(now_ts):
    global JA3_BATCH, JA3_BATCH_LAST_FLUSH
    if not JA3_BATCH: return 0
    try:
        clean_es_url = es_url.rstrip('/')
        if clean_es_url.endswith('/_search'): clean_es_url = clean_es_url[:-8]
        bulk_url = f"{clean_es_url}/{ES_INDEX}/_bulk"
        headers = {"Authorization": f"Basic {encoded_auth}", "Content-Type": "application/x-ndjson"}
        bulk_payload = "".join(json.dumps({"index": {"_index": ES_INDEX}}) + "\n" + json.dumps(d) + "\n" for d in JA3_BATCH)
        r = requests.post(bulk_url, data=bulk_payload, headers=headers, verify=False, timeout=5)
        if r.status_code not in [200, 201]:
            print(f"[JA3 ENRICHER] Bulk Elastic HTTP {r.status_code}")
        sent = len(JA3_BATCH)
        JA3_BATCH.clear()
        JA3_BATCH_LAST_FLUSH = now_ts
        return sent
    except Exception as e:
        print(f"[JA3 ENRICHER] Errore Bulk Elastic: {e}")
        return 0

def process_and_enrich():
    events = tail_eve(50)
    intel = load_ja3_intel()
    cache = load_cache()
    enriched_count = 0
    now_ts = datetime.now().timestamp()

    processed_flows = set()
    for ev in events:
        flow_id = ev.get("flow_id") or ev.get("timestamp")
        if flow_id in processed_flows:
            continue
        processed_flows.add(flow_id)

        if not (ev.get("event_type") == "tls" or "ja3" in ev or "ja3s" in ev):
            continue

        ja3 = ev.get("ja3")
        ja3s = ev.get("ja3s")
        if not (ja3 or ja3s):
            continue

        threat = check_ja3(ja3, ja3s, intel, cache)
        src_ip = ev.get("src_ip")
        
        doc = {
            "@timestamp": ev.get("timestamp", datetime.now().isoformat()),
            "source": {"ip": src_ip, "port": ev.get("src_port")},
            "destination": {"ip": ev.get("dest_ip"), "port": ev.get("dest_port")},
            "ja3": ja3, "ja3s": ja3s,
            "tls": {"sni": ev.get("tls", {}).get("sni") or ev.get("sni", "unknown"), "version": ev.get("tls", {}).get("version") or "TLS"},
            "ja3_status": threat["status"], "ja3_threat_level": threat["status"],
            "ja3_family": threat["type"], "ja3_tags": threat["tags"],
            "ja3_api_count": threat.get("api_count", 0), "ja3_description": threat["name"],
            "mitre_techniques": get_mitre_techniques(threat["name"]),
            "data_source": "micro_sniffer" if "event_type" not in ev else "suricata",
            "nanobot_enriched": True
        }

        persona_fields = enrich_with_persona(src_ip)
        if persona_fields:
            doc.update(persona_fields)

        JA3_BATCH.append(doc)

        if len(JA3_BATCH) >= JA3_BATCH_MAX or now_ts - JA3_BATCH_LAST_FLUSH >= JA3_BATCH_FLUSH_SECONDS:
            enriched_count += _flush_batch(now_ts)

        if threat["status"] in ("CRIT", "WARN") and should_alert(doc):
            try:
                with open(ALERT_LOG_PATH, "a") as f:
                    f.write(json.dumps(doc) + "\n")
            except Exception:
                pass
            trigger_ja3_alert(doc)

    enriched_count += _flush_batch(datetime.now().timestamp())
    return enriched_count

if __name__ == "__main__":
    print("[JA3 ENRICHER] Avvio worker di arricchimento (Daemon Mode)...")
    while True:
        try:
            count = process_and_enrich()
            if count > 0:
                print(f"[JA3 ENRICHER] Elaborati: {count} eventi")
        except Exception as e:
            print(f"[JA3 ENRICHER] Errore nel ciclo principale: {e}")
        
        # PAUSA CRITICA: evita il 100% di CPU e il memory leak da loop infinito
        time.sleep(3)

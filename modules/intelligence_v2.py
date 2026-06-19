import math
import os
import json
import time
import statistics
from datetime import datetime
from collections import Counter
from logger import log_debug, log_error
from modules.naming_engine import get_asset_info

# --- CONFIGURAZIONE ASSET IDENTITY (Evo 6 - Full Stack Mapping) ---
ASSET_ROLES = {
    "192.168.1.54": {
        "role": "HYPERVISOR-PILAR",
        "expected_domains": ["virtualbox.org", "microsoft.com"],
        "criticality_weight": 1.5
    },
    "192.168.1.52": {
        "role": "SIEM-WAZUH",
        "expected_domains": ["wazuh.com", "debian.org"],
        "criticality_weight": 1.3
    },
    "192.168.1.155": {
        "role": "SOC-CORE-ENGINE",
        "expected_domains": ["api.telegram.org", "elastic.co", "github.com"],
        "criticality_weight": 1.4
    },
    "192.168.1.195": {
        "role": "DOCKER-GATEWAY",
        "expected_domains": ["docker.io", "registry-1.docker.io"],
        "criticality_weight": 1.2
    }
}

# --- INTERNAL TRUSTED CERTS (Hardened v3.1) ---
INTERNAL_TRUSTED_CERTS = {
    "D2295B99C3E37131FCB955477C2C3ADB787BDB45C5F0A97E269B887BA8CD7D87": "Powerhouse Main (NPM)",
    "0051AD61F802CD95807F3D5BB37316D8800AEA0EE413389DAD5455F2E69FA577": "Webmin PowerHouse",
    "842F8335976848AFDFA0B188113A54E6AACE7E5DF096917B3F5960D67252634D": "Powerhouse DDNS (External)"
}

# [CONFIG] Percorso del registro storico degli host
REGISTRY_PATH = "/opt/nanobot/data/host_memory.json"

class IntelligenceV2:
    def __init__(self):
        self.version = "7.0-Stable-Eurus"

    @staticmethod
    def calculate_shannon_entropy(data):
        if not data or not isinstance(data, str): return 0
        length = len(data)
        if length < 3: return 0
        counts = Counter(data)
        entropy = 0
        for count in counts.values():
            p_x = count / length
            entropy -= p_x * math.log(p_x, 2)
        return round(entropy, 2)

    @staticmethod
    def analyze_beaconing(timestamps):
        if len(timestamps) < 12: return False
        try:
            ts_sorted = sorted([float(t) for t in timestamps if t])
            intervals = []
            for i in range(len(ts_sorted) - 1):
                delta = ts_sorted[i+1] - ts_sorted[i]
                if delta > 0.1:
                    intervals.append(delta)
            if len(intervals) < 10: return False
            avg_interval = sum(intervals) / len(intervals)
            std_dev = statistics.stdev(intervals)
            cv = std_dev / avg_interval
            return cv < 0.15 and avg_interval > 5
        except:
            return False

    def check_tls_trust(self, event_tls):
        if not event_tls: return None
        sni = event_tls.get('sni', "")
        if "powerhouse.ddns.net" in sni:
            return f"Internal: {sni.split('.')[0].upper()}"
        fp = event_tls.get('fingerprint')
        if fp:
            clean_fp = "".join(filter(str.isalnum, str(fp))).upper()
            return INTERNAL_TRUSTED_CERTS.get(clean_fp)
        return None

    def get_temporal_weight(self, timestamp):
        try:
            if not timestamp: return 0.1
            ts_str = timestamp.split(".")[0].replace("Z", "")
            dt = datetime.fromisoformat(ts_str)
            diff = (datetime.now() - dt).total_seconds() / 60
            if diff <= 5: return 1.0
            if diff <= 30: return 0.6
            return 0.2
        except:
            return 0.1

    def generate_behavioral_tags(self, ip, events, stats):
        tags = []
        asset = ASSET_ROLES.get(ip, {"role": "GENERIC"})
        tags.append(asset['role'])

        split = stats.get('traffic_split', {})
        if split.get('SELF', 0) > 20: tags.append("SELF-SERVICE")
        
        dns_timestamps = []
        trusted_found = False
        critical_dns_exfil = False
        high_entropy_queries = 0

        for e in events:
            # TLS Trust
            if not trusted_found and self.check_tls_trust(e.get('tls')):
                trusted_found = True
            
            # DNS Analysis
            if e.get('event_type') == 'dns' or e.get('app_proto') == 'dns':
                try:
                    ts_val = e.get('timestamp_nso')
                    dns_timestamps.append(float(ts_val) / 1e9 if ts_val else datetime.fromisoformat(e.get('timestamp').replace("Z", "")).timestamp())
                except: pass

                qname = e.get('dns', {}).get('rrname')
                if qname:
                    ent = self.calculate_shannon_entropy(qname)
                    if len(qname) > 60 and ent > 3.8: critical_dns_exfil = True
                    if ent > 4.6: high_entropy_queries += 1

        if trusted_found: tags.append("INTERNAL-HTTPS")
        if self.analyze_beaconing(dns_timestamps): tags.append("BEACONING-DETECTED")
        if critical_dns_exfil: tags.extend(["DNS-EXFIL-SUSPECT", "DNS-TUNNEL"])
        elif high_entropy_queries > 3: tags.append("DNS-TUNNEL")

        return list(set(tags))

    def project_mitre(self, events, stats, tags):
        mitre_set = set()
        tag_map = {
            "DNS-EXFIL-SUSPECT": "T1048.003",
            "DNS-TUNNEL": "T1572",
            "BEACONING-DETECTED": "T1071.004",
            "INTERNAL-HTTPS": "T1071.001"
        }
        for tag in tags:
            if tag in tag_map: mitre_set.add(tag_map[tag])
        return list(mitre_set)

    def evaluate_lateral_risk(self, metrics, tags):
        lateral_multiplier = 1.0
        internal_targets = metrics.get('internal_targets', [])
        if not internal_targets: return lateral_multiplier, tags

        for target_ip in internal_targets:
            target_asset = get_asset_info(target_ip)
            if target_asset.get('criticality', 0.5) >= 1.3:
                lateral_multiplier += 0.4
                tags.append("CRITICAL-ASSET-ACCESS")
        return lateral_multiplier, list(set(tags))

    def update_host_memory(self, ip, current_score):
        # Se l'IP è None, "null" o vuoto, non scrivere nulla
        if not ip or ip == "null" or ip == "None":
            log_error(f"[MEMORY] Tentativo di salvataggio con IP non valido: {ip}")
            return

        try:
            memory = {}
            if os.path.exists(REGISTRY_PATH):
                with open(REGISTRY_PATH, 'r') as f:
                    try: memory = json.load(f)
                    except: memory = {}
            
            host_data = memory.get(ip, {"history": [], "peak_score": 0, "last_seen": ""})
            
            # Aggiorna Picco
            if current_score > host_data.get('peak_score', 0): 
                host_data['peak_score'] = current_score
            
            # Aggiungi Cronologia
            host_data['history'].append({
                "score": current_score, 
                "timestamp": datetime.now().isoformat()
            })
            
            # Mantieni ultimi 10 record e aggiorna timestamp
            host_data['history'] = host_data['history'][-10:]
            host_data['last_seen'] = datetime.now().isoformat()
            
            memory[ip] = host_data
            
            with open(REGISTRY_PATH, 'w') as f:
                json.dump(memory, f, indent=4)
                
        except Exception as e:
            log_error(f"Errore memoria host per {ip}: {e}")

    def get_historical_context(self, ip):
        try:
            if not os.path.exists(REGISTRY_PATH): return ""
            with open(REGISTRY_PATH, 'r') as f:
                memory = json.load(f)
            if ip in memory:
                peak = memory[ip]['peak_score']
                if peak > 50: return f" ATTENZIONE: Questo host ha un precedente critico (Picco Score: {peak})."
            return ""
        except: return ""

    def enrich_profile(self, ip, raw_data):
        events = raw_data.get('events', [])
        stats = raw_data.get('stats', {})
        base_score = raw_data.get('score', 0)
        tags = self.generate_behavioral_tags(ip, events, stats)
        has_trust = any(self.check_tls_trust(e.get('tls')) for e in events)
        
        weighted_score = int(base_score * self.get_temporal_weight(events[0].get('timestamp'))) if events else 0
        if has_trust: weighted_score *= 0.5

        return {
            "weighted_score": weighted_score,
            "projected_mitre": self.project_mitre(events, {ip: stats}, tags),
            "behavioral_tags": tags,
            "intelligence_version": self.version,
            "is_locally_trusted": has_trust
        }

    def get_unified_risk_assessment(self, metrics, tags):
        decay_score = metrics.get('decay_score', 0)
        tunnel_score = metrics.get('tunnel_score', 0)
        asymmetry_ratio = metrics.get('tls_asymmetry', 1.0)
        entropy = metrics.get('avg_e', 0)
        # Recupero il nuovo parametro dns_ratio
        dns_ratio = metrics.get('dns_ratio', 0)

        lateral_multiplier, updated_tags = self.evaluate_lateral_risk(metrics, tags)
        tags = updated_tags

        # --- NUOVA LOGICA DI SCORING PESATA (V6.0) ---
        # Pesiamo il DNS Ratio: un valore > 15 è considerato critico (Tunneling/C2)
        dns_risk_component = min((dns_ratio / 15) * 100, 100)

        # Ricalibriamo i pesi per far spazio al DNS (10% decay, 25% tunnel, 20% asym, 20% entropy, 25% dns)
        unified_score = (
            (decay_score * 0.10) + 
            (tunnel_score * 0.25) + 
            (min((asymmetry_ratio / 30) * 100, 100) * 0.20) + 
            (min((entropy / 6) * 100, 100) * 0.20) +
            (dns_risk_component * 0.25)
        )

        asset_weight = ASSET_ROLES.get(metrics.get('ip'), {"criticality_weight": 1.0}).get('criticality_weight', 1.0)
        unified_score = (unified_score * lateral_multiplier) * asset_weight

        # Gestione Memoria (con logica Anti-Null già presente)
        target_ip = metrics.get('ip')
        if target_ip and target_ip != "null":
            self.update_host_memory(target_ip, unified_score)
            history_note = self.get_historical_context(target_ip)
        else:
            history_note = ""

        # Narrativa dinamica basata sul ratio
        narrative = "Analisi coerente."
        if dns_ratio > 10:
            narrative = f"⚠️ ALERT: Rapporto DNS/TLS anomalo ({dns_ratio:.2f}x). Possibile C2/Tunneling."
            unified_score += 15 # Bonus cattiveria
        elif "CRITICAL-ASSET-ACCESS" in tags: 
            narrative = "⚠️ ATTENZIONE: Rilevato accesso a infrastruttura critica LAN."
        
        return round(min(unified_score, 100), 1), narrative + history_note

# ============================================================
# Wrapper globale per compatibilità con DNS Intelligence v3.0
# ============================================================

def calculate_shannon_entropy(data):
    """
    Wrapper per usare la funzione di entropia interna
    senza dover istanziare manualmente la classe.
    """
    try:
        return IntelligenceV2.calculate_shannon_entropy(data)
    except Exception:
        return 0.0

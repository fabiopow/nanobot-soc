import math
from collections import Counter
from datetime import datetime

# --- IMPORT INTELLIGENCE ESISTENTE ---
try:
    from modules.asn_engine import lookup_asn, asn_lookup
    from modules.intel_extended import ti_abuseipdb, ti_virustotal
except ImportError:
    lookup_asn = None
    asn_lookup = None
    ti_abuseipdb = None
    ti_virustotal = None

class ClusterExplainer:
    def __init__(self, cluster_data: dict):
        self.data = cluster_data
        self.cohesion_points = []
        self.score = 0
        self.mitre_ids = set()
        self._mitre_names = {
            "T1071": "Application Layer Protocol",
            "T1071.001": "Web Protocols (HTTP/S)",
            "T1071.004": "DNS Beaconing",
            "T1583.003": "Shared Infrastructure (Hosting)",
            "T1568.002": "DGA Pattern",
            "T1595.002": "Active Port Scanning",
            "T1498": "Network DoS"
        }

    # ---------------- UTILS & OSINT ----------------

    def _get_reputation(self, ip: str) -> str:
        if ip.startswith(("192.168.", "10.", "172.16.", "127.")):
            return "🏠 LOCAL"
        
        if not ti_abuseipdb: return "🔍 NO_ENGINE"

        try:
            abuse = ti_abuseipdb(ip)
            conf_score = abuse.get('score', 0) if isinstance(abuse, dict) else 0
            if conf_score > 50: return f"🔴 ABUSE {conf_score}%"
            if conf_score > 10: return f"🟡 SUSPECT {conf_score}%"
            return "🟢 CLEAN"
        except:
            return "⚪ UNKNOWN"

    def _get_asn_name(self, asn_id):
        if not asn_lookup: return f"ASN {asn_id}"
        clean_id = str(asn_id).replace("AS", "").replace("as", "")
        res = asn_lookup(f"AS{clean_id}")
        return res.get("org", f"ASN {asn_id}") if (res and isinstance(res, dict)) else f"ASN {asn_id}"

    def _get_mitre_name(self, m_id):
        return self._mitre_names.get(m_id, "Cyber Attack Technique")

    def _add_mitre(self, technique_id: str):
        self.mitre_ids.add(technique_id)

    # ---------------- LOGICHE DI ANALISI ----------------

    def check_tls_ja3(self):
        ja3s = [ip.get("ja3") for ip in self.data.get("ips", []) if ip.get("ja3")]
        if len(ja3s) > 1 and len(set(ja3s)) == 1:
            self.cohesion_points.append(f"Fingerprint TLS (JA3) identico: `{ja3s[0]}`")
            self.score += 3
            self._add_mitre("T1071.001")

    def check_user_agent(self):
        uas = [ip.get("ua") for ip in self.data.get("ips", []) if ip.get("ua")]
        if len(uas) > 1 and len(set(uas)) == 1:
            self.cohesion_points.append(f"User-Agent comune: `{uas[0]}`")
            self.score += 3
            self._add_mitre("T1071")

    def check_asn(self):
        dst_asns = [ip.get("dst_asn") for ip in self.data.get("ips", []) if ip.get("dst_asn")]
        if not dst_asns: return
        counter = Counter(dst_asns)
        asn_id, count = counter.most_common(1)[0]
        if count > 1:
            friendly_name = self._get_asn_name(asn_id)
            self.cohesion_points.append(f"Infrastruttura target: `{friendly_name}` ({asn_id})")
            self.score += 2
            self._add_mitre("T1583.003")

    def check_temporal_pattern(self):
        all_ts = []
        for ip_data in self.data.get("ips", []):
            ts_list = ip_data.get("timestamps") or []
            for t in ts_list:
                try:
                    dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
                    all_ts.append(dt.timestamp())
                except: continue
        if len(all_ts) < 4: return
        all_ts.sort()
        intervals = [all_ts[i+1] - all_ts[i] for i in range(len(all_ts)-1) if (all_ts[i+1] - all_ts[i]) > 0]
        if not intervals: return
        avg = sum(intervals) / len(intervals)
        std_dev = math.sqrt(sum((x - avg)**2 for x in intervals) / len(intervals))
        jitter = std_dev / avg if avg > 0 else 1
        if avg < 900 and jitter < 0.20:
            self.cohesion_points.append(f"Beaconing coordinato: ~{int(avg)}s (Jitter: {jitter:.1%})")
            self.score += 4
            self._add_mitre("T1071.004")

    # ---------------- OUTPUT ----------------

    def get_verdict(self) -> str:
        icons = { "FORTE": "🔴", "MEDIO": "🟡", "DEBOLE": "⚪", "RUMOROSO": "💨" }
        v = "FORTE" if self.score >= 9 else "MEDIO" if self.score >= 5 else "DEBOLE" if self.score >= 2 else "RUMOROSO"
        return f"{icons[v]} Verdetto: **CLUSTER {v}** (Score: {self.score}/15)"

    # RE-AGGIUNTO: Metodo richiesto da cluster.py per evitare l'AttributeError
    def build_cluster_persona(self) -> str:
        if self.score >= 9: return "Botnet coordinata o C2 infra con pattern univoci."
        if self.score >= 5: return "Campagna multi-host con target comune."
        return "Noise di rete o traffico web non correlato."

    def explain(self) -> str:
        # 1. Esecuzione check tecnici
        self.check_tls_ja3()
        self.check_user_agent()
        self.check_asn()
        self.check_temporal_pattern()

        report = [
            f"🧩 **CLUSTER EXPLAINER** | ID: `{self.data.get('cluster_id', 'N/A')}`",
            f"👥 Membri analizzati: `{len(self.data.get('ips', []))}`\n",
            "🔍 **Logica di Coesione:**"
        ]
        
        if self.cohesion_points:
            report.extend([f" • {p}" for p in self.cohesion_points])
        else:
            report.append(" • Nessun legame tecnico evidente.")

        # 2. OSINT Triage (ESTRATTORE UNIVERSALE)
        report.append("\n🌍 **Analisi Target Esterni (OSINT):**")
        
        found_ips = set()

        # Funzione ricorsiva per trovare IP ovunque nel JSON della cache
        def extract_ips(obj):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    # Cerca in chiavi comuni o valori che sono stringhe IP
                    if k in ['ip', 'dst_ip', 'target', 'related']:
                        if isinstance(v, str) and "." in v: found_ips.add(v)
                    extract_ips(v)
            elif isinstance(obj, list):
                for item in obj:
                    if isinstance(item, str) and "." in item: found_ips.add(item)
                    extract_ips(item)

        extract_ips(self.data)

        # Filtriamo solo IP pubblici validi
        dest_ips = sorted([
            ip for ip in found_ips 
            if isinstance(ip, str) and not ip.startswith(("192.168.", "10.", "172.16.", "127.", "0.0."))
            and len(ip.split('.')) == 4
        ])

        if dest_ips:
            for dip in dest_ips[:10]:
                rep = self._get_reputation(dip)
                report.append(f" • `{dip}` → {rep}")
            if len(dest_ips) > 10:
                report.append(f" • ... e altri {len(dest_ips)-10} target.")
        else:
            report.append(" • Nessun IP esterno rilevabile nella cache.")

        report.append(f"\n{self.get_verdict()}")

        if self.mitre_ids:
            report.append("\n🛡️ **MITRE Tactics:**")
            for m_id in sorted(self.mitre_ids):
                report.append(f" • `{m_id}` ({self._get_mitre_name(m_id)})")

        return "\n".join(report)

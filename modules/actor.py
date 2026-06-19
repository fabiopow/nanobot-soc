import json
import os
import requests
from collections import Counter
import modules.net_utils as net_utils

class ActorProfiler:

    def __init__(self, api_key=None):
        if api_key is None:
            from modules.secret_loader import get_openrouter_key
            api_key = get_openrouter_key()
        self.api_key = api_key
        self.otx_url = "https://otx.alienvault.com/api/v1/indicators"
        self.openrouter_url = "https://openrouter.ai/api/v1/chat/completions"
        self.data_path = "/opt/nanobot/data/"

        self.families = self._load_local_db("threat_families.json")
        self.campaigns = self._load_local_db("threat_campaigns.json")
        self.mitre_db = self._load_local_db("mitre_mapping.json")

    def _load_local_db(self, filename):
        path = os.path.join(self.data_path, filename)
        if os.path.exists(path):
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except: return {}
        return {}

    def _call_openrouter_ai(self, target_ip, stats, base_narrative):
        if not self.api_key or not self.api_key.startswith("sk-or"):
            return f"【 ANALISI DETERMINISTICA 】\n{base_narrative}\n\n⚠️ Key OpenRouter mancante o errata."

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "https://fabiopow.soc", 
            "X-Title": "Nanobot SOC Agent"
        }

        prompt = """
        Agisci come Senior Cyber Intelligence Analyst. Analizza questi dati tecnici per {target_ip}:
        - DNS Queries: {stats.get('dns_count', 0)}
        - TLS Sessions: {stats.get('tls_count', 0)}
        - Alert Critici: {stats.get('alerts_count', 0)}
        - Porte Uniche: {len(stats.get('unique_ports', set()))}
        - Analisi Comportamentale: {base_narrative}

        Genera un Executive Summary (max 5 righe) che identifichi l'attore o la minaccia.
        Sii tecnico, conciso e autoritario. Rispondi in Italiano.
        """

        payload = {
            "model": "google/gemini-2.5-flash",
            "messages": [
                {"role": "system", "content": "Sei un esperto SOC Analyst di livello Tier 3."},
                {"role": "user", "content": prompt}
            ],
            "temperature": 0.4
        }

        try:
            r = requests.post(self.openrouter_url, headers=headers, json=payload, timeout=15)
            if r.status_code == 200:
                return r.json()['choices'][0]['message']['content'].strip()
            else:
                return f"{base_narrative}\n\n(Errore API {r.status_code}: {r.text[:50]})"
        except Exception as e:
            return f"{base_narrative}\n\n(Errore Connessione: {str(e)})"

    def _analyze_heuristics(self, events):
        stats = {
            "dns_count": 0, "tls_count": 0, "alerts_count": 0,
            "unique_dests": set(), "unique_ports": set(), "signatures": []
        }

        for e in events:
            etype = e.get("event_type")
            if etype == "dns": stats["dns_count"] += 1
            elif etype == "tls": stats["tls_count"] += 1

            if etype == "alert":
                stats["alerts_count"] += 1
                sig = e.get("alert", {}).get("signature", "")
                if sig: stats["signatures"].append(sig)

            dst_ip = e.get("dest_ip")
            dst_port = e.get("dest_port")
            if dst_ip: stats["unique_dests"].add(dst_ip)
            if dst_port: stats["unique_ports"].add(dst_port)

        return stats

    def generate_dynamic_profile(self, target_ip, events):
        if not events:
            return {'actor': "Sconosciuto", 'confidence': "LOW", 'type': "N/D", 'ttp': [], 'score': 0, 'narrative': "Nessun log recente.", 'event_count': 0}

        stats = self._analyze_heuristics(events)
        score = 5 
        ttp_detected = []

        # 1. Scanning (T1046)
        if len(stats["unique_dests"]) > 50 or len(stats["unique_ports"]) > 30:
            ttp_detected.append("T1046")
            score += 15

        # 2. DNS Tunneling (T1071.004)
        if stats["dns_count"] > 1000:
            ttp_detected.append("T1071.004")
            score += 20

        # 3. Analisi Signature
        for sig in set(stats["signatures"]):
            if sig in self.mitre_db:
                tech = self.mitre_db[sig].get('technique', sig)
                ttp_detected.append(tech)
                score += 15

        # 4. Remote Services (T1021)
        if any(p in [22, 3389, 5900] for p in stats["unique_ports"]):
            ttp_detected.append("T1021")
            score += 5

        final_score = min(score, 100)
        local_intel = self.profile_id(target_ip)
        is_local = net_utils.is_internal_traffic(target_ip)

        actor_name = local_intel.get('actor', "Sconosciuto")
        if actor_name == "Sconosciuto":
            if final_score > 70: actor_name = "High Risk Adversary"
            elif "T1046" in ttp_detected: actor_name = "Network Scanner"
            elif final_score > 30: actor_name = "Active Noise Host"
            else:
                actor_name = "Trusted Internal Asset" if is_local else "External Internet Host"

        base_op = f"Analisi di {len(events)} eventi. Rilevate {len(ttp_detected)} TTP potenziali."
        narrative = self._call_openrouter_ai(target_ip, stats, base_op)

        return {
            'actor': actor_name,
            'confidence': "🔥 HIGH" if final_score > 75 else ("⚠️ MEDIUM" if final_score > 35 else "LOW"),
            'type': "Local Asset" if is_local else "Remote Endpoint",
            'ttp': list(set(ttp_detected + local_intel.get('ttp', []))),
            'score': final_score,
            'narrative': narrative,
            'event_count': len(events)
        }

    def profile_id(self, indicator):
        default_res = {'actor': "Sconosciuto", 'confidence': "LOW", 'ttp': [], 'type': "N/A"}
        if not indicator: return default_res
        if hasattr(self, 'campaigns') and self.campaigns:
            for c_name, c_data in self.campaigns.items():
                if indicator in c_data.get('iocs', []):
                    return {'actor': c_data.get('actor', "APT-Unknown"), 'confidence': "🔥 HIGH", 'ttp': c_data.get('techniques', []), 'type': "Campaign Match"}
        return default_res

    def format_telegram_report(self, res, target_ip):
        if not isinstance(res, dict): res = {}
        fallback_mitre = {
            "T1071.004": "DNS Tunneling",
            "T1071.001": "Web Protocols (HTTP/S)",
            "T1046": "Network Service Scanning",
            "T1021": "Remote Services (SSH/RDP)",
            "T1041": "Exfiltration Over C2"
        }

        lines = [
            "👤 <b>THREAT ACTOR PROFILE (v4.6)</b>", "---",
            f"🎯 <b>Target:</b> <code>{target_ip}</code>",
            f"👤 <b>Actor:</b> <code>{res.get('actor', 'Sconosciuto')}</code>",
            f"🏷️ <b>Type:</b> <code>{res.get('type', 'Analisi')}</code>",
            f"🔥 <b>Confidence:</b> <b>{res.get('confidence', 'LOW')}</b>",
            f"📈 <b>Risk Score:</b> <code>{res.get('score', 0)}/100</code>", "",
            "📝 <b>Executive Summary:</b>", f"<i>{res.get('narrative', 'N/A')}</i>", "",
            "🛡️ <b>MITRE ATT&CK TTPs:</b>"
        ]

        ttps = res.get('ttp', [])
        if ttps:
            for t in ttps:
                m_info = self.mitre_db.get(t, {})
                name = m_info.get('name', fallback_mitre.get(t, "Unknown Technique"))
                lines.append(f"• <code>{t}</code> - {name}")
        else:
            lines.append("• <i>Nessuna tecnica rilevata</i>")
        return "\n".join(lines)

actor_engine = ActorProfiler()

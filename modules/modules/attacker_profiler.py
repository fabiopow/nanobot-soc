"""
Attacker Behavior Profiler - FASE 24 (Step 4)

Analizza comportamento attaccanti e classifica in categorie:
- scanner: port scanning, reconnaissance
- credential_hunter: brute force, login attempts
- malware_operator: C2, malware deployment
- targeted_attacker: attacchi mirati APT-like
- bot: traffico automatizzato generico
- unknown: pattern insufficienti

Calcola:
- behavior_score: aggressività (0-100)
- sophistication_score: livello di expertise (0-100)
- risk_level: LOW/MEDIUM/HIGH/CRITICAL
- recommended_lure: esca consigliata per questo profilo
"""

import sqlite3
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any

logger = logging.getLogger("attacker_profiler")

DB_PATH = "/opt/nanobot/data/canary_tokens.db"


class AttackerProfiler:
    """Profila attaccanti basandosi su pattern di attacco"""

    def __init__(self):
        self.db_path = DB_PATH

    def profile_attacker(self, ip: str) -> Dict[str, Any]:
        """
        Genera profilo completo per un IP.

        Returns:
            dict con categoria, scores, timeline, lure consigliata
        """
        events = self._collect_events(ip)

        if not events:
            return {
                "ip": ip,
                "category": "unknown",
                "behavior_score": 0,
                "sophistication_score": 0,
                "risk_level": "LOW",
                "recommended_lure": "generic",
                "total_events": 0,
                "timeline": [],
                "techniques": []
            }

        category = self._classify_attacker(events)
        behavior_score = self._calculate_behavior_score(events)
        sophistication_score = self._calculate_sophistication_score(events)
        risk_level = self._calculate_risk_level(behavior_score, sophistication_score, events)
        recommended_lure = self._recommend_lure(category, sophistication_score)

        # Timeline ordinata
        timeline = sorted(events, key=lambda e: e["timestamp"])

        # Tecniche MITRE uniche
        techniques = sorted(set(
            e.get("mitre_technique", "N/A") for e in events
            if e.get("mitre_technique") and e.get("mitre_technique") != "N/A"
        ))

        return {
            "ip": ip,
            "category": category,
            "behavior_score": behavior_score,
            "sophistication_score": sophistication_score,
            "risk_level": risk_level,
            "recommended_lure": recommended_lure,
            "total_events": len(events),
            "timeline": timeline[:20],  # Ultime 20 eventi
            "techniques": techniques,
            "first_seen": timeline[0]["timestamp"] if timeline else None,
            "last_seen": timeline[-1]["timestamp"] if timeline else None,
            "duration_hours": self._calculate_duration(timeline)
        }

    def _collect_events(self, ip: str) -> List[Dict]:
        """Raccoglie tutti gli eventi per un IP da canary + honeyport"""
        events = []

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # 1. Canary hits
        try:
            cursor.execute("""
                SELECT timestamp, src_ip, token_id, user_agent, validation_endpoint,
                       mitre_technique, ti_matched, ti_score, ti_sources, anomaly_score
                FROM canary_hits
                WHERE src_ip = ?
                ORDER BY timestamp DESC
            """, (ip,))

            for row in cursor.fetchall():
                ts, src_ip, token_id, ua, endpoint, mitre, ti_matched, ti_score, ti_sources, anomaly = row

                # Recupera tipo token
                cursor.execute('SELECT type FROM canary_tokens WHERE id = ?', (token_id,))
                token_row = cursor.fetchone()
                token_type = token_row[0] if token_row else "unknown"

                events.append({
                    "timestamp": ts,
                    "type": "canary",
                    "source": "canary",
                    "ip": src_ip,
                    "token_id": token_id,
                    "token_type": token_type,
                    "user_agent": ua,
                    "endpoint": endpoint,
                    "mitre_technique": mitre or "N/A",
                    "ti_matched": ti_matched,
                    "ti_score": ti_score,
                    "ti_sources": ti_sources,
                    "anomaly_score": anomaly
                })
        except Exception as e:
            logger.error(f"Error collecting canary hits: {e}")

        # 2. Honeyport hits
        try:
            cursor.execute("""
                SELECT timestamp, source_ip, source_port, dest_port, protocol,
                       mitre_technique, auto_pivot_detected
                FROM honeyport_hits
                WHERE source_ip = ?
                ORDER BY timestamp DESC
            """, (ip,))

            for row in cursor.fetchall():
                ts, src_ip, src_port, dest_port, protocol, mitre, auto_pivot = row

                events.append({
                    "timestamp": ts,
                    "type": "honeyport",
                    "source": "honeyport",
                    "ip": src_ip,
                    "source_port": src_port,
                    "dest_port": dest_port,
                    "protocol": protocol,
                    "mitre_technique": mitre or "N/A",
                    "auto_pivot_detected": auto_pivot
                })
        except Exception as e:
            logger.error(f"Error collecting honeyport hits: {e}")

        conn.close()
        return events

    def _classify_attacker(self, events: List[Dict]) -> str:
        """Classifica attaccante in categoria basata su pattern"""
        if len(events) < 2:
            return "unknown"

        # Conta tipi di eventi
        canary_count = sum(1 for e in events if e["type"] == "canary")
        honeyport_count = sum(1 for e in events if e["type"] == "honeyport")

        # Analizza tecniche MITRE
        techniques = [e.get("mitre_technique") for e in events if e.get("mitre_technique") != "N/A"]

        # Scanner: molte porte diverse, poche tecniche
        unique_ports = set(e.get("dest_port") for e in events if e.get("dest_port"))
        if honeyport_count > 5 and len(unique_ports) > 3 and len(techniques) <= 2:
            return "scanner"

        # Credential hunter: endpoint login/auth, T1078 (Valid Accounts)
        auth_endpoints = [e for e in events if e.get("endpoint") and
                         any(kw in e["endpoint"].lower() for kw in ["login", "auth", "password", "admin"])]
        if len(auth_endpoints) > 2 or "T1078" in techniques:
            return "credential_hunter"

        # Malware operator: TI match alto, C2 patterns
        ti_matches = [e for e in events if e.get("ti_matched") == 1]
        if len(ti_matches) > 0 and any(e.get("ti_score", 0) > 0.7 for e in ti_matches):
            return "malware_operator"

        # Targeted attacker: auto-pivot, MITRE avanzate (T1059, T1055, T1027)
        advanced_techniques = {"T1059", "T1055", "T1027", "T1486", "T1490"}
        auto_pivots = [e for e in events if e.get("auto_pivot_detected") == 1]
        if auto_pivots or any(t in advanced_techniques for t in techniques):
            return "targeted_attacker"

        # Bot: user-agent generico, pattern ripetitivo
        user_agents = [e.get("user_agent", "").lower() for e in events if e.get("user_agent")]
        generic_ua = sum(1 for ua in user_agents if any(kw in ua for kw in ["bot", "crawler", "spider"]))
        if generic_ua > 2 or (len(events) > 10 and len(set(user_agents)) <= 2):
            return "bot"

        return "unknown"

    def _calculate_behavior_score(self, events: List[Dict]) -> int:
        """Calcola score di aggressività (0-100)"""
        if not events:
            return 0

        score = 0

        # Frequenza eventi
        score += min(len(events) * 2, 40)  # Max 40 punti per frequenza

        # Auto-pivot (molto aggressivo)
        auto_pivots = sum(1 for e in events if e.get("auto_pivot_detected") == 1)
        score += auto_pivots * 15

        # TI match (attaccante noto)
        ti_matches = sum(1 for e in events if e.get("ti_matched") == 1)
        score += ti_matches * 10

        # Durata attacco (persistenza)
        duration = self._calculate_duration(events)
        if duration > 24:  # Più di 24 ore
            score += 20
        elif duration > 6:  # Più di 6 ore
            score += 10

        # Anomaly score alto
        high_anomaly = sum(1 for e in events if e.get("anomaly_score", 0) > 50)
        score += high_anomaly * 5

        return min(score, 100)

    def _calculate_sophistication_score(self, events: List[Dict]) -> int:
        """Calcola livello di expertise (0-100)"""
        if not events:
            return 0

        score = 0

        # Tecniche MITRE avanzate
        techniques = [e.get("mitre_technique") for e in events if e.get("mitre_technique") != "N/A"]
        advanced_techniques = {"T1059", "T1055", "T1027", "T1486", "T1490", "T1071"}
        score += sum(1 for t in techniques if t in advanced_techniques) * 15

        # User-agent realistico (non generico)
        user_agents = [e.get("user_agent", "").lower() for e in events if e.get("user_agent")]
        generic_ua = sum(1 for ua in user_agents if any(kw in ua for kw in ["bot", "crawler", "curl", "wget"]))
        if len(user_agents) > 0 and generic_ua == 0:
            score += 20

        # Multi-vector (canary + honeyport)
        sources = set(e.get("source") for e in events)
        if len(sources) > 1:
            score += 20

        # Evasione (tecnica T1027 - Obfuscated Files)
        if "T1027" in techniques:
            score += 25

        return min(score, 100)

    def _calculate_risk_level(self, behavior_score: int, sophistication_score: int, events: List[Dict]) -> str:
        """Calcola livello di rischio (LOW/MEDIUM/HIGH/CRITICAL)"""
        # TI match alto + sophistication alto = CRITICAL
        ti_matches = [e for e in events if e.get("ti_matched") == 1 and e.get("ti_score", 0) > 0.7]
        if ti_matches and sophistication_score > 50:
            return "CRITICAL"

        # Behavior score molto alto
        if behavior_score > 70:
            return "CRITICAL"
        elif behavior_score > 50:
            return "HIGH"
        elif behavior_score > 30:
            return "MEDIUM"
        else:
            return "LOW"

    def _recommend_lure(self, category: str, sophistication_score: int) -> str:
        """Raccomanda esca in base al profilo"""
        lures = {
            "scanner": "honeypot_multiport",
            "credential_hunter": "fake_login_page",
            "malware_operator": "canary_aws_credentials",
            "targeted_attacker": "canary_kubeconfig",
            "bot": "generic_honeyport",
            "unknown": "generic_honeyport"
        }

        # Aumenta sofisticazione esca se attacker sofisticato
        if sophistication_score > 70:
            advanced_lures = {
                "scanner": "interactive_ssh_honeypot",
                "credential_hunter": "realistic_admin_panel",
                "malware_operator": "canary_docker_config",
                "targeted_attacker": "canary_vault_token",
            }
            return advanced_lures.get(category, lures.get(category, "generic_honeypot"))

        return lures.get(category, "generic_honeypot")

    def _calculate_duration(self, events: List[Dict]) -> float:
        """Calcola durata totale attacco in ore"""
        if len(events) < 2:
            return 0

        try:
            def parse_ts(s):
                s = s.replace(' ', 'T').replace('Z', '')
                if '.' in s:
                    s = s.split('.')[0]
                return datetime.fromisoformat(s)

            timestamps = [parse_ts(e["timestamp"]) for e in events]
            first = min(timestamps)
            last = max(timestamps)
            return (last - first).total_seconds() / 3600.0
        except Exception:
            return 0

    def get_all_profiles(self, limit: int = 50) -> List[Dict]:
        """Ritorna profili per tutti gli IP unici"""
        ips = set()

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # IP da canary_hits
        cursor.execute("SELECT DISTINCT src_ip FROM canary_hits WHERE src_ip IS NOT NULL")
        for row in cursor.fetchall():
            ips.add(row[0])

        # IP da honeyport_hits
        cursor.execute("SELECT DISTINCT source_ip FROM honeyport_hits WHERE source_ip IS NOT NULL")
        for row in cursor.fetchall():
            ips.add(row[0])

        conn.close()

        # Profila ogni IP
        profiles = []
        for ip in list(ips)[:limit]:
            profile = self.profile_attacker(ip)
            profiles.append(profile)

        # Ordina per risk level + behavior score
        risk_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        profiles.sort(key=lambda p: (risk_order.get(p["risk_level"], 4), -p["behavior_score"]))

        return profiles

    def get_category_stats(self) -> Dict:
        """Statistiche aggregate per categoria"""
        profiles = self.get_all_profiles(limit=100)

        categories = {}
        for profile in profiles:
            cat = profile["category"]
            if cat not in categories:
                categories[cat] = {
                    "count": 0,
                    "avg_behavior": 0,
                    "avg_sophistication": 0,
                    "risk_levels": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
                }

            categories[cat]["count"] += 1
            categories[cat]["avg_behavior"] += profile["behavior_score"]
            categories[cat]["avg_sophistication"] += profile["sophistication_score"]
            categories[cat]["risk_levels"][profile["risk_level"]] += 1

        # Calcola medie
        for cat in categories:
            count = categories[cat]["count"]
            if count > 0:
                categories[cat]["avg_behavior"] = round(categories[cat]["avg_behavior"] / count, 1)
                categories[cat]["avg_sophistication"] = round(categories[cat]["avg_sophistication"] / count, 1)

        return categories


# Singleton
_profiler = None

def get_attacker_profiler():
    """Ritorna istanza singleton del profiler"""
    global _profiler
    if _profiler is None:
        _profiler = AttackerProfiler()
    return _profiler


if __name__ == "__main__":
    # Test CLI
    profiler = get_attacker_profiler()

    print("🧠 Attacker Profiler - Test")
    print("=" * 60)

    # Profila IP di test
    test_ips = ["127.0.0.1", "8.145.59.5", "177.54.144.8"]

    for ip in test_ips:
        profile = profiler.profile_attacker(ip)
        print(f"\n🎯 IP: {ip}")
        print(f"   Categoria: {profile['category']}")
        print(f"   Behavior Score: {profile['behavior_score']}")
        print(f"   Sophistication: {profile['sophistication_score']}")
        print(f"   Risk Level: {profile['risk_level']}")
        print(f"   Lure consigliata: {profile['recommended_lure']}")
        print(f"   Eventi totali: {profile['total_events']}")
        print(f"   Tecniche: {', '.join(profile['techniques'][:5])}")

    # Statistiche categorie
    print("\n" + "=" * 60)
    print("📊 Statistiche per categoria:")
    stats = profiler.get_category_stats()
    for cat, data in stats.items():
        print(f"   {cat}: {data['count']} IP, behavior={data['avg_behavior']}, sophistication={data['avg_sophistication']}")

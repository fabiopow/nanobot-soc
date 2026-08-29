"""
Hunt Query Engine - FASE 25 (Step 2)

Query builder custom con DSL (Domain Specific Language) per investigazioni proattive.

DSL supportata:
    ip:192.168.1.*              - IP sorgente (wildcard supportati)
    dst:10.0.0.0/24             - IP destinazione (CIDR supportato)
    severity:CRITICAL           - Livello severità (LOW/MEDIUM/HIGH/CRITICAL)
    signature:"ET SCAN"         - Signature Suricata (substring match)
    port:22,443,8080            - Porte (lista)
    proto:TCP                   - Protocollo (TCP/UDP/ICMP)
    last:24h                    - Time range (1h, 6h, 24h, 7d, 30d)
    mitre:T1078                 - Tecnica MITRE
    country:RU                  - Paese sorgente
    
    AND                         - Operatore AND (default)
    OR                          - Operatore OR
    NOT                         - Negazione

Esempi:
    ip:192.168.1.* AND severity:CRITICAL
    signature:"ET SCAN" AND last:24h
    port:22 OR port:3389 AND NOT ip:10.*
    country:RU AND mitre:T1078
"""

import re
import sqlite3
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from ipaddress import ip_address, ip_network, IPv4Address

logger = logging.getLogger("hunt_query_engine")


class HuntQueryEngine:
    """Engine per query custom su eventi Suricata"""

    # Pattern regex per parsing DSL
    PATTERNS = {
        'ip': r'ip:([^\s]+)',
        'dst': r'dst:([^\s]+)',
        'severity': r'severity:([A-Z]+)',
        'signature': r'signature:"([^"]+)"|signature:([^\s]+)',
        'port': r'port:([0-9,]+)',
        'proto': r'proto:([A-Z]+)',
        'last': r'last:(\d+[hdw])',
        'mitre': r'mitre:([^\s]+)',
        'country': r'country:([A-Z]+)',
    }

    TIME_UNITS = {
        'h': 'hours',
        'd': 'days',
        'w': 'weeks'
    }

    def __init__(self):
        self.db_path = "/opt/nanobot/data/canary_tokens.db"
        self.suricata_log = "/var/log/suricata/eve.json"
        # Try alternative paths
        import os
        for path in ["/var/log/suricata/eve.json", "/opt/nanobot/data/eve.json",
                     "/opt/nanobot/logs/eve.json"]:
            if os.path.exists(path):
                self.suricata_log = path
                break

    def parse_query(self, query: str) -> Dict[str, Any]:
        """
        Parsa una query DSL e ritorna un dict strutturato.
        
        Args:
            query: stringa query DSL
            
        Returns:
            dict con filtri parsati
        """
        filters = {
            'ip': None,
            'dst': None,
            'severity': None,
            'signature': None,
            'ports': None,
            'proto': None,
            'last_hours': 24,  # Default 24h
            'mitre': None,
            'country': None,
            'negate': False,
            'operator': 'AND'
        }

        # Check per NOT all'inizio
        if query.strip().upper().startswith('NOT '):
            filters['negate'] = True
            query = query[4:]

        # Check per operatori
        if ' OR ' in query.upper():
            filters['operator'] = 'OR'

        # Parsa IP
        ip_match = re.search(self.PATTERNS['ip'], query, re.IGNORECASE)
        if ip_match:
            filters['ip'] = ip_match.group(1)

        # Parsa DST
        dst_match = re.search(self.PATTERNS['dst'], query, re.IGNORECASE)
        if dst_match:
            filters['dst'] = dst_match.group(1)

        # Parsa severity
        sev_match = re.search(self.PATTERNS['severity'], query, re.IGNORECASE)
        if sev_match:
            filters['severity'] = sev_match.group(1).upper()

        # Parsa signature (quoted o non-quoted)
        sig_match = re.search(self.PATTERNS['signature'], query, re.IGNORECASE)
        if sig_match:
            filters['signature'] = sig_match.group(1) or sig_match.group(2)

        # Parsa ports
        port_match = re.search(self.PATTERNS['port'], query, re.IGNORECASE)
        if port_match:
            try:
                filters['ports'] = [int(p) for p in port_match.group(1).split(',')]
            except ValueError:
                pass

        # Parsa protocol
        proto_match = re.search(self.PATTERNS['proto'], query, re.IGNORECASE)
        if proto_match:
            filters['proto'] = proto_match.group(1).upper()

        # Parsa time range
        last_match = re.search(self.PATTERNS['last'], query, re.IGNORECASE)
        if last_match:
            value = last_match.group(1)
            unit = value[-1]
            num = int(value[:-1])
            unit_name = self.TIME_UNITS.get(unit, 'hours')
            if unit_name == 'hours':
                filters['last_hours'] = num
            elif unit_name == 'days':
                filters['last_hours'] = num * 24
            elif unit_name == 'weeks':
                filters['last_hours'] = num * 168

        # Parsa MITRE
        mitre_match = re.search(self.PATTERNS['mitre'], query, re.IGNORECASE)
        if mitre_match:
            filters['mitre'] = mitre_match.group(1)

        # Parsa country
        country_match = re.search(self.PATTERNS['country'], query, re.IGNORECASE)
        if country_match:
            filters['country'] = country_match.group(1).upper()

        return filters

    def execute_query(self, query: str, limit: int = 100) -> Dict[str, Any]:
        """
        Esegue una query DSL e ritorna i risultati.
        
        Args:
            query: stringa query DSL
            limit: max risultati
            
        Returns:
            dict con findings + metadata
        """
        filters = self.parse_query(query)
        
        logger.info(f"[QUERY] Parsing: {filters}")
        
        # Carica eventi dal log Suricata
        events = self._load_events(filters['last_hours'])
        
        # Applica filtri
        findings = []
        for event in events:
            if self._matches_event(event, filters):
                findings.append(self._event_to_finding(event, filters))
                if len(findings) >= limit:
                    break

        # Statistiche
        stats = {
            'total_events_analyzed': len(events),
            'matches': len(findings),
            'query': query,
            'filters': filters,
            'time_window_hours': filters['last_hours']
        }

        return {
            'findings': findings,
            'stats': stats,
            'query': query
        }

    def _load_events(self, hours: int) -> List[Dict]:
        """Carica eventi Suricata da file eve.json"""
        import json
        import os
        
        events = []
        cutoff = datetime.now() - timedelta(hours=hours)
        
        if not os.path.exists(self.suricata_log):
            logger.warning(f"[QUERY] Suricata log non trovato: {self.suricata_log}")
            return events

        try:
            with open(self.suricata_log, 'r') as f:
                for line in f:
                    try:
                        event = json.loads(line)
                        ts_str = event.get('timestamp', '')
                        if ts_str:
                            # Parse timestamp (rimuovi timezone per confronto naive)
                            ts_str_clean = ts_str.replace('Z', '').replace('+00:00', '').split('+')[0]
                            ts = datetime.fromisoformat(ts_str_clean)
                            if ts >= cutoff:
                                events.append(event)
                    except (json.JSONDecodeError, ValueError) as e:
                        continue
        except Exception as e:
            logger.error(f"[QUERY] Errore caricamento eventi: {e}")

        return events

    def _matches_event(self, event: Dict, filters: Dict) -> bool:
        """Verifica se un evento matcha i filtri"""
        matches = []

        # IP sorgente
        if filters['ip']:
            src_ip = event.get('src_ip', '')
            if self._matches_ip(src_ip, filters['ip']):
                matches.append(True)
            else:
                matches.append(False)

        # IP destinazione
        if filters['dst']:
            dst_ip = event.get('dest_ip', '')
            if self._matches_ip(dst_ip, filters['dst']):
                matches.append(True)
            else:
                matches.append(False)

        # Severity
        if filters['severity']:
            severity = event.get('alert', {}).get('severity', 0)
            # Suricata severity: 1=CRITICAL, 2=HIGH, 3=MEDIUM, 4=LOW
            sev_map = {'CRITICAL': 1, 'HIGH': 2, 'MEDIUM': 3, 'LOW': 4}
            expected_sev = sev_map.get(filters['severity'], 4)
            matches.append(severity <= expected_sev)

        # Signature
        if filters['signature']:
            sig = event.get('alert', {}).get('signature', '')
            matches.append(filters['signature'].lower() in sig.lower())

        # Porte
        if filters['ports']:
            dest_port = event.get('dest_port', 0)
            matches.append(dest_port in filters['ports'])

        # Protocol
        if filters['proto']:
            proto = event.get('proto', '').upper()
            matches.append(proto == filters['proto'])

        # MITRE
        if filters['mitre']:
            metadata = event.get('metadata', {})
            mitre_tags = metadata.get('mitre_tactic', []) + metadata.get('mitre_technique', [])
            matches.append(any(filters['mitre'] in t for t in mitre_tags))

        # Country (da geo enrichment)
        if filters['country']:
            # Skip per ora (richiede geo enrichment)
            matches.append(True)

        if not matches:
            return True  # Nessun filtro = matcha tutto

        # Applica operatore AND/OR
        if filters['operator'] == 'OR':
            result = any(matches)
        else:  # AND
            result = all(matches)

        # Applica NOT
        if filters['negate']:
            result = not result

        return result

    def _matches_ip(self, ip: str, pattern: str) -> bool:
        """Verifica se IP matcha pattern (wildcard, CIDR)"""
        if not ip:
            return False

        try:
            # Wildcard pattern: 192.168.1.*
            if '*' in pattern:
                pattern_prefix = pattern.replace('*', '')
                return ip.startswith(pattern_prefix)

            # CIDR notation: 192.168.1.0/24
            if '/' in pattern:
                network = ip_network(pattern, strict=False)
                return ip_address(ip) in network

            # Exact match
            return ip == pattern

        except (ValueError, TypeError):
            return False

    def _event_to_finding(self, event: Dict, filters: Dict) -> Dict:
        """Converte evento Suricata in finding con arricchimento TI/Profiler"""
        alert = event.get('alert', {})
        src_ip = event.get('src_ip', 'N/A')
        dst_ip = event.get('dest_ip', 'N/A')
        
        # ═══════════════════════════════════════════════════════════════
        # FASE 25 Step 3: Arricchimento TI + Profiler
        # ═══════════════════════════════════════════════════════════════
        ti_info = {'matched': False, 'score': 0.0, 'sources': '', 'tags': ''}
        profiler_info = {'category': 'unknown', 'behavior_score': 0, 'sophistication_score': 0, 'risk_level': 'LOW'}
        
        # Lookup TI per src_ip
        if src_ip != 'N/A':
            try:
                from modules.ti_feed_aggregator import check_ip
                ti_results = check_ip(src_ip)
                if ti_results:
                    ti_info['matched'] = True
                    best = max(ti_results, key=lambda x: x.get('confidence', 0))
                    ti_info['score'] = best.get('confidence', 0)
                    ti_info['sources'] = ','.join(sorted(set(r.get('source', '') for r in ti_results)))
                    tags = set()
                    for r in ti_results:
                        tags_str = r.get('tags', '[]')
                        if isinstance(tags_str, str):
                            import json as _json
                            try:
                                tags.update(_json.loads(tags_str))
                            except:
                                pass
                    ti_info['tags'] = ','.join(sorted(tags))
            except Exception:
                pass
        
        # Profiler per src_ip
        if src_ip != 'N/A':
            try:
                from modules.attacker_profiler import get_attacker_profiler
                profiler = get_attacker_profiler()
                profile = profiler.profile_attacker(src_ip)
                profiler_info = {
                    'category': profile.get('category', 'unknown'),
                    'behavior_score': profile.get('behavior_score', 0),
                    'sophistication_score': profile.get('sophistication_score', 0),
                    'risk_level': profile.get('risk_level', 'LOW')
                }
            except Exception:
                pass
        
        return {
            'severity': self._severity_to_string(alert.get('severity', 4)),
            'source_ip': src_ip,
            'destination': f"{dst_ip}:{event.get('dest_port', 0)}",
            'details': alert.get('signature', 'Unknown alert'),
            'hypothesis': f"Custom query match: {filters.get('signature', 'N/A')}",
            'timestamp': event.get('timestamp', datetime.now().isoformat()),
            'category': alert.get('category', 'Unknown'),
            'gid': alert.get('gid', 0),
            'sid': alert.get('signature_id', 0),
            'protocol': event.get('proto', 'N/A'),
            # FASE 25 Step 3: Enrichment fields
            'ti_matched': ti_info['matched'],
            'ti_score': ti_info['score'],
            'ti_sources': ti_info['sources'],
            'ti_tags': ti_info['tags'],
            'attacker_category': profiler_info['category'],
            'behavior_score': profiler_info['behavior_score'],
            'sophistication_score': profiler_info['sophistication_score'],
            'risk_level': profiler_info['risk_level']
        }

    def _severity_to_string(self, severity: int) -> str:
        """Converte severity numerica Suricata in stringa"""
        sev_map = {1: 'CRITICAL', 2: 'HIGH', 3: 'MEDIUM', 4: 'LOW'}
        return sev_map.get(severity, 'LOW')

    def save_query(self, name: str, query: str, description: str = "") -> Dict[str, Any]:
        """Salva una query preferita nel DB"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Crea tabella se non esiste
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS saved_hunt_queries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                query TEXT NOT NULL,
                description TEXT,
                created_at TEXT,
                last_used TEXT,
                use_count INTEGER DEFAULT 0
            )
        """)

        now = datetime.now().isoformat()
        
        try:
            cursor.execute("""
                INSERT INTO saved_hunt_queries (name, query, description, created_at, last_used, use_count)
                VALUES (?, ?, ?, ?, ?, 1)
                ON CONFLICT(name) DO UPDATE SET
                    query=excluded.query,
                    description=excluded.description,
                    last_used=excluded.last_used,
                    use_count=use_count+1
            """, (name, query, description, now, now))
            
            conn.commit()
            conn.close()
            
            return {'status': 'saved', 'name': name, 'query': query}
        except Exception as e:
            conn.close()
            return {'status': 'error', 'error': str(e)}

    def get_saved_queries(self) -> List[Dict]:
        """Ritorna tutte le query salvate"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Verifica se tabella esiste
        cursor.execute("""
            SELECT name FROM sqlite_master WHERE type='table' AND name='saved_hunt_queries'
        """)
        
        if not cursor.fetchone():
            conn.close()
            return []

        cursor.execute("""
            SELECT id, name, query, description, created_at, last_used, use_count
            FROM saved_hunt_queries
            ORDER BY use_count DESC, last_used DESC
        """)

        queries = []
        for row in cursor.fetchall():
            queries.append({
                'id': row[0],
                'name': row[1],
                'query': row[2],
                'description': row[3],
                'created_at': row[4],
                'last_used': row[5],
                'use_count': row[6]
            })

        conn.close()
        return queries

    def delete_query(self, query_id: int) -> Dict[str, Any]:
        """Elimina una query salvata"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            cursor.execute("DELETE FROM saved_hunt_queries WHERE id = ?", (query_id,))
            conn.commit()
            deleted = cursor.rowcount
            conn.close()
            
            return {'status': 'deleted', 'id': query_id, 'rows': deleted}
        except Exception as e:
            conn.close()
            return {'status': 'error', 'error': str(e)}


# Singleton
_query_engine = None

def get_hunt_query_engine():
    """Ritorna istanza singleton del query engine"""
    global _query_engine
    if _query_engine is None:
        _query_engine = HuntQueryEngine()
    return _query_engine


if __name__ == "__main__":
    # Test CLI
    engine = get_hunt_query_engine()

    print("🔍 Hunt Query Engine - Test")
    print("=" * 60)

    # Test parsing
    test_queries = [
        "ip:192.168.1.* AND severity:CRITICAL",
        "signature:\"ET SCAN\" AND last:24h",
        "port:22,443,8080 AND proto:TCP",
        "country:RU AND mitre:T1078",
        "dst:10.0.0.0/24 AND last:7d"
    ]

    for query in test_queries:
        print(f"\n📝 Query: {query}")
        filters = engine.parse_query(query)
        print(f"   Filters: {filters}")

    # Test esecuzione (se log esiste)
    print("\n" + "=" * 60)
    print("🚀 Test esecuzione query:")
    result = engine.execute_query("severity:HIGH AND last:24h", limit=5)
    print(f"   Findings: {len(result['findings'])}")
    print(f"   Events analyzed: {result['stats']['total_events_analyzed']}")

    if result['findings']:
        for f in result['findings'][:2]:
            print(f"   • {f['source_ip']} → {f['destination']}: {f['details'][:50]}...")

"""
Timeline Engine - Aggregazione multi-sorgente per heatmap temporale
Integra dati da:
- Elasticsearch (Suricata alerts) - sorgente principale
- Canary hits (SQLite)
- Honey ports hits (SQLite)
- Tabella bans (SQLite)
"""

import sqlite3
from datetime import datetime, timedelta
from typing import Dict, List
from collections import defaultdict
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

class TimelineEngine:
    def __init__(self):
        self.db_path = Path('/opt/nanobot/data/nanobot_soc.db')
        self.es_host = "https://localhost:9200"
        
    def get_heatmap_data(self, days: int = 90, source: str = 'all') -> Dict:
        """Genera dati per heatmap stile GitHub"""
        heatmap = defaultdict(lambda: {
            "count": 0,
            "severity": {"critical": 0, "high": 0, "medium": 0, "low": 0}
        })
        
        end_date = datetime.now()
        start_date = end_date - timedelta(days=days)
        
        # 1. Elasticsearch alerts (sorgente principale!)
        if source in ['all', 'elasticsearch']:
            es_hits = self._get_elasticsearch_hits(start_date, end_date)
            for hit in es_hits:
                date_str = hit['date']
                severity_data = hit.get('severity', {})
                if isinstance(severity_data, dict):
                    count = sum(severity_data.values())
                    heatmap[date_str]['count'] += count
                    for sev_key, sev_count in severity_data.items():
                        if sev_key in heatmap[date_str]['severity']:
                            heatmap[date_str]['severity'][sev_key] += sev_count
        
        # 2. Canary hits
        if source in ['all', 'canary']:
            canary_hits = self._get_canary_hits(start_date, end_date)
            for hit in canary_hits:
                heatmap[hit['date']]['count'] += 1
                heatmap[hit['date']]['severity']['high'] += 1
        
        # 3. Honey ports
        if source in ['all', 'honey']:
            honey_hits = self._get_honey_hits(start_date, end_date)
            for hit in honey_hits:
                heatmap[hit['date']]['count'] += 1
                heatmap[hit['date']]['severity']['medium'] += 1
        
        # Costruisci risultato
        data = []
        max_count = 0
        total = 0
        
        for i in range(days):
            date = (start_date + timedelta(days=i)).strftime('%Y-%m-%d')
            entry = heatmap.get(date, {
                "count": 0,
                "severity": {"critical": 0, "high": 0, "medium": 0, "low": 0}
            })
            data.append({
                "date": date,
                "count": entry['count'],
                "severity": entry['severity']
            })
            max_count = max(max_count, entry['count'])
            total += entry['count']
        
        return {
            "data": data,
            "max_count": max_count,
            "total_hits": total,
            "days": days,
            "start_date": start_date.strftime('%Y-%m-%d'),
            "end_date": end_date.strftime('%Y-%m-%d')
        }
    
    def _get_elasticsearch_hits(self, start_date: datetime, end_date: datetime) -> List[Dict]:
        """Query Elasticsearch per Suricata alerts"""
        hits = []
        try:
            from modules.secret_loader import get_elastic_pass
            import httpx
            
            es_pass = get_elastic_pass()
            if not es_pass:
                logger.warning("Password ES non disponibile")
                return hits
            
            query = {
                "size": 0,
                "query": {
                    "bool": {
                        "must": [{
                            "range": {
                                "@timestamp": {
                                    "gte": start_date.isoformat(),
                                    "lte": end_date.isoformat()
                                }
                            }
                        }]
                    }
                },
                "aggs": {
                    "by_day": {
                        "date_histogram": {
                            "field": "@timestamp",
                            "calendar_interval": "day",
                            "format": "yyyy-MM-dd"
                        },
                        "aggs": {
                            "severity": {
                                "terms": {
                                    "field": "alert.severity",
                                    "size": 10
                                }
                            }
                        }
                    }
                }
            }
            
            with httpx.Client(verify=False, timeout=15.0) as client:
                response = client.post(
                    f"{self.es_host}/.ds-logs-suricata.eve-*/_search",
                    json=query,
                    auth=("elastic", es_pass)
                )
                
                if response.status_code == 200:
                    result = response.json()
                    buckets = result.get('aggregations', {}).get('by_day', {}).get('buckets', [])
                    
                    for bucket in buckets:
                        date_str = bucket['key_as_string']
                        severity_buckets = bucket.get('severity', {}).get('buckets', [])
                        
                        severity_map = {"critical": 0, "high": 0, "medium": 0, "low": 0}
                        for sev in severity_buckets:
                            sev_key = str(sev['key']).lower()
                            # Normalizza nomi Suricata
                            if sev_key in ['1', 'critical']:
                                severity_map['critical'] = sev['doc_count']
                            elif sev_key in ['2', 'high', 'major']:
                                severity_map['high'] = sev['doc_count']
                            elif sev_key in ['3', 'medium']:
                                severity_map['medium'] = sev['doc_count']
                            elif sev_key in ['4', 'low', 'info']:
                                severity_map['low'] = sev['doc_count']
                        
                        hits.append({
                            "date": date_str,
                            "severity": severity_map
                        })
                    logger.info(f"ES: trovati {len(buckets)} giorni con eventi")
                else:
                    logger.error(f"ES errore {response.status_code}")
        
        except Exception as e:
            logger.error(f"Errore query ES: {e}")
        
        return hits
    
    def _get_canary_hits(self, start_date: datetime, end_date: datetime) -> List[Dict]:
        """Recupera canary hits da SQLite"""
        hits = []
        try:
            if not self.db_path.exists():
                return hits
            
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='canary_hits'")
            if not cursor.fetchone():
                conn.close()
                return hits
            
            cursor.execute("""
                SELECT timestamp FROM canary_hits
                WHERE timestamp >= ? AND timestamp <= ?
            """, (start_date.isoformat(), end_date.isoformat()))
            
            for row in cursor.fetchall():
                try:
                    timestamp = datetime.fromisoformat(row[0].replace('Z', '+00:00'))
                    hits.append({"date": timestamp.strftime('%Y-%m-%d')})
                except:
                    continue
            
            conn.close()
        except Exception as e:
            logger.error(f"Errore canary_hits: {e}")
        
        return hits
    
    def _get_honey_hits(self, start_date: datetime, end_date: datetime) -> List[Dict]:
        """Recupera honey ports hits"""
        hits = []
        try:
            if not self.db_path.exists():
                return hits
            
            conn = sqlite3.connect(str(self.db_path))
            cursor = conn.cursor()
            
            try:
                cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='honey_hits'")
                if cursor.fetchone():
                    cursor.execute("""
                        SELECT timestamp FROM honey_hits
                        WHERE timestamp >= ? AND timestamp <= ?
                    """, (start_date.isoformat(), end_date.isoformat()))
                    
                    for row in cursor.fetchall():
                        try:
                            timestamp = datetime.fromisoformat(row[0].replace('Z', '+00:00'))
                            hits.append({"date": timestamp.strftime('%Y-%m-%d')})
                        except:
                            continue
            except:
                pass
            
            conn.close()
        except Exception as e:
            logger.error(f"Errore honey_hits: {e}")
        
        return hits
    
    def get_stats(self, days: int = 30) -> Dict:
        """Statistiche generali"""
        heatmap = self.get_heatmap_data(days=days)
        
        total_hits = heatmap['total_hits']
        avg_per_day = total_hits / days if days > 0 else 0
        
        # Giorno con più hit (solo se count > 0)
        max_day = None
        for entry in heatmap['data']:
            if entry['count'] > 0:
                if max_day is None or entry['count'] > max_day['count']:
                    max_day = entry
        
        hourly = self._get_hourly_pattern(days)
        weekly = self._get_weekly_pattern(days)
        
        return {
            "total_hits": total_hits,
            "avg_per_day": round(avg_per_day, 1),
            "max_day": max_day,
            "days_analyzed": days,
            "start_date": heatmap['start_date'],
            "end_date": heatmap['end_date'],
            "hourly_pattern": hourly,
            "weekly_pattern": weekly
        }
    
    def _get_hourly_pattern(self, days: int) -> List[Dict]:
        """Pattern hit per ora (0-23)"""
        hourly = defaultdict(int)
        
        try:
            from modules.secret_loader import get_elastic_pass
            import httpx
            
            es_pass = get_elastic_pass()
            if es_pass:
                start_date = datetime.now() - timedelta(days=days)
                
                query = {
                    "size": 0,
                    "query": {
                        "range": {
                            "@timestamp": {
                                "gte": start_date.isoformat(),
                                "lte": datetime.now().isoformat()
                            }
                        }
                    },
                    "aggs": {
                        "by_hour": {
                            "terms": {
                                "script": {
                                    "source": "doc['@timestamp'].value.getHour()",
                                    "lang": "painless"
                                },
                                "size": 24
                            }
                        }
                    }
                }
                
                with httpx.Client(verify=False, timeout=15.0) as client:
                    response = client.post(
                        f"{self.es_host}/.ds-logs-suricata.eve-*/_search",
                        json=query,
                        auth=("elastic", es_pass)
                    )
                    
                    if response.status_code == 200:
                        buckets = response.json().get('aggregations', {}).get('by_hour', {}).get('buckets', [])
                        for bucket in buckets:
                            hour = int(bucket['key'])
                            hourly[hour] = bucket['doc_count']
        except Exception as e:
            logger.error(f"Errore hourly pattern ES: {e}")
        
        # Fallback se ES fallisce: usa canary_hits
        if not hourly:
            try:
                if self.db_path.exists():
                    conn = sqlite3.connect(str(self.db_path))
                    cursor = conn.cursor()
                    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='canary_hits'")
                    if cursor.fetchone():
                        start_date = datetime.now() - timedelta(days=days)
                        cursor.execute("SELECT timestamp FROM canary_hits WHERE timestamp >= ?", (start_date.isoformat(),))
                        for row in cursor.fetchall():
                            try:
                                ts = datetime.fromisoformat(row[0].replace('Z', '+00:00'))
                                hourly[ts.hour] += 1
                            except:
                                continue
                    conn.close()
            except Exception as e:
                logger.error(f"Errore hourly canary: {e}")
        
        return [{"hour": h, "count": hourly[h]} for h in range(24)]
    
    def _get_weekly_pattern(self, days: int) -> List[Dict]:
        """Pattern hit per giorno della settimana"""
        weekly = defaultdict(int)
        days_names = ['Lun', 'Mar', 'Mer', 'Gio', 'Ven', 'Sab', 'Dom']
        
        try:
            from modules.secret_loader import get_elastic_pass
            import httpx
            
            es_pass = get_elastic_pass()
            if es_pass:
                start_date = datetime.now() - timedelta(days=days)
                
                query = {
                    "size": 0,
                    "query": {
                        "range": {
                            "@timestamp": {
                                "gte": start_date.isoformat(),
                                "lte": datetime.now().isoformat()
                            }
                        }
                    },
                    "aggs": {
                        "by_weekday": {
                            "terms": {
                                "script": {
                                    "source": "doc['@timestamp'].value.getDayOfWeekEnum().getIsoDayOfWeek()",
                                    "lang": "painless"
                                },
                                "size": 7
                            }
                        }
                    }
                }
                
                with httpx.Client(verify=False, timeout=15.0) as client:
                    response = client.post(
                        f"{self.es_host}/.ds-logs-suricata.eve-*/_search",
                        json=query,
                        auth=("elastic", es_pass)
                    )
                    
                    if response.status_code == 200:
                        buckets = response.json().get('aggregations', {}).get('by_weekday', {}).get('buckets', [])
                        for bucket in buckets:
                            weekday = int(bucket['key']) - 1  # 1=Monday → 0=Lun
                            if 0 <= weekday < 7:
                                weekly[weekday] = bucket['doc_count']
        except Exception as e:
            logger.error(f"Errore weekly pattern ES: {e}")
        
        return [{"day": days_names[d], "count": weekly[d], "weekday": d} for d in range(7)]


_timeline_engine = None

def get_timeline_engine() -> TimelineEngine:
    global _timeline_engine
    if _timeline_engine is None:
        _timeline_engine = TimelineEngine()
    return _timeline_engine

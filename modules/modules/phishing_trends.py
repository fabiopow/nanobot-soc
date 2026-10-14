#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
📊 PHISHING TRENDS - Analisi trend temporali (FIXED)
═══════════════════════════════════════════════════════════════
Genera statistiche e trend dalle analisi phishing storiche.
Usa tabella phishing_analyses (quella reale in phishing_history.db).
═══════════════════════════════════════════════════════════════
"""

import sqlite3
import json
import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional
from collections import defaultdict

logger = logging.getLogger("phishing_trends")


class PhishingTrends:
    """Analisi trend phishing"""
    
    def __init__(self, db_path: str = "/opt/nanobot/data/phishing_history.db"):
        self.db_path = Path(db_path)
    
    def get_timeline(self, days: int = 30) -> Dict:
        """Timeline analisi ultimi N giorni"""
        try:
            if not self.db_path.exists():
                return {'dates': [], 'counts': [], 'total': 0}
            
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            
            start_date = (datetime.now() - timedelta(days=days)).strftime('%Y-%m-%d')
            
            c.execute("""
                SELECT DATE(timestamp) as date, COUNT(*) as count
                FROM phishing_analyses
                WHERE DATE(timestamp) >= ?
                GROUP BY DATE(timestamp)
                ORDER BY date
            """, (start_date,))
            
            results = c.fetchall()
            conn.close()
            
            dates = [row[0] for row in results]
            counts = [row[1] for row in results]
            total = sum(counts)
            
            return {
                'dates': dates,
                'counts': counts,
                'total': total,
                'days': days
            }
            
        except Exception as e:
            logger.error(f"[TRENDS] Errore timeline: {e}")
            return {'dates': [], 'counts': [], 'total': 0}
    
    def get_verdict_distribution(self, days: int = 30) -> Dict:
        """Distribuzione verdetti ultimi N giorni"""
        try:
            if not self.db_path.exists():
                return {'PHISHING': 0, 'SUSPICIOUS': 0, 'SAFE': 0}
            
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            
            start_date = (datetime.now() - timedelta(days=days)).strftime('%Y-%m-%d')
            
            c.execute("""
                SELECT verdict, COUNT(*) as count
                FROM phishing_analyses
                WHERE DATE(timestamp) >= ?
                GROUP BY verdict
            """, (start_date,))
            
            results = c.fetchall()
            conn.close()
            
            distribution = {'PHISHING': 0, 'SUSPICIOUS': 0, 'SAFE': 0}
            for verdict, count in results:
                if verdict in distribution:
                    distribution[verdict] = count
            
            return distribution
            
        except Exception as e:
            logger.error(f"[TRENDS] Errore verdict distribution: {e}")
            return {'PHISHING': 0, 'SUSPICIOUS': 0, 'SAFE': 0}
    
    def get_top_brands(self, days: int = 30, limit: int = 10) -> List[Dict]:
        """Top brand impersonati ultimi N giorni"""
        try:
            if not self.db_path.exists():
                return []
            
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            
            start_date = (datetime.now() - timedelta(days=days)).strftime('%Y-%m-%d')
            
            c.execute("""
                SELECT matched_brands
                FROM phishing_analyses
                WHERE DATE(timestamp) >= ?
                  AND matched_brands IS NOT NULL
                  AND matched_brands != ''
            """, (start_date,))
            
            results = c.fetchall()
            conn.close()
            
            # Conta brand
            brand_counts = defaultdict(int)
            
            for row in results:
                try:
                    matched_brands_str = row[0]
                    matched_brands = json.loads(matched_brands_str) if matched_brands_str else []
                    
                    for match in matched_brands:
                        brand = match.get('brand') if isinstance(match, dict) else match
                        if brand:
                            brand_counts[brand] += 1
                except Exception:
                    continue
            
            # Ordina e limita
            top_brands = sorted(
                [{'brand': brand, 'count': count} for brand, count in brand_counts.items()],
                key=lambda x: x['count'],
                reverse=True
            )[:limit]
            
            return top_brands
            
        except Exception as e:
            logger.error(f"[TRENDS] Errore top brands: {e}")
            return []
    
    def get_score_trend(self, days: int = 30) -> Dict:
        """Trend score medi ultimi N giorni"""
        try:
            if not self.db_path.exists():
                return {'dates': [], 'avg_scores': [], 'max_scores': [], 'min_scores': []}
            
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            
            start_date = (datetime.now() - timedelta(days=days)).strftime('%Y-%m-%d')
            
            c.execute("""
                SELECT 
                    DATE(timestamp) as date,
                    AVG(score) as avg_score,
                    MAX(score) as max_score,
                    MIN(score) as min_score
                FROM phishing_analyses
                WHERE DATE(timestamp) >= ?
                GROUP BY DATE(timestamp)
                ORDER BY date
            """, (start_date,))
            
            results = c.fetchall()
            conn.close()
            
            dates = [row[0] for row in results]
            avg_scores = [round(row[1], 1) if row[1] else 0 for row in results]
            max_scores = [row[2] if row[2] else 0 for row in results]
            min_scores = [row[3] if row[3] else 0 for row in results]
            
            return {
                'dates': dates,
                'avg_scores': avg_scores,
                'max_scores': max_scores,
                'min_scores': min_scores
            }
            
        except Exception as e:
            logger.error(f"[TRENDS] Errore score trend: {e}")
            return {'dates': [], 'avg_scores': [], 'max_scores': [], 'min_scores': []}
    
    def get_recent_threats(self, limit: int = 20) -> List[Dict]:
        """Ultime minacce rilevate (score >= 60)"""
        try:
            if not self.db_path.exists():
                return []
            
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            
            c.execute("""
                SELECT id, timestamp, url, email, score, verdict, verdict_it, factors
                FROM phishing_analyses
                WHERE score >= 60
                ORDER BY timestamp DESC
                LIMIT ?
            """, (limit,))
            
            results = []
            for row in c.fetchall():
                r = dict(row)
                # Parse factors se JSON
                if r.get('factors'):
                    try:
                        r['factors_list'] = json.loads(r['factors'])
                    except:
                        r['factors_list'] = []
                results.append(r)
            
            conn.close()
            return results
            
        except Exception as e:
            logger.error(f"[TRENDS] Errore recent threats: {e}")
            return []
    
    def get_summary(self, days: int = 30) -> Dict:
        """Summary completo trend"""
        timeline = self.get_timeline(days)
        verdicts = self.get_verdict_distribution(days)
        top_brands = self.get_top_brands(days)
        score_trend = self.get_score_trend(days)
        
        total = timeline['total']
        
        return {
            'period_days': days,
            'total_analyses': total,
            'verdict_distribution': verdicts,
            'phishing_rate': (verdicts['PHISHING'] / total * 100) if total > 0 else 0,
            'suspicious_rate': (verdicts['SUSPICIOUS'] / total * 100) if total > 0 else 0,
            'safe_rate': (verdicts['SAFE'] / total * 100) if total > 0 else 0,
            'top_brands': top_brands,
            'timeline': timeline,
            'score_trend': score_trend
        }


# Singleton
_trends_instance = None

def get_phishing_trends() -> PhishingTrends:
    global _trends_instance
    if _trends_instance is None:
        _trends_instance = PhishingTrends()
    return _trends_instance

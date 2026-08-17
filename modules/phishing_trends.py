#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
📊 PHISHING TRENDS - Analisi trend temporali
═══════════════════════════════════════════════════════════════
Genera statistiche e trend dalle analisi phishing storiche:
• Analisi per giorno/settimana/mese
• Distribuzione verdetti (PHISHING/SOSPETTO/SICURO)
• Top brand impersonati
• Timeline minacce rilevate
• Trend score medi
═══════════════════════════════════════════════════════════════
"""

import sqlite3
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
        """
        Ritorna timeline analisi ultimi N giorni.
        
        Returns:
            Dict con:
            - dates: lista date
            - counts: lista conteggi per data
            - total: totale analisi
        """
        try:
            if not self.db_path.exists():
                return {'dates': [], 'counts': [], 'total': 0}
            
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            
            # Ultimi N giorni
            start_date = (datetime.now() - timedelta(days=days)).strftime('%Y-%m-%d')
            
            c.execute("""
                SELECT DATE(timestamp) as date, COUNT(*) as count
                FROM phishing_history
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
        """
        Distribuzione verdetti ultimi N giorni.
        
        Returns:
            Dict con conteggi per verdict
        """
        try:
            if not self.db_path.exists():
                return {'PHISHING': 0, 'SUSPICIOUS': 0, 'SAFE': 0}
            
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            
            start_date = (datetime.now() - timedelta(days=days)).strftime('%Y-%m-%d')
            
            c.execute("""
                SELECT verdict, COUNT(*) as count
                FROM phishing_history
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
        """
        Top brand impersonati ultimi N giorni.
        
        Returns:
            Lista di dict con brand e conteggio
        """
        try:
            if not self.db_path.exists():
                return []
            
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            
            start_date = (datetime.now() - timedelta(days=days)).strftime('%Y-%m-%d')
            
            # Estrai brand da brand_check JSON
            c.execute("""
                SELECT brand_check
                FROM phishing_history
                WHERE DATE(timestamp) >= ?
                  AND brand_check IS NOT NULL
                  AND brand_check != ''
            """, (start_date,))
            
            results = c.fetchall()
            conn.close()
            
            # Conta brand
            brand_counts = defaultdict(int)
            
            import json
            for row in results:
                try:
                    brand_check = json.loads(row[0]) if row[0] else {}
                    matched_brands = brand_check.get('matched_brands', [])
                    
                    for match in matched_brands:
                        brand = match.get('brand')
                        if brand:
                            brand_counts[brand] += 1
                except:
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
        """
        Trend score medi ultimi N giorni.
        
        Returns:
            Dict con:
            - dates: lista date
            - avg_scores: lista score medi
            - max_scores: lista score massimi
            - min_scores: lista score minimi
        """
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
                FROM phishing_history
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
        """
        Ultime minacce rilevate (score >= 60).
        
        Returns:
            Lista di analisi recenti con score alto
        """
        try:
            if not self.db_path.exists():
                return []
            
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            
            c.execute("""
                SELECT *
                FROM phishing_history
                WHERE score >= 60
                ORDER BY timestamp DESC
                LIMIT ?
            """, (limit,))
            
            results = [dict(row) for row in c.fetchall()]
            conn.close()
            
            return results
            
        except Exception as e:
            logger.error(f"[TRENDS] Errore recent threats: {e}")
            return []
    
    def get_summary(self, days: int = 30) -> Dict:
        """
        Summary completo trend.
        
        Returns:
            Dict con tutte le statistiche
        """
        timeline = self.get_timeline(days)
        verdicts = self.get_verdict_distribution(days)
        top_brands = self.get_top_brands(days)
        score_trend = self.get_score_trend(days)
        
        return {
            'period_days': days,
            'total_analyses': timeline['total'],
            'verdict_distribution': verdicts,
            'phishing_rate': (verdicts['PHISHING'] / timeline['total'] * 100) if timeline['total'] > 0 else 0,
            'suspicious_rate': (verdicts['SUSPICIOUS'] / timeline['total'] * 100) if timeline['total'] > 0 else 0,
            'safe_rate': (verdicts['SAFE'] / timeline['total'] * 100) if timeline['total'] > 0 else 0,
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

#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
📦 BULK ANALYZER - Analisi batch di URL
═══════════════════════════════════════════════════════════════
Analizza liste di URL da CSV/JSON in batch.
Supporta:
• CSV con colonna 'url' o 'domain'
• JSON array di URL
• Testo con un URL per riga
• Export risultati in CSV/JSON
═══════════════════════════════════════════════════════════════
"""

import csv
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional
from io import StringIO

logger = logging.getLogger("bulk_analyzer")


class BulkAnalyzer:
    """Analisi batch di URL"""
    
    def __init__(self):
        from modules.anti_phishing import get_analyzer
        self.analyzer = get_analyzer()
    
    def analyze_list(self, urls: List[str], include_details: bool = False) -> List[Dict]:
        """
        Analizza lista di URL.
        
        Args:
            urls: Lista di URL da analizzare
            include_details: Se True, include tutti i dettagli (più lento)
        
        Returns:
            Lista di risultati
        """
        results = []
        total = len(urls)
        
        for i, url in enumerate(urls, 1):
            url = url.strip()
            if not url:
                continue
            
            try:
                logger.info(f"[BULK] Analizzando {i}/{total}: {url}")
                
                # Analizza URL
                analysis = self.analyzer.analyze(url=url)
                scoring = analysis.get('scoring', {})
                
                # Risultato base
                result = {
                    'url': url,
                    'score': scoring.get('score', 0),
                    'verdict': scoring.get('verdict', 'UNKNOWN'),
                    'verdict_it': scoring.get('verdict_it', 'SCONOSCIUTO'),
                    'factors': scoring.get('factors', []),
                    'timestamp': datetime.now().isoformat()
                }
                
                # Aggiungi dettagli se richiesto
                if include_details:
                    result['enrichment'] = analysis.get('enrichment', {})
                    result['brand_check'] = analysis.get('brand_check', {})
                    result['url_info'] = analysis.get('url_info', {})
                
                results.append(result)
                
            except Exception as e:
                logger.error(f"[BULK] Errore analisi {url}: {e}")
                results.append({
                    'url': url,
                    'score': 0,
                    'verdict': 'ERROR',
                    'verdict_it': 'ERRORE',
                    'error': str(e),
                    'timestamp': datetime.now().isoformat()
                })
        
        return results
    
    def analyze_csv(self, csv_content: str, url_column: str = 'url') -> List[Dict]:
        """
        Analizza CSV con colonna URL.
        
        Args:
            csv_content: Contenuto CSV come stringa
            url_column: Nome colonna con URL (default: 'url')
        
        Returns:
            Lista di risultati
        """
        urls = []
        
        try:
            # Leggi CSV
            csv_reader = csv.DictReader(StringIO(csv_content))
            
            # Verifica che colonna esista
            if url_column not in csv_reader.fieldnames:
                raise ValueError(f"Colonna '{url_column}' non trovata nel CSV. Colonne disponibili: {csv_reader.fieldnames}")
            
            # Estrai URL
            for row in csv_reader:
                url = row.get(url_column, '').strip()
                if url:
                    urls.append(url)
            
            logger.info(f"[BULK] Estratti {len(urls)} URL dal CSV")
            
            # Analizza
            return self.analyze_list(urls)
            
        except Exception as e:
            logger.error(f"[BULK] Errore parsing CSV: {e}")
            raise
    
    def analyze_json(self, json_content: str) -> List[Dict]:
        """
        Analizza JSON array di URL.
        
        Args:
            json_content: JSON array di URL come stringa
        
        Returns:
            Lista di risultati
        """
        try:
            data = json.loads(json_content)
            
            # Supporta sia array di stringhe che array di oggetti
            if isinstance(data, list):
                urls = []
                for item in data:
                    if isinstance(item, str):
                        urls.append(item)
                    elif isinstance(item, dict) and 'url' in item:
                        urls.append(item['url'])
                    elif isinstance(item, dict) and 'domain' in item:
                        urls.append(item['domain'])
            else:
                raise ValueError("JSON deve essere un array")
            
            logger.info(f"[BULK] Estratti {len(urls)} URL dal JSON")
            
            # Analizza
            return self.analyze_list(urls)
            
        except Exception as e:
            logger.error(f"[BULK] Errore parsing JSON: {e}")
            raise
    
    def analyze_text(self, text_content: str) -> List[Dict]:
        """
        Analizza testo con un URL per riga.
        
        Args:
            text_content: Testo con URL separati da newline
        
        Returns:
            Lista di risultati
        """
        urls = [line.strip() for line in text_content.split('\n') if line.strip()]
        logger.info(f"[BULK] Estratti {len(urls)} URL dal testo")
        return self.analyze_list(urls)
    
    def export_csv(self, results: List[Dict], filepath: str):
        """Esporta risultati in CSV"""
        if not results:
            logger.warning("[BULK] Nessun risultato da esportare")
            return
        
        # Definisci colonne
        fieldnames = ['url', 'score', 'verdict', 'verdict_it', 'factors', 'timestamp']
        
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
            writer.writeheader()
            
            for result in results:
                # Converti factors a stringa
                row = result.copy()
                row['factors'] = '; '.join(result.get('factors', []))
                writer.writerow(row)
        
        logger.info(f"[BULK] Esportati {len(results)} risultati in {filepath}")
    
    def export_json(self, results: List[Dict], filepath: str):
        """Esporta risultati in JSON"""
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        
        logger.info(f"[BULK] Esportati {len(results)} risultati in {filepath}")
    
    def get_summary(self, results: List[Dict]) -> Dict:
        """
        Genera summary dei risultati.
        
        Returns:
            Dict con statistiche
        """
        if not results:
            return {'total': 0}
        
        # Conta verdetti
        verdicts = {}
        for result in results:
            verdict = result.get('verdict', 'UNKNOWN')
            verdicts[verdict] = verdicts.get(verdict, 0) + 1
        
        # Calcola statistiche
        scores = [r.get('score', 0) for r in results]
        
        return {
            'total': len(results),
            'verdicts': verdicts,
            'avg_score': sum(scores) / len(scores) if scores else 0,
            'max_score': max(scores) if scores else 0,
            'min_score': min(scores) if scores else 0,
            'phishing_count': verdicts.get('PHISHING', 0),
            'suspicious_count': verdicts.get('SUSPICIOUS', 0),
            'safe_count': verdicts.get('SAFE', 0),
            'error_count': verdicts.get('ERROR', 0)
        }


# Singleton
_bulk_analyzer_instance = None

def get_bulk_analyzer() -> BulkAnalyzer:
    global _bulk_analyzer_instance
    if _bulk_analyzer_instance is None:
        _bulk_analyzer_instance = BulkAnalyzer()
    return _bulk_analyzer_instance

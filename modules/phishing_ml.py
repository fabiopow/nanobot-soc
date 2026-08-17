#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
🤖 PHISHING ML CLASSIFIER - Classificatore pattern avanzati
═══════════════════════════════════════════════════════════════
Classificatore ML basato su pattern storici:
• GradientBoosting per classificazione binaria (phishing vs safe)
• Features: score, enrichment, brand_check, url_info
• Training automatico su phishing_history.db
• Predizione come fattore aggiuntivo nello scoring
═══════════════════════════════════════════════════════════════
"""

import sqlite3
import json
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import numpy as np

logger = logging.getLogger("phishing_ml")


class PhishingMLClassifier:
    """Classificatore ML per phishing"""
    
    def __init__(self, model_path: str = "/opt/nanobot/data/phishing_ml_model.pkl"):
        self.model_path = Path(model_path)
        self.db_path = Path("/opt/nanobot/data/phishing_history.db")
        self.model = None
        self.feature_names = []
        self.is_trained = False
    
    def extract_features(self, analysis: Dict) -> np.ndarray:
        """
        Estrai features numeriche dall'analisi.
        
        Features:
        1. score: punteggio base
        2. domain_length: lunghezza dominio
        3. domain_age_days: età dominio (0 se non disponibile)
        4. tls_valid: 1 se valido, 0 altrimenti
        5. ti_hits: numero feed TI
        6. brand_impersonation: 1 se detected
        7. num_keywords_suspicious: numero keyword sospette
        8. num_matched_brands: numero brand matched
        9. has_homoglyphs: 1 se omografi trovati
        10. tld_suspicious: 1 se TLD sospetto
        """
        scoring = analysis.get('scoring', {})
        enrichment = analysis.get('enrichment', {})
        brand_check = analysis.get('brand_check', {})
        url_info = analysis.get('url_info', {})
        
        # Feature 1: Score
        score = scoring.get('score', 0)
        
        # Feature 2: Domain length
        domain = url_info.get('domain', '')
        domain_length = len(domain)
        
        # Feature 3: Domain age
        domain_age = enrichment.get('domain_age_days')
        domain_age_days = domain_age if domain_age is not None else 365  # Default 1 anno
        
        # Feature 4: TLS valid
        tls_valid = 1 if enrichment.get('tls_valid') else 0
        
        # Feature 5: TI hits
        ti_hits = enrichment.get('ti_hits', 0)
        
        # Feature 6: Brand impersonation
        brand_impersonation = 1 if brand_check.get('impersonation_detected') else 0
        
        # Feature 7: Keyword sospette
        factors = scoring.get('factors', [])
        num_keywords = sum(1 for f in factors if 'keyword' in f.lower())
        
        # Feature 8: Matched brands
        matched_brands = brand_check.get('matched_brands', [])
        num_matched_brands = len(matched_brands)
        
        # Feature 9: Homoglyphs
        has_homoglyphs = 1 if brand_check.get('homoglyphs_found') else 0
        
        # Feature 10: TLD sospetto
        tld = url_info.get('tld', '')
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.zip', '.mov']
        tld_suspicious = 1 if any(tld.endswith(st) for st in suspicious_tlds) else 0
        
        features = [
            score,
            domain_length,
            domain_age_days,
            tls_valid,
            ti_hits,
            brand_impersonation,
            num_keywords,
            num_matched_brands,
            has_homoglyphs,
            tld_suspicious
        ]
        
        return np.array(features).reshape(1, -1)
    
    def train(self) -> bool:
        """
        Addestra il modello sui dati storici.
        
        Returns:
            True se training completato con successo
        """
        try:
            from sklearn.ensemble import GradientBoostingClassifier
            from sklearn.model_selection import train_test_split
            from sklearn.metrics import accuracy_score
            import joblib
            
            logger.info("[ML] Inizio training su dati storici...")
            
            # Carica dati da DB
            if not self.db_path.exists():
                logger.warning("[ML] Database non trovato")
                return False
            
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            
            c.execute("""
                SELECT full_analysis, verdict
                FROM phishing_analyses
                WHERE verdict IN ('PHISHING', 'SAFE')
                LIMIT 1000
            """)
            
            rows = c.fetchall()
            conn.close()
            
            if len(rows) < 10:
                logger.warning(f"[ML] Dati insufficienti per training ({len(rows)} righe)")
                return False
            
            logger.info(f"[ML] Caricati {len(rows)} samples per training")
            
            # Estrai features e labels
            X = []
            y = []
            
            for row in rows:
                try:
                    analysis = json.loads(row[0]) if row[0] else {}
                    verdict = row[1]
                    
                    features = self.extract_features(analysis)
                    X.append(features[0])
                    y.append(1 if verdict == 'PHISHING' else 0)
                except Exception as e:
                    logger.debug(f"[ML] Errore parsing sample: {e}")
                    continue
            
            if len(X) < 10:
                logger.warning("[ML] Features estratte insufficienti")
                return False
            
            X = np.array(X)
            y = np.array(y)
            
            logger.info(f"[ML] Features shape: {X.shape}, Labels: {np.sum(y)} phishing, {len(y) - np.sum(y)} safe")
            
            # Split train/test
            X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
            
            # Train GradientBoosting
            model = GradientBoostingClassifier(
                n_estimators=100,
                learning_rate=0.1,
                max_depth=3,
                random_state=42
            )
            
            model.fit(X_train, y_train)
            
            # Evaluate
            y_pred = model.predict(X_test)
            accuracy = accuracy_score(y_test, y_pred)
            
            logger.info(f"[ML] Training completato - Accuracy: {accuracy:.3f}")
            
            # Salva modello
            joblib.dump(model, self.model_path)
            self.model = model
            self.is_trained = True
            
            logger.info(f"[ML] Modello salvato in {self.model_path}")
            
            return True
            
        except ImportError as e:
            logger.error(f"[ML] Import error: {e}")
            return False
        except Exception as e:
            logger.error(f"[ML] Training error: {e}", exc_info=True)
            return False
    
    def load_model(self) -> bool:
        """Carica modello da disco"""
        try:
            if not self.model_path.exists():
                return False
            
            import joblib
            self.model = joblib.load(self.model_path)
            self.is_trained = True
            return True
        except Exception as e:
            logger.error(f"[ML] Load model error: {e}")
            return False
    
    def predict(self, analysis: Dict) -> Optional[Dict]:
        """
        Predici probabilità phishing.
        
        Returns:
            Dict con probability, confidence, label o None se modello non disponibile
        """
        if not self.is_trained:
            if not self.load_model():
                return None
        
        try:
            features = self.extract_features(analysis)
            probability = self.model.predict_proba(features)[0]
            
            phishing_prob = probability[1]  # Probabilità classe 1 (phishing)
            confidence = max(probability)
            
            label = 'PHISHING' if phishing_prob > 0.5 else 'SAFE'
            
            return {
                'probability': round(phishing_prob, 3),
                'confidence': round(confidence, 3),
                'label': label
            }
        except Exception as e:
            logger.error(f"[ML] Predict error: {e}")
            return None
    
    def get_feature_importance(self) -> List[Tuple[str, float]]:
        """Ritorna importanza features"""
        if not self.is_trained or not hasattr(self.model, 'feature_importances_'):
            return []
        
        feature_names = [
            'score',
            'domain_length',
            'domain_age_days',
            'tls_valid',
            'ti_hits',
            'brand_impersonation',
            'num_keywords',
            'num_matched_brands',
            'has_homoglyphs',
            'tld_suspicious'
        ]
        
        importances = self.model.feature_importances_
        return sorted(zip(feature_names, importances), key=lambda x: x[1], reverse=True)


# Singleton
_ml_classifier_instance = None

def get_ml_classifier() -> PhishingMLClassifier:
    global _ml_classifier_instance
    if _ml_classifier_instance is None:
        _ml_classifier_instance = PhishingMLClassifier()
        # Prova a caricare modello esistente
        _ml_classifier_instance.load_model()
    return _ml_classifier_instance

import os
import pickle
from joblib import load
import logging
import numpy as np
import sqlite3
import json
from datetime import datetime
from pathlib import Path
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, confusion_matrix

logger = logging.getLogger(__name__)

class PhishingMLClassifier:
    def __init__(self, model_path="data/model_final_v5.pkl"):
        self.model_path = Path(model_path)
        self.model = None
        self.is_trained = False
        self.last_trained_at = None
        self.feature_names = [
            'score', 'domain_length', 'domain_age_days', 'tls_valid',
            'ti_hits', 'brand_impersonation', 'num_keywords',
            'num_matched_brands', 'has_homoglyphs', 'tld_suspicious'
        ]
        self.confusion_matrix = None
        self.accuracy = None
        self.training_samples = 0
        self.class_distribution = {}
        self.training_time_seconds = 0
        self.model_version = "v1.0.0"
        self._load_model()

    def _load_model(self):
        """Carica modello da disco se esiste"""
        if self.model_path.exists():
            try:
                with open(self.model_path, 'rb') as f:
                    data = pickle.load(f)
                    self.model = data['model']
                    self.last_trained_at = data.get('last_trained_at')
                    self.confusion_matrix = data.get('confusion_matrix')
                    self.accuracy = data.get('accuracy')
                    self.training_samples = data.get('training_samples', 0)
                    self.class_distribution = data.get('class_distribution', {})
                    self.training_time_seconds = data.get('training_time_seconds', 0)
                    self.model_version = data.get('model_version', 'v1.0.0')
                    self.is_trained = True
                    logger.info(f"Modello ML caricato (trained: {self.last_trained_at})")
            except Exception as e:
                logger.warning(f"Modello ML non trovato o corrotto: {e}")

    def _save_model(self):
        """Salva modello su disco con metadata"""
        try:
            data = {
                'model': self.model,
                'last_trained_at': self.last_trained_at,
                'confusion_matrix': self.confusion_matrix,
                'accuracy': self.accuracy,
                'training_samples': self.training_samples,
                'class_distribution': self.class_distribution,
                'training_time_seconds': self.training_time_seconds,
                'model_version': self.model_version
            }
            self.model_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.model_path, 'wb') as f:
                pickle.dump(data, f)
            logger.info(f"Modello ML salvato in {self.model_path}")
        except Exception as e:
            logger.error(f"Errore salvataggio modello: {e}")

    def extract_features(self, analysis):
        import numpy as np
        try:
            url_data = analysis.get('input', {}).get('url', '') or ''
            scoring_data = analysis.get('scoring', {})
            score_raw = float(scoring_data.get('score', 0))
            feature_score = score_raw / 100.0
            feats_dict = analysis.get('features', {})
            f_domain_len = float(feats_dict.get('domain_length', len(url_data.split('//')[-1].split('/')[0])))
            f_age_days = float(feats_dict.get('domain_age_days', 0))
            f_tls_valid = float(feats_dict.get('tls_valid', 1 if 'https' in url_data else 0))
            f_ti_hits = float(feats_dict.get('ti_hits', 0))
            f_brand_imp = float(feats_dict.get('brand_impersonation', 0))
            f_keywords = float(feats_dict.get('num_keywords', 0))
            f_matched_brands = float(feats_dict.get('num_matched_brands', 0))
            f_homoglyphs = float(feats_dict.get('has_homoglyphs', 0))
            f_tld_susp = float(feats_dict.get('tld_suspicious', 0))
            features_list = [
                feature_score,
                f_domain_len,
                f_age_days,
                f_tls_valid,
                f_ti_hits,
                f_brand_imp,
                f_keywords,
                f_matched_brands,
                f_homoglyphs,
                f_tld_susp
            ]
            return np.array([features_list])
        except Exception as e:
            logger.error(f"ExtractFeatures Error: {e}")
            return np.zeros((1, 10))

    def train(self, min_samples=10):
        """Addestra modello su dati storici da phishing_history.db"""
        import time
        start_time = time.time()
        
        db_path = Path('/opt/nanobot/data/phishing_history.db')
        
        if not db_path.exists():
            logger.error(f"Database non trovato: {db_path}")
            return False
        
        try:
            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            
            # Carica analisi con full_analysis JSON
            c.execute("SELECT id, full_analysis FROM phishing_analyses WHERE full_analysis IS NOT NULL LIMIT 1000")
            rows = c.fetchall()
            conn.close()
            
            logger.info(f"Caricati {len(rows)} records dal database")
            
            if len(rows) < min_samples:
                logger.warning(f"Dati insufficienti per training ({len(rows)} < {min_samples})")
                return False
            
            X = []
            y = []
            errors = 0
            
            for row in rows:
                try:
                    analysis = json.loads(row['full_analysis'])
                    verdict = analysis.get('scoring', {}).get('verdict', 'UNKNOWN')
                    
                    if verdict in ['PHISHING', 'SAFE']:
                        features = self.extract_features(analysis)
                        X.append(features[0])
                        y.append(1 if verdict == 'PHISHING' else 0)
                except Exception as e:
                    errors += 1
                    if errors <= 5:  # Log solo primi 5 errori
                        logger.debug(f"Errore parsing record {row['id']}: {e}")
                    continue
            
            logger.info(f"Parsing completato: {len(X)} samples validi, {errors} errori")
            
            if len(X) < min_samples:
                logger.warning(f"Samples validi insufficienti ({len(X)} < {min_samples})")
                return False
            
            X = np.array(X)
            y = np.array(y)
            
            logger.info(f"Training su {len(X)} samples ({sum(y)} PHISHING, {len(y)-sum(y)} SAFE)")
            
            X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
            
            self.model = GradientBoostingClassifier(
                n_estimators=100,
                learning_rate=0.1,
                max_depth=3,
                random_state=42
            )
            
            self.model.fit(X_train, y_train)
            
            y_pred = self.model.predict(X_test)
            self.accuracy = accuracy_score(y_test, y_pred)
            self.confusion_matrix = confusion_matrix(y_test, y_pred).tolist()
            
            # Calcola distribuzione classi
            unique, counts = np.unique(y, return_counts=True)
            self.class_distribution = {
                'SAFE': int(counts[0]) if len(counts) > 0 else 0,
                'PHISHING': int(counts[1]) if len(counts) > 1 else 0
            }
            self.training_time_seconds = round(time.time() - start_time, 3)
            
            self.last_trained_at = datetime.now().isoformat()
            self.training_samples = len(X)
            self.is_trained = True
            self._save_model()
            
            logger.info(f"✅ Modello addestrato: accuracy={self.accuracy:.3f}, samples={len(X)}, time={self.training_time_seconds:.2f}s")
            return True
            
        except Exception as e:
            logger.error(f"Errore training: {e}", exc_info=True)
            return False

    def predict(self, analysis):
        """Predici probabilità phishing"""
        if not self.is_trained or self.model is None:
            return None
        
        try:
            features = self.extract_features(analysis)
            prob = self.model.predict_proba(features)[0][1]
            confidence = max(prob, 1 - prob)
            
            return {
                'probability': float(prob),
                'confidence': float(confidence),
                'label': 'PHISHING' if prob > 0.5 else 'SAFE'
            }
        except Exception as e:
            logger.error(f"Errore prediction: {e}")
            return None

    def get_feature_importance(self):
        """Ritorna importanza features"""
        if not self.is_trained or self.model is None:
            return []
        
        importances = self.model.feature_importances_
        return [
            {'feature': name, 'importance': float(imp)}
            for name, imp in sorted(
                zip(self.feature_names, importances),
                key=lambda x: x[1],
                reverse=True
            )
        ]

    def reset(self):
        """Reset modello (elimina file e resetta stato)"""
        try:
            if self.model_path.exists():
                self.model_path.unlink()
                logger.info(f"Modello eliminato: {self.model_path}")
            
            self.model = None
            self.is_trained = False
            self.last_trained_at = None
            self.confusion_matrix = None
            self.accuracy = None
            
            return True
        except Exception as e:
            logger.error(f"Errore reset modello: {e}")
            return False


    def save_version(self, version: str = None):
        """Salva il modello corrente come versione nel database"""
        import sqlite3
        import json
        
        if not self.is_trained:
            return None
        
        if not version:
            version = f"v{len(self.list_versions()) + 1}"
        
        conn = sqlite3.connect('/opt/nanobot/data/phishing_history.db')
        c = conn.cursor()
        
        # Disattiva tutte le versioni precedenti
        c.execute("UPDATE ml_models SET is_active = 0")
        
        # Inserisci nuova versione
        c.execute("""
            INSERT INTO ml_models (version, model_path, trained_at, accuracy, training_samples, 
                                   feature_count, confusion_matrix, is_active)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1)
        """, (
            version,
            str(self.model_path),
            self.last_trained_at,
            self.accuracy,
            self.training_samples,
            len(self.feature_names),
            json.dumps(self.confusion_matrix)
        ))
        
        conn.commit()
        conn.close()
        
        logger.info(f"✅ Modello salvato come versione {version}")
        return version
    
    def list_versions(self):
        """Lista tutte le versioni del modello"""
        import sqlite3
        
        conn = sqlite3.connect('/opt/nanobot/data/phishing_history.db')
        c = conn.cursor()
        
        c.execute("""
            SELECT version, model_path, trained_at, accuracy, training_samples, 
                   feature_count, is_active
            FROM ml_models
            ORDER BY trained_at DESC
        """)
        
        versions = []
        for row in c.fetchall():
            versions.append({
                'version': row[0],
                'model_path': row[1],
                'trained_at': row[2],
                'accuracy': row[3],
                'training_samples': row[4],
                'feature_count': row[5],
                'is_active': bool(row[6])
            })
        
        conn.close()
        return versions
    
    def activate_version(self, version: str):
        """Attiva una versione specifica del modello"""
        import sqlite3
        
        conn = sqlite3.connect('/opt/nanobot/data/phishing_history.db')
        c = conn.cursor()
        
        # Trova versione
        c.execute("SELECT model_path FROM ml_models WHERE version = ?", (version,))
        row = c.fetchone()
        
        if not row:
            conn.close()
            return False
        
        # Disattiva tutte
        c.execute("UPDATE ml_models SET is_active = 0")
        
        # Attiva questa
        c.execute("UPDATE ml_models SET is_active = 1 WHERE version = ?", (version,))
        
        conn.commit()
        conn.close()
        
        # Ricarica modello
        self._load_model()
        
        logger.info(f"✅ Versione {version} attivata")
        return True
    
    def delete_version(self, version: str):
        """Elimina una versione del modello"""
        import sqlite3
        
        conn = sqlite3.connect('/opt/nanobot/data/phishing_history.db')
        c = conn.cursor()
        
        c.execute("DELETE FROM ml_models WHERE version = ?", (version,))
        conn.commit()
        conn.close()
        
        logger.info(f"✅ Versione {version} eliminata")
        return True

_ml_classifier = None

def get_ml_classifier():
    global _ml_classifier
    if _ml_classifier is None:
        _ml_classifier = PhishingMLClassifier()
    return _ml_classifier

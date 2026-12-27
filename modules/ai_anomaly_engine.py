import pickle
import numpy as np
import os

class AnomalyDetector:
    def __init__(self):
        self.anomaly_model = None
        # Prova prima il v2 (feature reali), poi fallback a v1
        paths = [
            "/opt/nanobot/data/anomaly_baseline_v2_real.pkl",
            "/opt/nanobot/data/anomaly_baseline_v1.pkl"
        ]
        
        for model_path in paths:
            if os.path.exists(model_path):
                try:
                    with open(model_path, 'rb') as f:
                        loaded_obj = pickle.load(f)
                        # Gestione retrocompatibile: se è un dict con 'model' e 'metadata', estrai entrambi
                        if isinstance(loaded_obj, dict):
                            self.anomaly_model = loaded_obj.get('model')
                            self.metadata = loaded_obj.get('metadata', {})
                        else:
                            # Se è direttamente l'estimator sklearn
                            self.anomaly_model = loaded_obj
                            self.metadata = {}
                    print(f"✅ Anomaly Model loaded: {os.path.basename(model_path)}")
                    break
                except Exception as e:
                    print(f"⚠️ Error loading {model_path}: {e}")

    def check_anomaly(self, metrics):
        if not self.anomaly_model:
            return False, 0.0
        try:
            # Rileva automaticamente le feature in base al modello caricato
            # Se è v2, usa le feature reali. Se è v1, usa quelle generiche.
            if hasattr(self.anomaly_model, 'feature_names_in_'):
                features = [float(metrics.get(f, 0)) for f in self.anomaly_model.feature_names_in_]
            else:
                # Fallback manuale per modelli vecchi
                features = [
                    float(metrics.get('events', metrics.get('connections_per_min', 0))),
                    float(metrics.get('uniquesrc', 0)),
                    float(metrics.get('uniquedst', 0)),
                    float(metrics.get('uniqueports', 0)),
                    float(metrics.get('highsev', 0))
                ]
            
            X = np.array([features])
            pred = self.anomaly_model.predict(X)[0]
            score = self.anomaly_model.decision_function(X)[0]
            return (pred == -1), score
        except Exception as e:
            return False, 0.0

_detector_instance = None
def get_anomaly_detector():
    global _detector_instance
    if _detector_instance is None:
        _detector_instance = AnomalyDetector()
    return _detector_instance

# Init globale
get_anomaly_detector()


# --- compat wrappers ---
def build_baseline(*args, **kwargs):
    det = get_anomaly_detector()
    for fn_name in ("build_baseline", "fit_baseline", "train_baseline"):
        fn = getattr(det, fn_name, None)
        if callable(fn):
            return fn(*args, **kwargs)
    return {"status": "skipped", "reason": "no baseline method on AnomalyDetector"}

from datetime import datetime, timezone

def compute_anomaly_score(*args, **kwargs):
    det = get_anomaly_detector()
    for fn_name in ("compute_anomaly_score", "score", "detect", "analyze"):
        fn = getattr(det, fn_name, None)
        if callable(fn):
            return fn(*args, **kwargs)
    return {
        "score": 0.0,
        "level": "normal",
        "components": {},
        "current_features": {},
        "computed_at": datetime.now(timezone.utc).isoformat(),
    }

def get_anomaly_level(score=0.0, *args, **kwargs):
    det = get_anomaly_detector()
    fn = getattr(det, "get_anomaly_level", None)
    if callable(fn):
        return fn(score, *args, **kwargs)
    if isinstance(score, dict):
        score = score.get("score", 0.0)
    try:
        val = float(score)
    except (TypeError, ValueError):
        return "normal"
    if val >= 0.8:
        return "critical"
    if val >= 0.5:
        return "high"
    if val >= 0.25:
        return "medium"
    return "normal"

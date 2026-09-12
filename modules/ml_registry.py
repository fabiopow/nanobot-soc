"""
ML Model Registry - FASE 41
Versioning, drift detection, A/B testing framework
"""
import json
import hashlib
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional
import logging

logger = logging.getLogger(__name__)

REGISTRY_PATH = Path('/opt/nanobot/data/ml_model_registry.json')
MODELS_DIR = Path('/opt/nanobot/data/ml_models')


def _ensure_registry():
    """Assicura che registry e directory esistano."""
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    if not REGISTRY_PATH.exists():
        REGISTRY_PATH.write_text(json.dumps({
            "version": "1.0",
            "created_at": datetime.now().isoformat(),
            "models": {}
        }, indent=2))


def _load_registry() -> Dict:
    """Carica registry."""
    _ensure_registry()
    return json.loads(REGISTRY_PATH.read_text())


def _save_registry(registry: Dict):
    """Salva registry."""
    REGISTRY_PATH.write_text(json.dumps(registry, indent=2))


def register_model(
    name: str,
    version: str,
    model_type: str,
    description: str = "",
    metrics: Dict = None,
    features: List[str] = None,
    model_path: str = None
) -> Dict:
    """
    Registra un nuovo modello nel registry.
    
    Args:
        name: Nome modello (es. 'phishing_classifier')
        version: Versione (es. 'v1.2.0')
        model_type: Tipo (es. 'RandomForest', 'LogisticRegression')
        description: Descrizione
        metrics: Metriche di valutazione
        features: Lista feature utilizzate
        model_path: Path al file modello (.pkl)
    
    Returns:
        Dict con metadata modello registrato
    """
    try:
        registry = _load_registry()
        
        model_id = f"{name}_{version}"
        
        # Calcola hash del modello se esiste
        model_hash = None
        if model_path and Path(model_path).exists():
            with open(model_path, 'rb') as f:
                model_hash = hashlib.md5(f.read()).hexdigest()
        
        model_entry = {
            "model_id": model_id,
            "name": name,
            "version": version,
            "type": model_type,
            "description": description,
            "registered_at": datetime.now().isoformat(),
            "status": "registered",  # registered, active, deprecated, archived
            "metrics": metrics or {},
            "features": features or [],
            "model_path": model_path,
            "model_hash": model_hash,
            "performance_history": [],
            "drift_status": {
                "last_checked": None,
                "drift_detected": False,
                "psi_score": None
            }
        }
        
        registry["models"][model_id] = model_entry
        _save_registry(registry)
        
        logger.info(f"[ML_REGISTRY] Registered model: {model_id}")
        
        return {"success": True, "model": model_entry}
        
    except Exception as e:
        logger.error(f"Error registering model: {e}")
        return {"success": False, "error": str(e)}


def list_models(status: str = None) -> List[Dict]:
    """Lista tutti i modelli registrati."""
    try:
        registry = _load_registry()
        models = list(registry["models"].values())
        
        if status:
            models = [m for m in models if m.get("status") == status]
        
        return models
        
    except Exception as e:
        logger.error(f"Error listing models: {e}")
        return []


def get_model(model_id: str) -> Optional[Dict]:
    """Ritorna modello specifico."""
    try:
        registry = _load_registry()
        return registry["models"].get(model_id)
    except:
        return None


def update_model_status(model_id: str, status: str) -> bool:
    """Aggiorna status modello (active, deprecated, archived)."""
    try:
        registry = _load_registry()
        
        if model_id in registry["models"]:
            registry["models"][model_id]["status"] = status
            registry["models"][model_id]["status_updated_at"] = datetime.now().isoformat()
            _save_registry(registry)
            return True
        
        return False
        
    except Exception as e:
        logger.error(f"Error updating model status: {e}")
        return False


def log_model_performance(model_id: str, metrics: Dict) -> bool:
    """Logga performance modello nel tempo."""
    try:
        registry = _load_registry()
        
        if model_id in registry["models"]:
            registry["models"][model_id]["performance_history"].append({
                "timestamp": datetime.now().isoformat(),
                "metrics": metrics
            })
            
            # Mantieni solo ultimi 1000 entries
            if len(registry["models"][model_id]["performance_history"]) > 1000:
                registry["models"][model_id]["performance_history"] = \
                    registry["models"][model_id]["performance_history"][-1000:]
            
            _save_registry(registry)
            return True
        
        return False
        
    except Exception as e:
        logger.error(f"Error logging performance: {e}")
        return False


def calculate_psi(expected: List[float], actual: List[float], bins: int = 10) -> float:
    """
    Calcola Population Stability Index (PSI) per drift detection.
    
    PSI < 0.1: No significant drift
    0.1 <= PSI < 0.25: Moderate drift
    PSI >= 0.25: Significant drift
    """
    try:
        import numpy as np
        
        if len(expected) == 0 or len(actual) == 0:
            return 0.0
        
        # Crea bins basati su expected
        _, bin_edges = np.histogram(expected, bins=bins)
        
        # Calcola distribuzioni
        expected_counts, _ = np.histogram(expected, bins=bin_edges)
        actual_counts, _ = np.histogram(actual, bins=bin_edges)
        
        # Normalizza
        expected_pct = expected_counts / len(expected)
        actual_pct = actual_counts / len(actual)
        
        # Evita divisione per zero
        expected_pct = np.where(expected_pct == 0, 0.0001, expected_pct)
        actual_pct = np.where(actual_pct == 0, 0.0001, actual_pct)
        
        # PSI formula
        psi = np.sum((actual_pct - expected_pct) * np.log(actual_pct / expected_pct))
        
        return float(psi)
        
    except Exception as e:
        logger.error(f"Error calculating PSI: {e}")
        return 0.0


def detect_drift(
    model_id: str,
    expected_distribution: List[float],
    actual_distribution: List[float],
    threshold: float = 0.25
) -> Dict:
    """
    Rileva drift in un modello usando PSI.
    
    Args:
        model_id: ID modello
        expected_distribution: Distribuzione attesa (training)
        actual_distribution: Distribuzione attuale (production)
        threshold: Soglia PSI per drift (default 0.25)
    
    Returns:
        Dict con risultato drift detection
    """
    try:
        psi = calculate_psi(expected_distribution, actual_distribution)
        
        drift_detected = psi >= threshold
        
        drift_level = 'none' if psi < 0.1 else \
                      'moderate' if psi < 0.25 else \
                      'significant'
        
        # Aggiorna registry
        registry = _load_registry()
        if model_id in registry["models"]:
            registry["models"][model_id]["drift_status"] = {
                "last_checked": datetime.now().isoformat(),
                "drift_detected": drift_detected,
                "psi_score": round(psi, 4),
                "drift_level": drift_level,
                "threshold": threshold
            }
            _save_registry(registry)
        
        return {
            "success": True,
            "model_id": model_id,
            "psi_score": round(psi, 4),
            "drift_detected": drift_detected,
            "drift_level": drift_level,
            "threshold": threshold,
            "recommendation": _get_drift_recommendation(drift_level)
        }
        
    except Exception as e:
        logger.error(f"Error detecting drift: {e}")
        return {"success": False, "error": str(e)}


def _get_drift_recommendation(drift_level: str) -> str:
    """Ritorna raccomandazione basata su drift level."""
    recommendations = {
        'none': "Model performing within expected parameters. No action needed.",
        'moderate': "Monitor closely. Consider retraining if drift persists.",
        'significant': "Retrain model immediately. Current performance may be degraded."
    }
    return recommendations.get(drift_level, "Unknown")


def compare_models(model_id_1: str, model_id_2: str) -> Dict:
    """
    Confronta due modelli (A/B testing).
    
    Returns:
        Dict con confronto metriche
    """
    try:
        model_1 = get_model(model_id_1)
        model_2 = get_model(model_id_2)
        
        if not model_1 or not model_2:
            return {"success": False, "error": "One or both models not found"}
        
        # Confronta metriche
        comparison = {
            "model_1": {
                "id": model_id_1,
                "metrics": model_1.get("metrics", {}),
                "status": model_1.get("status"),
                "registered_at": model_1.get("registered_at")
            },
            "model_2": {
                "id": model_id_2,
                "metrics": model_2.get("metrics", {}),
                "status": model_2.get("status"),
                "registered_at": model_2.get("registered_at")
            },
            "metric_differences": {}
        }
        
        # Calcola differenze per metriche comuni
        metrics_1 = model_1.get("metrics", {})
        metrics_2 = model_2.get("metrics", {})
        
        for key in set(metrics_1.keys()) & set(metrics_2.keys()):
            if isinstance(metrics_1[key], (int, float)) and isinstance(metrics_2[key], (int, float)):
                comparison["metric_differences"][key] = {
                    "model_1": metrics_1[key],
                    "model_2": metrics_2[key],
                    "difference": round(metrics_2[key] - metrics_1[key], 4),
                    "better_model": model_id_1 if metrics_1[key] > metrics_2[key] else model_id_2
                }
        
        return {"success": True, "comparison": comparison}
        
    except Exception as e:
        logger.error(f"Error comparing models: {e}")
        return {"success": False, "error": str(e)}


def get_registry_stats() -> Dict:
    """Statistiche registry."""
    try:
        registry = _load_registry()
        models = registry["models"]
        
        status_counts = {}
        for model in models.values():
            status = model.get("status", "unknown")
            status_counts[status] = status_counts.get(status, 0) + 1
        
        drift_count = sum(
            1 for m in models.values()
            if m.get("drift_status", {}).get("drift_detected", False)
        )
        
        return {
            "total_models": len(models),
            "by_status": status_counts,
            "models_with_drift": drift_count,
            "registry_created": registry.get("created_at"),
            "last_updated": datetime.now().isoformat()
        }
        
    except Exception as e:
        return {"error": str(e)}


if __name__ == '__main__':
    # Test
    print("🧪 Test ML Registry...")
    
    # Registra modello test
    result = register_model(
        name="test_model",
        version="v1.0.0",
        model_type="RandomForest",
        description="Test model for registry",
        metrics={"accuracy": 0.85, "precision": 0.82, "recall": 0.79},
        features=["feature_1", "feature_2", "feature_3"]
    )
    
    print(f"Register: {result.get('success')}")
    
    # Lista modelli
    models = list_models()
    print(f"Total models: {len(models)}")
    
    # Test PSI
    import random
    expected = [random.gauss(50, 10) for _ in range(1000)]
    actual = [random.gauss(55, 12) for _ in range(1000)]  # Shifted distribution
    
    psi = calculate_psi(expected, actual)
    print(f"PSI score: {psi:.4f}")
    
    # Drift detection
    drift = detect_drift("test_model_v1.0.0", expected, actual)
    print(f"Drift detected: {drift.get('drift_detected')} ({drift.get('drift_level')})")
    
    # Stats
    stats = get_registry_stats()
    print(f"Registry stats: {stats}")

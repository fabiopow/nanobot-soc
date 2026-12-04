"""
Adaptive Learning Engine - Fase 5.1
Registra e consulta i feedback dagli operatori per adattare il risk scoring
"""
import sqlite3
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional

DB_PATH = "/opt/nanobot/data/nanobot_soc.db"

def record_false_positive(
    ip: str,
    reason: str = "",
    vectors: str = "",
    severity: str = "",
    actor_name: str = "",
    campaign_id: str = "",
    cancelled_by: str = "operator",
    weight_reduction: float = 0.3,
    decay_days: int = 30
) -> bool:
    """
    Registra un falso positivo nel database.
    Quando il sistema calcola il rischio futuro per IP/ASN/vettori simili,
    ridurrà il peso di quel pattern.
    
    Args:
        ip: IP annullato
        reason: Motivo originale del ban
        vectors: Vettori coinvolti (JSON string)
        severity: Severità originale
        actor_name: Attore correlato
        campaign_id: Campagna correlata
        cancelled_by: Chi ha annullato (operatore Telegram)
        weight_reduction: Quanto ridurre il peso (0.0-1.0)
        decay_days: Dopo quanti giorni il feedback perde efficacia
    
    Returns:
        True se registrato con successo
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT INTO feedback_learnings 
            (ip, reason, vectors, severity, actor_name, campaign_id, 
             cancelled_by, weight_reduction, decay_days, active)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
        """, (ip, reason, vectors, severity, actor_name, campaign_id,
              cancelled_by, weight_reduction, decay_days))
        
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"[ADAPTIVE_LEARNING] Errore registrazione feedback: {e}")
        return False

def get_feedback_for_ip(ip: str) -> List[Dict]:
    """
    Recupera i feedback attivi per un IP specifico.
    Considera il decay temporale (feedback vecchi hanno meno peso).
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT ip, reason, vectors, severity, cancelled_at, 
                   weight_reduction, decay_days
            FROM feedback_learnings
            WHERE ip = ? AND active = 1
            ORDER BY cancelled_at DESC
        """, (ip,))
        
        results = []
        now = datetime.now()
        
        for row in cursor.fetchall():
            cancelled_at = datetime.fromisoformat(row[4])
            decay_days = row[6]
            days_elapsed = (now - cancelled_at).days
            
            # Calcola il peso effettivo (decade col tempo)
            if days_elapsed >= decay_days:
                effective_weight = 0.0
            else:
                decay_factor = 1 - (days_elapsed / decay_days)
                effective_weight = row[5] * decay_factor
            
            if effective_weight > 0:
                results.append({
                    'ip': row[0],
                    'reason': row[1],
                    'vectors': row[2],
                    'severity': row[3],
                    'cancelled_at': row[4],
                    'effective_weight': effective_weight
                })
        
        conn.close()
        return results
    except Exception as e:
        print(f"[ADAPTIVE_LEARNING] Errore recupero feedback: {e}")
        return []

def get_feedback_for_vectors(vectors: List[str]) -> Dict[str, float]:
    """
    Recupera i feedback per specifici vettori.
    Restituisce un dizionario {vector: weight_reduction}
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT vectors, weight_reduction, decay_days, cancelled_at
            FROM feedback_learnings
            WHERE active = 1
        """)
        
        vector_weights = {}
        now = datetime.now()
        
        for row in cursor.fetchall():
            try:
                stored_vectors = json.loads(row[0]) if row[0] else []
            except:
                stored_vectors = []
            
            decay_days = row[2]
            cancelled_at = datetime.fromisoformat(row[3])
            days_elapsed = (now - cancelled_at).days
            
            if days_elapsed >= decay_days:
                continue
            
            decay_factor = 1 - (days_elapsed / decay_days)
            effective_weight = row[1] * decay_factor
            
            for vec in stored_vectors:
                if vec in vectors:
                    # Prendi il peso massimo se ci sono più feedback
                    vector_weights[vec] = max(vector_weights.get(vec, 0), effective_weight)
        
        conn.close()
        return vector_weights
    except Exception as e:
        print(f"[ADAPTIVE_LEARNING] Errore recupero vettori: {e}")
        return {}

def cleanup_expired_feedback() -> int:
    """
    Disattiva i feedback scaduti (oltre decay_days).
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        cutoff_date = (datetime.now() - timedelta(days=90)).isoformat()
        
        cursor.execute("""
            UPDATE feedback_learnings
            SET active = 0
            WHERE cancelled_at < ? AND active = 1
        """, (cutoff_date,))
        
        updated = cursor.rowcount
        conn.commit()
        conn.close()
        return updated
    except Exception as e:
        print(f"[ADAPTIVE_LEARNING] Errore cleanup: {e}")
        return 0

if __name__ == "__main__":
    print("🧪 Testing Adaptive Learning Engine...")
    
    # Test registrazione
    success = record_false_positive(
        ip="203.0.113.99",
        reason="[TEST] False positive validation",
        vectors=json.dumps(["DNS_ANOMALY", "JA3_SUSPICIOUS"]),
        severity="HIGH",
        actor_name="TA-TEST",
        cancelled_by="operator_test"
    )
    print(f"✅ Feedback registrato: {success}")
    
    # Test recupero
    feedbacks = get_feedback_for_ip("203.0.113.99")
    print(f"✅ Feedback trovati per IP: {len(feedbacks)}")
    
    # Test vettori
    vector_weights = get_feedback_for_vectors(["DNS_ANOMALY", "SSH_BRUTE_FORCE"])
    print(f"✅ Pesi vettori: {vector_weights}")

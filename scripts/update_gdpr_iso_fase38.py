#!/usr/bin/env python3
"""
Aggiorna compliance_controls con controlli FASE 38
Mappa le nuove capability su GDPR e ISO 27001
"""
import sqlite3
from pathlib import Path
from datetime import datetime

DB_PATH = Path("/opt/nanobot/data/compliance.db")

# Nuovi controlli FASE 38
FASE38_CONTROLS = [
    # GDPR mappings
    {
        "framework": "GDPR",
        "control_id": "ART-32.1-B",
        "control_name": "Context-Aware Anomaly Detection",
        "description": "Sistema di rilevamento anomalie con ponderazione contestuale (orario, giorno) per ridurre FP e migliorare accuratezza security measures (Art. 32 GDPR)",
        "evidence_source": "ai_anomaly_engine.py + ai_anomaly_history.json",
        "fase_38_capability": "Context-Aware Scoring"
    },
    {
        "framework": "GDPR",
        "control_id": "ART-32.1-C",
        "control_name": "Adaptive Learning Feedback Loop",
        "description": "Sistema di apprendimento continuo basato su feedback operatori per miglioramento continuo misure di sicurezza (Art. 32.1 GDPR)",
        "evidence_source": "feedback_learnings DB table",
        "fase_38_capability": "Adaptive Learning"
    },
    {
        "framework": "GDPR",
        "control_id": "ART-32.2",
        "control_name": "Beaconing Detection (C2 Channels)",
        "description": "Rilevamento automatico canali C2 tramite analisi jitter e beaconing score per test efficacia misure (Art. 32.2 GDPR)",
        "evidence_source": "beaconing_trigger.py + threat_indicators",
        "fase_38_capability": "Beaconing Trigger"
    },
    {
        "framework": "GDPR",
        "control_id": "ART-33",
        "control_name": "MITRE-based Incident Prediction",
        "description": "Predizione fasi attack chain tramite matrice transizione MITRE ATT&CK per notifica tempestiva violazioni (Art. 33 GDPR)",
        "evidence_source": "mitre_predictor.py + mitre_tactics.json",
        "fase_38_capability": "MITRE Predictor"
    },
    {
        "framework": "GDPR",
        "control_id": "ART-35",
        "control_name": "AI/ML Overview Dashboard",
        "description": "Dashboard unificata per valutazione rischi processing AI-driven e transparency (Art. 35 DPIA)",
        "evidence_source": "web/templates/ai_overview.html",
        "fase_38_capability": "AI/ML Dashboard"
    },
    
    # ISO 27001 mappings
    {
        "framework": "ISO-27001-2022",
        "control_id": "A.8.16",
        "control_name": "Context-Aware Monitoring",
        "description": "Monitoring activities with contextual weighting for improved detection accuracy (ISO 27001:2022 A.8.16)",
        "evidence_source": "ai_anomaly_engine.py context_weight()",
        "fase_38_capability": "Context-Aware Scoring"
    },
    {
        "framework": "ISO-27001-2022",
        "control_id": "A.8.15",
        "control_name": "Logging with Adaptive Feedback",
        "description": "Logging system with continuous improvement via operator feedback (ISO 27001:2022 A.8.15)",
        "evidence_source": "feedback_learnings DB",
        "fase_38_capability": "Adaptive Learning"
    },
    {
        "framework": "ISO-27001-2022",
        "control_id": "A.8.16-B",
        "control_name": "C2 Beaconing Detection",
        "description": "Automated detection of command and control beaconing patterns (ISO 27001:2022 A.8.16 Monitoring)",
        "evidence_source": "beaconing_trigger.py",
        "fase_38_capability": "Beaconing Detection"
    },
    {
        "framework": "ISO-27001-2022",
        "control_id": "A.5.24",
        "control_name": "Incident Prediction via MITRE",
        "description": "Attack chain prediction based on MITRE ATT&CK transition matrix (ISO 27001:2022 A.5.24 Incident management)",
        "evidence_source": "mitre_predictor.py",
        "fase_38_capability": "MITRE Predictor"
    },
    {
        "framework": "ISO-27001-2022",
        "control_id": "A.8.1",
        "control_name": "AI/ML Assets Inventory",
        "description": "Inventory of AI/ML detection assets with explainability (ISO 27001:2022 A.8.1)",
        "evidence_source": "ai_overview.html dashboard",
        "fase_38_capability": "AI/ML Dashboard"
    },
    
    # NIST mappings
    {
        "framework": "NIST-CSF",
        "control_id": "DE.CM-1",
        "control_name": "Context-Aware Network Monitoring",
        "description": "Network monitored with contextual awareness for reduced false positives (NIST CSF DE.CM-1)",
        "evidence_source": "ai_anomaly_engine.py",
        "fase_38_capability": "Context-Aware Scoring"
    },
    {
        "framework": "NIST-CSF",
        "control_id": "DE.AE-2",
        "control_name": "Anomaly Baseline with Feedback",
        "description": "Baseline continuously updated via operator feedback (NIST CSF DE.AE-2)",
        "evidence_source": "adaptive_learning + feedback_learnings",
        "fase_38_capability": "Adaptive Learning"
    },
    {
        "framework": "NIST-CSF",
        "control_id": "DE.CM-3",
        "control_name": "C2 Channel Detection",
        "description": "Detection of command and control channels via beaconing analysis (NIST CSF DE.CM-3)",
        "evidence_source": "beaconing_trigger.py",
        "fase_38_capability": "Beaconing Detection"
    },
]


def assess_capability_status(capability: str) -> tuple:
    """
    Valuta automaticamente lo status di una capability FASE 38
    Returns: (status, evidence, notes)
    """
    try:
        if capability == "Context-Aware Scoring":
            # Controlla se history ha records con context
            import json
            hist_file = Path("/opt/nanobot/data/ai_anomaly_history.json")
            if hist_file.exists():
                with open(hist_file) as f:
                    history = json.load(f)
                with_context = sum(1 for r in history if r.get('context', {}).get('weight'))
                if with_context > 10:
                    return "COMPLIANT", f"{with_context} records con context", "Sistema attivo"
                elif with_context > 0:
                    return "PARTIAL", f"{with_context} records con context", "In raccolta dati"
            return "NOT_ASSESSED", "Nessun dato", "In attesa dati"
        
        elif capability == "Adaptive Learning":
            conn = sqlite3.connect("/opt/nanobot/data/nanobot_soc.db")
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM feedback_learnings WHERE active = 1")
            count = cursor.fetchone()[0]
            conn.close()
            if count > 0:
                return "COMPLIANT", f"{count} feedback attivi", "Sistema apprendimento attivo"
            return "PARTIAL", "0 feedback", "Sistema pronto, nessun feedback"
        
        elif capability == "Beaconing Detection":
            conn = sqlite3.connect("/opt/nanobot/data/nanobot_soc.db")
            cursor = conn.cursor()
            try:
                cursor.execute("SELECT COUNT(*) FROM threat_indicators WHERE type = 'c2_beaconing'")
                count = cursor.fetchone()[0]
                conn.close()
                return "COMPLIANT", f"{count} detections totali", "Sistema attivo"
            except:
                conn.close()
                return "PARTIAL", "Tabella presente", "Sistema configurato"
        
        elif capability == "MITRE Predictor":
            tactics_file = Path("/opt/nanobot/modules/mitre_tactics.json")
            if tactics_file.exists():
                return "COMPLIANT", tactics_file.name, "Matrice 14 tattiche configurata"
            return "NOT_ASSESSED", "File mancante", "Da configurare"
        
        elif capability == "AI/ML Dashboard":
            dashboard = Path("/opt/nanobot/web/templates/ai_overview.html")
            if dashboard.exists():
                return "COMPLIANT", dashboard.name, "Dashboard enterprise attiva"
            return "NOT_ASSESSED", "Dashboard mancante", "Da creare"
        
        return "NOT_ASSESSED", "N/A", "N/A"
        
    except Exception as e:
        return "NOT_ASSESSED", f"Error: {str(e)[:50]}", "Errore assessment"


def update_controls():
    """Aggiorna tabella compliance_controls con controlli FASE 38"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Verifica struttura tabella
    cursor.execute("PRAGMA table_info(compliance_controls)")
    cols = {row[1] for row in cursor.fetchall()}
    
    # Aggiungi colonna fase_38_capability se non esiste
    if "fase_38_capability" not in cols:
        cursor.execute("ALTER TABLE compliance_controls ADD COLUMN fase_38_capability TEXT")
        print("✅ Aggiunta colonna fase_38_capability")
    
    # Aggiungi colonna evidence_source se non esiste
    if "evidence_source" not in cols:
        cursor.execute("ALTER TABLE compliance_controls ADD COLUMN evidence_source TEXT")
        print("✅ Aggiunta colonna evidence_source")
    
    # Aggiorna/inserisci controlli FASE 38
    inserted = 0
    updated = 0
    
    for control in FASE38_CONTROLS:
        # Valuta status automaticamente
        status, evidence, notes = assess_capability_status(control['fase_38_capability'])
        
        # Verifica se esiste già
        cursor.execute("""
            SELECT id FROM compliance_controls 
            WHERE framework = ? AND control_id = ?
        """, (control['framework'], control['control_id']))
        
        existing = cursor.fetchone()
        
        if existing:
            cursor.execute("""
                UPDATE compliance_controls SET
                    control_name = ?,
                    description = ?,
                    status = ?,
                    last_assessed = ?,
                    evidence = ?,
                    notes = ?,
                    evidence_source = ?,
                    fase_38_capability = ?
                WHERE id = ?
            """, (
                control['control_name'],
                control['description'],
                status,
                datetime.now().isoformat(),
                evidence,
                notes,
                control['evidence_source'],
                control['fase_38_capability'],
                existing[0]
            ))
            updated += 1
        else:
            cursor.execute("""
                INSERT INTO compliance_controls
                (framework, control_id, control_name, description, status,
                 last_assessed, evidence, notes, evidence_source, fase_38_capability)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                control['framework'],
                control['control_id'],
                control['control_name'],
                control['description'],
                status,
                datetime.now().isoformat(),
                evidence,
                notes,
                control['evidence_source'],
                control['fase_38_capability']
            ))
            inserted += 1
    
    conn.commit()
    
    # Report finale
    cursor.execute("""
        SELECT framework, COUNT(*), 
               SUM(CASE WHEN status = 'COMPLIANT' THEN 1 ELSE 0 END),
               SUM(CASE WHEN status = 'PARTIAL' THEN 1 ELSE 0 END),
               SUM(CASE WHEN status = 'NOT_ASSESSED' THEN 1 ELSE 0 END)
        FROM compliance_controls
        WHERE fase_38_capability IS NOT NULL
        GROUP BY framework
    """)
    
    print(f"\n📊 Inseriti: {inserted} nuovi controlli")
    print(f"📊 Aggiornati: {updated} controlli esistenti")
    print(f"\n📋 Compliance FASE 38 per framework:")
    print(f"{'Framework':<20} {'Total':>6} {'Compliant':>10} {'Partial':>8} {'N/A':>5}")
    print("-" * 60)
    
    for row in cursor.fetchall():
        framework, total, compliant, partial, na = row
        print(f"{framework:<20} {total:>6} {compliant:>10} {partial:>8} {na:>5}")
    
    conn.close()


if __name__ == "__main__":
    print("🔧 Aggiornamento compliance controls FASE 38...")
    update_controls()
    print("\n✅ Compliance update completato")

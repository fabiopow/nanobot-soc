"""
Threat Actor Classification - Fase 6b
Classifica automaticamente threat actors in categorie.

Categorie:
- BOTNET: molte sessioni, stessi TTP, JA3 noto
- SCANNER: porte multiple, no payload
- BRUTEFORCE: stessa porta, molti tentativi
- C2/RAT: JA3 sospetto, comunicazione periodica
- APT-LIKE: feed TI hits, infrastruttura sofisticata
- CLOUD NOISE: AWS/Azure/GCP, bassa severity
- UNKNOWN: dati insufficienti
"""
import sqlite3
import json
import logging
from typing import Dict, List
import os
import sys

# Aggiungi path per import TI
sys.path.insert(0, '/opt/nanobot')
try:
    from modules.threat_tracking.ti_lookup import lookup_ip, lookup_ja3, lookup_asn
    TI_AVAILABLE = True
except ImportError:
    TI_AVAILABLE = False

logger = logging.getLogger(__name__)

DB_PATH = "/opt/nanobot/data/threat_tracking.db"


def _apply_ti_classification(ti_signals: Dict, actor_data: Dict) -> Dict:
    """
    Classificazione basata su segnali Threat Intelligence.
    Priorità alta rispetto alle regole comportamentali.
    
    Args:
        ti_signals: Segnali TI raccolti
        actor_data: Dati aggregati dell'attore
    
    Returns:
        Dict con classificazione e confidence
    """
    classification = "UNKNOWN"
    confidence = 0.0
    reasoning = []
    
    abuse_cats = ti_signals["abuseipdb_categories"]
    otx_pulses = ti_signals["otx_pulses"]
    ja3_threats = ti_signals["ja3_threats"]
    bulletproof_asns = ti_signals["bulletproof_asns"]
    
    # 1. C2/RAT: ASN bulletproof + JA3 noto come malware
    if bulletproof_asns and ja3_threats:
        classification = "C2/RAT"
        confidence = 0.9
        reasoning.append(f"ASN bulletproof ({len(bulletproof_asns)}) + JA3 threat ({len(ja3_threats)})")
        # Normalizza reasoning in lista
        reasoning = reasoning if isinstance(reasoning, list) else ([reasoning] if reasoning else [])
        return {"classification": classification, "confidence": confidence, "reasoning": reasoning}
    
    # 2. BOTNET: JA3 noto come malware + AbuseIPDB "malware" category
    if ja3_threats and any("malware" in cat.lower() or "bot" in cat.lower() for cat in abuse_cats):
        classification = "BOTNET"
        confidence = 0.85
        reasoning.append(f"JA3 malware + AbuseIPDB botnet/malware")
        # Normalizza reasoning in lista
        reasoning = reasoning if isinstance(reasoning, list) else ([reasoning] if reasoning else [])
        return {"classification": classification, "confidence": confidence, "reasoning": reasoning}
    
    # 3. SCANNER: AbuseIPDB "scanner" category
    if any("scanner" in cat.lower() or "reconnaissance" in cat.lower() or "port scan" in cat.lower() for cat in abuse_cats):
        classification = "SCANNER"
        confidence = 0.8
        reasoning.append(f"AbuseIPDB: scanner/reconnaissance activity")
        # Normalizza reasoning in lista
        reasoning = reasoning if isinstance(reasoning, list) else ([reasoning] if reasoning else [])
        return {"classification": classification, "confidence": confidence, "reasoning": reasoning}
    
    # 4. BRUTEFORCE: AbuseIPDB "brute force" category
    if any("brute" in cat.lower() or "authentication" in cat.lower() for cat in abuse_cats):
        classification = "BRUTEFORCE"
        confidence = 0.8
        reasoning.append(f"AbuseIPDB: brute force/authentication attacks")
        # Normalizza reasoning in lista
        reasoning = reasoning if isinstance(reasoning, list) else ([reasoning] if reasoning else [])
        return {"classification": classification, "confidence": confidence, "reasoning": reasoning}
    
    # 5. APT-LIKE: OTX pulses con "APT" o "advanced"
    if any("apt" in pulse.lower() or "advanced" in pulse.lower() for pulse in otx_pulses):
        classification = "APT-LIKE"
        confidence = 0.75
        reasoning.append(f"OTX pulses: advanced persistent threat")
        # Normalizza reasoning in lista
        reasoning = reasoning if isinstance(reasoning, list) else ([reasoning] if reasoning else [])
        return {"classification": classification, "confidence": confidence, "reasoning": reasoning}
    
    # 6. BOTNET (fallback): solo JA3 threat o solo AbuseIPDB malware
    if ja3_threats or any("malware" in cat.lower() or "bot" in cat.lower() for cat in abuse_cats):
        classification = "BOTNET"
        confidence = 0.7
        if ja3_threats:
            reasoning.append(f"JA3 noto come malware ({len(ja3_threats)} fingerprints)")
        if any("malware" in cat.lower() or "bot" in cat.lower() for cat in abuse_cats):
            reasoning.append(f"AbuseIPDB: malware/botnet activity")
        # Normalizza reasoning in lista
        reasoning = reasoning if isinstance(reasoning, list) else ([reasoning] if reasoning else [])
        return {"classification": classification, "confidence": confidence, "reasoning": reasoning}
    
    # 7. C2/RAT (fallback): solo ASN bulletproof
    if bulletproof_asns:
        classification = "C2/RAT"
        confidence = 0.65
        reasoning.append(f"ASN bulletproof: {', '.join(bulletproof_asns[:3])}")
        # Normalizza reasoning in lista
        reasoning = reasoning if isinstance(reasoning, list) else ([reasoning] if reasoning else [])
        return {"classification": classification, "confidence": confidence, "reasoning": reasoning}
    
    # 8. CLOUD-NOISE: provider cloud + no TI hits significativi
    provider = actor_data.get("provider", "").lower()
    cloud_providers = ["amazon", "aws", "azure", "microsoft", "google", "gcp", "oracle", "digitalocean"]
    if any(cp in provider for cp in cloud_providers):
        classification = "CLOUD-NOISE"
        confidence = 0.6
        reasoning.append(f"Cloud provider ({provider}) + no significant TI hits")
        return {"classification": classification, "confidence": confidence, "reasoning": reasoning}
    
    # 9. UNKNOWN: nessun segnale TI conclusivo
    return {"classification": "UNKNOWN", "confidence": 0.0, "reasoning": []}




def classify_actor(actor_id: str) -> Dict:
    """
    Classifica un threat actor in una categoria.
    
    Args:
        actor_id: ID dell'attore
    
    Returns:
        Dict con classificazione e reasoning
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        # Recupera dati attore
        cur.execute("SELECT * FROM threat_actors WHERE actor_id = ?", (actor_id,))
        actor = cur.fetchone()
        
        if not actor:
            conn.close()
            return {"error": "Actor not found"}
        
        # Recupera sessioni
        cur.execute("""
            SELECT * FROM attack_sessions
            WHERE actor_id = ?
            ORDER BY start_time DESC
            LIMIT 50
        """, (actor_id,))
        sessions = [dict(row) for row in cur.fetchall()]
        
        if not sessions:
            conn.close()
            return {
                "actor_id": actor_id,
                "classification": "UNKNOWN",
                "confidence": 0.0,
                "reasoning": ["Nessuna sessione disponibile"],
                "details": {}
            }
        
        # Analizza caratteristiche
        analysis = _analyze_actor(actor, sessions)
        
        # Classifica basato su analisi
        classification, confidence, reasoning = _apply_classification_rules(analysis)
        
        conn.close()
        
        # Normalizza reasoning in lista
        reasoning = reasoning if isinstance(reasoning, list) else ([reasoning] if reasoning else [])
        return {
            "actor_id": actor_id,
            "classification": classification,
            "confidence": confidence,
            "reasoning": reasoning,
            "analysis": analysis
        }
        
    except Exception as e:
        logger.error(f"[Classifier] Error classifying {actor_id}: {e}", exc_info=True)
        return {"error": str(e)}


def _analyze_actor(actor: Dict, sessions: List[Dict]) -> Dict:
    """Analizza caratteristiche dell'attore"""
    analysis = {
        "total_sessions": len(sessions),
        "unique_ips": len(set(s["source_ip"] for s in sessions)),
        "unique_ports": set(),
        "unique_ja3": set(),
        "unique_ttps": set(),
        "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
        "asn_counts": {},
        "provider_counts": {},
        "country_counts": {},
        "avg_duration": 0.0,
        "time_span_days": 0
    }
    
    total_duration = 0
    
    for session in sessions:
        # Porte
        try:
            ports = json.loads(session["target_ports"]) if session["target_ports"] else []
            if isinstance(ports, list):
                analysis["unique_ports"].update(ports)
        except:
            pass
        
        # JA3
        try:
            ja3s = json.loads(session["ja3_fingerprints"]) if session["ja3_fingerprints"] else []
            if isinstance(ja3s, list):
                analysis["unique_ja3"].update(ja3s)
        except:
            pass
        
        # TTPs
        try:
            ttps = json.loads(session["ttps_used"]) if session["ttps_used"] else []
            if isinstance(ttps, list):
                analysis["unique_ttps"].update(ttps)
        except:
            pass
        
        # Severity
        severity = session.get("severity_max") or "UNKNOWN"
        if severity in analysis["severity_counts"]:
            analysis["severity_counts"][severity] += 1
        
        # ASN
        asn = session.get("source_asn")
        if asn:
            analysis["asn_counts"][asn] = analysis["asn_counts"].get(asn, 0) + 1
        
        # Provider
        provider = session.get("source_provider")
        if provider:
            analysis["provider_counts"][provider] = analysis["provider_counts"].get(provider, 0) + 1
        
        # Country
        country = session.get("source_country")
        if country:
            analysis["country_counts"][country] = analysis["country_counts"].get(country, 0) + 1
        
        # Duration
        duration = session.get("duration_seconds") or 0
        total_duration += duration
    
    # Calcola medie
    if sessions:
        analysis["avg_duration"] = total_duration / len(sessions)
    
    # Time span
    if len(sessions) >= 2:
        try:
            from datetime import datetime
            first = datetime.fromisoformat(sessions[-1]["start_time"].replace(' ', 'T'))
            last = datetime.fromisoformat(sessions[0]["start_time"].replace(' ', 'T'))
            analysis["time_span_days"] = (last - first).days
        except:
            pass
    
    # Converti set in count per serializzazione
    analysis["unique_ports_count"] = len(analysis["unique_ports"])
    analysis["unique_ja3_count"] = len(analysis["unique_ja3"])
    analysis["unique_ttps_count"] = len(analysis["unique_ttps"])
    
    return analysis




def _get_ti_signals(actor_data: Dict) -> Dict:
    """
    Raccoglie segnali Threat Intelligence per l'attore.
    Usa lookup già cachati per performance.
    
    Returns:
        Dict con segnali TI aggregati
    """
    signals = {
        "abuseipdb_categories": set(),
        "otx_pulses": [],
        "ja3_threats": [],
        "bulletproof_asns": [],
        "ti_hits_count": 0,
        "has_ti_data": False
    }
    
    if not TI_AVAILABLE:
        return signals
    
    try:
        # 1. Lookup IPs dell'attore (max 10 per performance)
        ip_list = actor_data.get("ips", [])[:10]
        for ip in ip_list:
            result = lookup_ip(ip)
            if result.get("in_abuseipdb"):
                categories = result.get("abuseipdb_categories", [])
                signals["abuseipdb_categories"].update(categories)
                signals["ti_hits_count"] += 1
            
            # Controlla OTX pulses
            for hit in result.get("ti_hits", []):
                if hit.get("source") == "otx":
                    signals["otx_pulses"].append(hit.get("pulse_name", ""))
        
        # 2. Lookup JA3 (max 5)
        ja3_list = actor_data.get("ja3_list", [])[:5]
        for ja3 in ja3_list:
            result = lookup_ja3(ja3)
            if result.get("in_feeds"):
                signals["ja3_threats"].append({
                    "ja3": ja3,
                    "feeds": result.get("feed_names", [])
                })
                signals["ti_hits_count"] += 1
        
        # 3. Lookup ASNs (max 5)
        asn_list = actor_data.get("asns", [])[:5]
        bulletproof_keywords = ["bulletproof", "hosting", "vpn", "proxy", "tor"]
        for asn in asn_list:
            result = lookup_asn(asn)
            if result.get("is_bulletproof") or any(kw in result.get("description", "").lower() for kw in bulletproof_keywords):
                signals["bulletproof_asns"].append(asn)
                signals["ti_hits_count"] += 1
        
        signals["has_ti_data"] = signals["ti_hits_count"] > 0
        
    except Exception as e:
        import logging
        logging.getLogger(__name__).warning(f"[Classifier] TI lookup error: {e}")
    
    return signals


def _apply_classification_rules(analysis: Dict) -> tuple:
    """Applica regole di classificazione"""
    
    total_sessions = analysis["total_sessions"]
    unique_ports = analysis["unique_ports_count"]
    unique_ja3 = analysis["unique_ja3_count"]
    severity_counts = analysis["severity_counts"]
    provider_counts = analysis["provider_counts"]
    
    high_severity = severity_counts.get("CRITICAL", 0) + severity_counts.get("HIGH", 0)
    
    # Regola 1: CLOUD NOISE
    # Provider cloud + bassa severity + poche sessioni
    cloud_providers = {"amazon", "aws", "azure", "microsoft", "google", "gcp", "cloudflare"}
    is_cloud = any(any(cp in p.lower() for cp in cloud_providers) for p in provider_counts.keys())
    
    if is_cloud and high_severity == 0 and total_sessions < 5:
        return "CLOUD_NOISE", 0.7, "Provider cloud, bassa severity, poche sessioni"
    
    # Regola 2: SCANNER
    # Molte porte diverse + pochi JA3 + bassa severity
    if unique_ports > 10 and unique_ja3 < 3 and high_severity < total_sessions * 0.3:
        return "SCANNER", 0.8, f"Scanning su {unique_ports} porte diverse"
    
    # Regola 3: BRUTEFORCE
    # Poche porte (22, 3389, ecc.) + molte sessioni + stessa porta
    common_bruteeforce_ports = {22, 3389, 21, 23, 3306, 5432, 1433}
    if unique_ports <= 3 and total_sessions > 10:
        port_list = list(analysis["unique_ports"])
        if any(p in common_bruteforce_ports for p in port_list):
            return "BRUTEFORCE", 0.85, f"Bruteforce su porta {port_list[0] if port_list else 'N/A'}"
    
    # Regola 4: BOTNET
    # Molte sessioni + JA3 consistente + pattern regolare
    if total_sessions > 20 and unique_ja3 <= 5:
        return "BOTNET", 0.8, f"Botnet: {total_sessions} sessioni, {unique_ja3} JA3 unici"
    
    # Regola 5: C2/RAT
    # JA3 sospetti + comunicazione periodica + alta severity
    if unique_ja3 > 3 and high_severity > total_sessions * 0.5:
        return "C2_RAT", 0.75, "Comportamento C2/RAT: JA3 multipli, alta severity"
    
    # Regola 6: APT-LIKE
    # Alta severity + infrastruttura sofisticata + lunga durata
    if high_severity > 5 and analysis["time_span_days"] > 30:
        return "APT_LIKE", 0.7, "Comportamento APT: alta persistenza, alta severity"
    
    # Default: UNKNOWN
    return "UNKNOWN", 0.3, ["Pattern non riconosciuto o dati insufficienti"]


def update_actor_classification(actor_id: str) -> bool:
    """
    Classifica e aggiorna classificazione nel database.
    
    Args:
        actor_id: ID dell'attore
    
    Returns:
        True se successo, False altrimenti
    """
    try:
        result = classify_actor(actor_id)
        
        if "error" in result:
            return False
        
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        
        cur.execute("""
            UPDATE threat_actors
            SET classification = ?
            WHERE actor_id = ?
        """, (result["classification"], actor_id))
        
        conn.commit()
        conn.close()
        
        logger.info(f"[Classifier] Updated {actor_id}: {result['classification']} (confidence: {result['confidence']})")
        
        return True
        
    except Exception as e:
        logger.error(f"[Classifier] Error updating {actor_id}: {e}")
        return False


def classify_all_actors(
    batch_size: int = 50,
    only_unclassified: bool = False,
    min_sessions: int = 0,
    progress_callback=None
) -> Dict:
    """
    Classifica attori in batch con opzioni avanzate.
    
    Args:
        batch_size: numero di attori per batch (default 50)
        only_unclassified: classifica solo attori con classification = 'UNKNOWN'
        min_sessions: classifica solo attori con almeno N sessioni
        progress_callback: funzione callback(current, total, actor_id) per progress
    
    Returns:
        Dict con statistiche dettagliate
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        
        # Costruisci query con filtri
        query = "SELECT actor_id, total_sessions, classification FROM threat_actors"
        conditions = []
        params = []
        
        if only_unclassified:
            conditions.append("(classification IS NULL OR classification = 'UNKNOWN')")
        
        if min_sessions > 0:
            conditions.append("total_sessions >= ?")
            params.append(min_sessions)
        
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        
        query += " ORDER BY total_sessions DESC"
        
        cur.execute(query, params)
        actors = [dict(row) for row in cur.fetchall()]
        
        conn.close()
        
        total = len(actors)
        updated = 0
        failed = 0
        skipped = 0
        classifications = {}
        ti_based = 0
        behavior_based = 0
        
        logger.info(f"[Classifier] Batch classification: {total} attori (batch_size={batch_size})")
        
        for i, actor in enumerate(actors, 1):
            actor_id = actor["actor_id"]
            
            try:
                # Progress callback
                if progress_callback:
                    try:
                        progress_callback(i, total, actor_id)
                    except:
                        pass
                
                # Log ogni batch
                if i % batch_size == 0 or i == total:
                    logger.info(f"[Classifier] Progress: {i}/{total} ({i*100//total}%)")
                
                # Classifica
                result = classify_actor(actor_id)
                
                if "error" in result:
                    failed += 1
                    logger.warning(f"[Classifier] Error classifying {actor_id}: {result['error']}")
                    continue
                
                # Aggiorna DB
                if update_actor_classification(actor_id):
                    updated += 1
                    
                    cls = result.get("classification", "UNKNOWN")
                    classifications[cls] = classifications.get(cls, 0) + 1
                    
                    # Conta TI-based vs behavior-based
                    reasoning = result.get("reasoning", [])
                    if reasoning and any("[TI-based" in str(r) for r in reasoning):
                        ti_based += 1
                    else:
                        behavior_based += 1
                else:
                    failed += 1
                    
            except Exception as e:
                failed += 1
                logger.error(f"[Classifier] Error processing {actor_id}: {e}")
        
        stats = {
            "total": total,
            "updated": updated,
            "failed": failed,
            "skipped": skipped,
            "classifications": classifications,
            "ti_based": ti_based,
            "behavior_based": behavior_based,
            "ti_based_percentage": round(ti_based * 100 / max(updated, 1), 1)
        }
        
        logger.info(f"[Classifier] Batch completo: {stats}")
        
        return stats
        
    except Exception as e:
        logger.error(f"[Classifier] Error in batch classification: {e}", exc_info=True)
        return {"error": str(e)}


def classify_actors_by_ids(actor_ids: List[str]) -> Dict:
    """
    Classifica una lista specifica di attori.
    
    Args:
        actor_ids: lista di actor_id da classificare
    
    Returns:
        Dict con risultati
    """
    results = {
        "total": len(actor_ids),
        "updated": 0,
        "failed": 0,
        "details": {}
    }
    
    for actor_id in actor_ids:
        try:
            result = classify_actor(actor_id)
            
            if "error" not in result and update_actor_classification(actor_id):
                results["updated"] += 1
                results["details"][actor_id] = {
                    "classification": result["classification"],
                    "confidence": result["confidence"],
                    "reasoning": result.get("reasoning", [])[:3]  # Solo prime 3 ragioni
                }
            else:
                results["failed"] += 1
                results["details"][actor_id] = {"error": result.get("error", "Update failed")}
        except Exception as e:
            results["failed"] += 1
            results["details"][actor_id] = {"error": str(e)}
    
    return results

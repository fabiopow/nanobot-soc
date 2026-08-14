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
    Classificazione TI con logica combinata:
    - Usa TI quando disponibile
    - Fallback a comportamento quando TI è insufficiente
    - Whitelist IP trusted (cloud providers, DNS, etc.)
    """
    classification = "UNKNOWN"
    confidence = 0.0
    reasoning = []
    
    # ═══════════════════════════════════════════
    # PRIORITÀ 0: WHITELIST (IP trusted)
    # ═══════════════════════════════════════════
    try:
        from modules.whitelist_manager import is_ip_whitelisted, is_cloud_provider
        
        # Estrai IP dalle sessions (se disponibili in actor_data)
        ips = actor_data.get("ips", [])
        providers = actor_data.get("providers", [])
        
        # Controlla se tutti gli IP sono whitelisted
        if ips:
            whitelisted_ips = [ip for ip in ips if is_ip_whitelisted(ip)]
            if whitelisted_ips and len(whitelisted_ips) == len(ips):
                # Tutti gli IP sono trusted
                total_sessions = actor_data.get("total_sessions", 0)
                if total_sessions < 10:
                    return {
                        "classification": "CLOUD_NOISE",
                        "confidence": 0.95,
                        "reasoning": [f"IP trusted in whitelist: {', '.join(whitelisted_ips[:3])}"]
                    }
        
        # Controlla se il provider è cloud affidabile
        if providers:
            trusted_providers = [p for p in providers if is_cloud_provider(p)]
            if trusted_providers:
                total_sessions = actor_data.get("total_sessions", 0)
                severity_counts = actor_data.get("severity_counts", {})
                high_severity = severity_counts.get("CRITICAL", 0) + severity_counts.get("HIGH", 0)
                
                if high_severity == 0 and total_sessions < 10:
                    return {
                        "classification": "CLOUD_NOISE",
                        "confidence": 0.90,
                        "reasoning": [f"Cloud provider trusted: {', '.join(trusted_providers[:2])}"]
                    }
    except Exception as e:
        # Se whitelist non disponibile, continua con logica TI normale
        pass
    
    abuse_cats = ti_signals.get("abuseipdb_categories", set())
    if isinstance(abuse_cats, list):
        abuse_cats = set(abuse_cats)
    abuse_cats_lower = {c.lower() for c in abuse_cats}
    
    otx_pulses = ti_signals.get("otx_pulses", [])
    ja3_threats = ti_signals.get("ja3_threats", [])
    bulletproof_asns = ti_signals.get("bulletproof_asns", [])
    
    has_ja3_threats = len(ja3_threats) > 0
    has_bulletproof = len(bulletproof_asns) > 0
    has_abuseipdb = len(abuse_cats) > 0
    
    # Estrai info comportamentali
    total_sessions = actor_data.get("total_sessions", 0)
    unique_ports = actor_data.get("unique_ports_count", 0)
    high_severity = actor_data.get("severity_counts", {}).get("CRITICAL", 0) + actor_data.get("severity_counts", {}).get("HIGH", 0)
    
    # ═══════════════════════════════════════════
    # PRIORITÀ 1: Categorie AbuseIPDB specifiche
    # ═══════════════════════════════════════════
    
    scanner_keywords = {"scanner", "scan", "reconnaissance", "port scan"}
    if any(kw in cat for cat in abuse_cats_lower for kw in scanner_keywords):
        return {
            "classification": "SCANNER",
            "confidence": 0.85,
            "reasoning": ["AbuseIPDB: scanning activity"]
        }
    
    brute_keywords = {"brute", "authentication", "login", "credential"}
    if any(kw in cat for cat in abuse_cats_lower for kw in brute_keywords):
        return {
            "classification": "BRUTEFORCE",
            "confidence": 0.85,
            "reasoning": ["AbuseIPDB: brute force/auth attacks"]
        }
    
    malware_keywords = {"malware", "bot", "botnet", "trojan", "ransomware"}
    if any(kw in cat for cat in abuse_cats_lower for kw in malware_keywords):
        return {
            "classification": "BOTNET",
            "confidence": 0.90,
            "reasoning": ["AbuseIPDB: malware/botnet activity"]
        }
    
    # ═══════════════════════════════════════════
    # PRIORITÀ 2: JA3 malware + ASN bulletproof = C2/RAT (alta confidenza)
    # ═══════════════════════════════════════════
    if has_ja3_threats and has_bulletproof:
        return {
            "classification": "C2/RAT",
            "confidence": 0.90,
            "reasoning": [f"JA3 malware + ASN bulletproof ({', '.join(bulletproof_asns[:2])})"]
        }
    
    # ═══════════════════════════════════════════
    # PRIORITÀ 3: Solo JA3 malware = BOTNET
    # ═══════════════════════════════════════════
    if has_ja3_threats:
        return {
            "classification": "BOTNET",
            "confidence": 0.75,
            "reasoning": [f"JA3 malware noto ({len(ja3_threats)} fingerprints)"]
        }
    
    # ═══════════════════════════════════════════
    # PRIORITÀ 4: Comportamento + ASN bulletproof
    # ═══════════════════════════════════════════
    if has_bulletproof:
        # Scanner: molte porte
        if unique_ports > 20:
            return {
                "classification": "SCANNER",
                "confidence": 0.75,
                "reasoning": [f"ASN bulletproof ({', '.join(bulletproof_asns[:2])}) + {unique_ports} porte = scanner"]
            }
        
        # Bruteforce: poche porte + molte sessioni
        if unique_ports <= 3 and total_sessions > 5:
            return {
                "classification": "BRUTEFORCE",
                "confidence": 0.75,
                "reasoning": [f"ASN bulletproof ({', '.join(bulletproof_asns[:2])}) + {total_sessions} sessioni su {unique_ports} porta/e = bruteforce"]
            }
        
        # Alta severity = C2/RAT
        if high_severity > 0:
            return {
                "classification": "C2/RAT",
                "confidence": 0.65,
                "reasoning": [f"ASN bulletproof ({', '.join(bulletproof_asns[:2])}) + alta severity = possibile C2"]
            }
        
        # Default con ASN bulletproof = BOTNET
        return {
            "classification": "BOTNET",
            "confidence": 0.60,
            "reasoning": [f"ASN bulletproof ({', '.join(bulletproof_asns[:2])}) = infrastruttura malevola"]
        }
    
    # ═══════════════════════════════════════════
    # PRIORITÀ 5: AbuseIPDB generico
    # ═══════════════════════════════════════════
    if has_abuseipdb:
        return {
            "classification": "BOTNET",
            "confidence": 0.65,
            "reasoning": ["AbuseIPDB: IP abusivo"]
        }
    
    # ═══════════════════════════════════════════
    # PRIORITÀ 6: OTX pulses APT
    # ═══════════════════════════════════════════
    if otx_pulses:
        otx_lower = [p.lower() for p in otx_pulses]
        if any(kw in pulse for pulse in otx_lower for kw in {"apt", "advanced", "persistent"}):
            return {
                "classification": "APT_LIKE",
                "confidence": 0.80,
                "reasoning": [f"OTX: APT activity ({len(otx_pulses)} pulses)"]
            }
    
    return {
        "classification": "UNKNOWN",
        "confidence": 0.0,
        "reasoning": ["Nessun segnale TI conclusivo"]
    }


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
        classification, confidence, reasoning = _apply_classification_rules(analysis, sessions)
        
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




def _get_ti_signals(actor_data: Dict, sessions: list = None) -> Dict:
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
        # 1. Estrai dati dalle sessions (se disponibili)
        sessions = sessions or []
        ip_list = list(set(s.get("source_ip") for s in sessions if s.get("source_ip")))[:10]
        asn_list_extracted = list(set(s.get("source_asn") for s in sessions if s.get("source_asn")))[:5]
        
        # Estrai JA3 dalle sessions
        ja3_list_extracted = set()
        for session in sessions:
            try:
                import json as _json
                ja3s = _json.loads(session.get("ja3_fingerprints") or "[]")
                if isinstance(ja3s, list):
                    ja3_list_extracted.update(ja3s)
            except:
                pass
        ja3_list_extracted = list(ja3_list_extracted)[:5]
        
        # Fallback su actor_data se sessions vuoto
        if not ip_list:
            ip_list = actor_data.get("ips", [])[:10]
        if not asn_list_extracted:
            asn_list_extracted = actor_data.get("asns", [])[:5]
        if not ja3_list_extracted:
            ja3_list_extracted = actor_data.get("ja3_list", [])[:5]
        
        # Lookup IPs
        for ip in ip_list:
            try:
                result = lookup_ip(ip)
                hits = result.get("hits", [])
                
                if hits:
                    signals["ti_hits_count"] += len(hits)
                    
                    for hit in hits:
                        feed = hit.get("feed", "")
                        hit_type = hit.get("type", "")
                        
                        # AbuseIPDB categories
                        if feed == "abuseipdb":
                            # Mappa type a category
                            category_map = {
                                "abusive_ip": "Abusive",
                                "scanner": "Scanner",
                                "brute_force": "Brute Force",
                                "malware": "Malware",
                                "botnet": "Botnet",
                                "spam": "Spam",
                                "phishing": "Phishing",
                                "ddos": "DDoS"
                            }
                            category = category_map.get(hit_type, hit_type.title())
                            signals["abuseipdb_categories"].add(category)
                        
                        # OTX pulses
                        elif feed == "otx":
                            pulse_name = hit.get("pulse_name", hit.get("pulses", ""))
                            if pulse_name:
                                signals["otx_pulses"].append(str(pulse_name))
                        
                        # Generic TI hit
                        elif feed in ["urlhaus", "phishtank", "spamhaus_drop", "emergingthreats", "misp", "opencti"]:
                            signals["otx_pulses"].append(f"{feed}: {hit_type}")
            except Exception as e:
                import logging
                logging.getLogger(__name__).debug(f"[TI] IP lookup error for {ip}: {e}")

        # 2. Lookup JA3 (max 5)
        for ja3 in ja3_list_extracted:
            try:
                result = lookup_ja3(ja3)
                hits = result.get("hits", [])
                
                if hits:
                    signals["ti_hits_count"] += len(hits)
                    feed_names = [h.get("feed", "unknown") for h in hits]
                    signals["ja3_threats"].append({
                        "ja3": ja3,
                        "feeds": feed_names
                    })
            except Exception as e:
                import logging
                logging.getLogger(__name__).debug(f"[TI] JA3 lookup error: {e}")
        
        # 3. Lookup ASNs (max 5)
        bulletproof_keywords = ["bulletproof", "hosting", "vpn", "proxy", "tor", "choopa", "vultr", "worldstream"]
        # ASNs noti bulletproof (hardcoded per affidabilità)
        known_bulletproof_asns = {
            "AS20473": "Choopa/Vultr",  # Spesso usato per C2
            "AS49981": "WorldStream",   # Bulletproof hosting
            "AS202425": "IP Volume",    # Bulletproof
            "AS9009": "M247",           # Usato in attacchi
            "AS174": "Cogent",          # Spesso abusato
            "AS6939": "Hurricane Electric",  # Tor exits
            "AS205100": "F3 Netze",     # Tor exits
        }
        
        for asn in asn_list_extracted:
            try:
                # Check hardcoded bulletproof ASNs prima
                if asn in known_bulletproof_asns:
                    signals["bulletproof_asns"].append(asn)
                    signals["ti_hits_count"] += 1
                    continue
                
                # Poi lookup dinamico
                result = lookup_asn(asn)
                hits = result.get("hits", [])
                description = str(result.get("description", "")).lower()
                
                if hits or any(kw in description for kw in bulletproof_keywords):
                    signals["bulletproof_asns"].append(asn)
                    signals["ti_hits_count"] += len(hits) if hits else 1
            except Exception as e:
                import logging
                logging.getLogger(__name__).debug(f"[TI] ASN lookup error: {e}")
        
        signals["has_ti_data"] = (
            signals["ti_hits_count"] > 0 or
            len(signals["abuseipdb_categories"]) > 0 or
            len(signals["otx_pulses"]) > 0 or
            len(signals["ja3_threats"]) > 0 or
            len(signals["bulletproof_asns"]) > 0
        )
        
    except Exception as e:
        import logging
        logging.getLogger(__name__).warning(f"[Classifier] TI lookup error: {e}")
    
    return signals


def _apply_classification_rules(analysis: Dict, sessions: list = None) -> tuple:
    """
    Applica regole di classificazione:
    1. Prima regole TI-based (priorità alta)
    2. Poi regole comportamentali (fallback)
    
    Args:
        analysis: dati aggregati dell'attore
        sessions: lista di sessioni grezze per lookup TI
    
    Returns:
        Tuple (classification, confidence, reasoning)
    """
    sessions = sessions or []
    
    # ═══════════════════════════════════════════
    # FASE 1: REGOLE TI-BASED (priorità alta)
    # ═══════════════════════════════════════════
    try:
        ti_signals = _get_ti_signals(analysis, sessions)
        
        # Aggiungi IP e provider per controllo whitelist
        analysis["ips"] = list(set(s.get("source_ip") for s in sessions if s.get("source_ip")))[:10]
        analysis["providers"] = list(set(s.get("source_provider") for s in sessions if s.get("source_provider")))[:5]
        
        if ti_signals.get("has_ti_data"):
            ti_result = _apply_ti_classification(ti_signals, analysis)
            ti_classification = ti_result.get("classification", "UNKNOWN")
            ti_confidence = ti_result.get("confidence", 0.0)
            ti_reasoning = ti_result.get("reasoning", [])
            
            if ti_classification != "UNKNOWN":
                # Prepend indicatore TI-based
                ti_reasoning.insert(0, f"[TI-based: {ti_signals['ti_hits_count']} hits]")
                return ti_classification, ti_confidence, ti_reasoning
                
    except Exception as e:
        import logging
        logging.getLogger(__name__).warning(f"[Classifier] TI rules error, fallback behavioral: {e}")
    
    # ═══════════════════════════════════════════
    # FASE 2: REGOLE COMPORTAMENTALI (fallback)
    # ═══════════════════════════════════════════
    total_sessions = analysis.get("total_sessions", 0)
    unique_ports = analysis.get("unique_ports_count", 0)
    unique_ja3 = analysis.get("unique_ja3_count", 0)
    severity_counts = analysis.get("severity_counts", {})
    provider_counts = analysis.get("provider_counts", {})
    
    high_severity = severity_counts.get("CRITICAL", 0) + severity_counts.get("HIGH", 0)
    
    # Regola 1: CLOUD NOISE
    cloud_providers = {"amazon", "aws", "azure", "microsoft", "google", "gcp", "cloudflare", "digitalocean"}
    is_cloud = any(any(cp in p.lower() for cp in cloud_providers) for p in provider_counts.keys())
    
    if is_cloud and high_severity == 0 and total_sessions < 5:
        return "CLOUD_NOISE", 0.7, ["Provider cloud, bassa severity, poche sessioni"]
    
    # Regola 2: SCANNER (molte porte, pochi JA3, bassa severity)
    if unique_ports > 10 and unique_ja3 < 3 and high_severity < total_sessions * 0.3:
        return "SCANNER", 0.8, [f"Scanning su {unique_ports} porte diverse"]
    
    # Regola 3: BRUTEFORCE (poca porte, molte sessioni, porta comune)
    common_bruteforce_ports = {22, 3389, 21, 23, 3306, 5432, 1433, 6379, 27017}
    if unique_ports <= 3 and total_sessions > 5:
        # Controlla se ci sono porte comuni brute force
        try:
            port_list = list(analysis.get("unique_ports", []))
            if any(p in common_bruteforce_ports for p in port_list):
                return "BRUTEFORCE", 0.85, [f"Bruteforce su {len(port_list)} porta/e, {total_sessions} sessioni"]
        except:
            pass
    
    # Regola 4: BOTNET (molte sessioni, JA3 consistente)
    if total_sessions > 20 and unique_ja3 <= 5:
        return "BOTNET", 0.8, [f"Botnet: {total_sessions} sessioni, {unique_ja3} JA3 unici"]
    
    # Regola 5: C2/RAT (JA3 multipli, alta severity)
    if unique_ja3 > 3 and high_severity > total_sessions * 0.5:
        return "C2_RAT", 0.75, ["Comportamento C2/RAT: JA3 multipli, alta severity"]
    
    # Regola 6: APT-LIKE (alta severity, lunga durata)
    if high_severity > 5 and analysis.get("time_span_days", 0) > 30:
        return "APT_LIKE", 0.7, ["Comportamento APT: alta persistenza, alta severity"]
    
    # Regola 7: BRUTEFORCE leggero (meno sessioni ma pattern chiaro)
    if unique_ports == 1 and total_sessions >= 3:
        try:
            port_list = list(analysis.get("unique_ports", []))
            if port_list and port_list[0] in common_bruteforce_ports:
                return "BRUTEFORCE", 0.7, [f"Bruteforce ripetuto su porta {port_list[0]}"]
        except:
            pass
    
    # Regola 8: BOTNET leggero
    if total_sessions >= 10 and unique_ja3 <= 2:
        return "BOTNET", 0.6, [f"Botnet probabile: {total_sessions} sessioni, {unique_ja3} JA3"]
    
    # Regola 9: SCANNER leggero
    if unique_ports > 5:
        return "SCANNER", 0.6, [f"Scanner probabile: {unique_ports} porte"]
    
    # Default: UNKNOWN
    return "UNKNOWN", 0.3, ["Pattern non riconosciuto o dati insufficienti"]


def update_actor_classification(actor_id: str) -> bool:
    """
    Classifica e aggiorna classificazione nel database.
    Aggiorna anche ti_hits_count se la classificazione è TI-based.
    """
    try:
        result = classify_actor(actor_id)

        if "error" in result:
            return False

        # Conta TI hits dal reasoning
        reasoning = result.get("reasoning", [])
        ti_hits = 0
        for r in reasoning:
            r_str = str(r)
            if "[TI-based:" in r_str:
                # Estrai numero da "[TI-based: X hits]"
                import re as _re
                match = _re.search(r'\[TI-based:\s*(\d+)\s*hits?\]', r_str)
                if match:
                    ti_hits = int(match.group(1))
                break

        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()

        cur.execute("""
            UPDATE threat_actors
            SET classification = ?, ti_hits_count = ?
            WHERE actor_id = ?
        """, (result["classification"], ti_hits, actor_id))

        conn.commit()
        conn.close()

        logger.info(f"[Classifier] Updated {actor_id}: {result['classification']} (conf: {result['confidence']}, TI hits: {ti_hits})")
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

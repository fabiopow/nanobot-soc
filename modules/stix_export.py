"""
STIX 2.1 Export Engine - FASE 27 (Step 1)

Esporta IOC in formato STIX 2.1 Bundle standard OASIS.

Features:
- Mapping IOC → STIX 2.1 Indicator objects
- Filtri: tipo IOC, source, confidence, date range
- Genera STIX Bundle JSON
- API: GET /api/ti/stix/export

STIX 2.1 Objects usati:
- Indicator (per IOC)
- Identity (per source/organization)
- Marking Definition (TLP)
"""

import json
import logging
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional
from pathlib import Path

logger = logging.getLogger("stix_export")

# STIX 2.1 constants
STIX_VERSION = "2.1"
TLP_WHITE = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
TLP_GREEN = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
TLP_AMBER = "marking-definition--f88d31f6-486f-44da-b317-01333bde47de"
TLP_RED = "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed"

# Mapping confidence score → TLP
CONFIDENCE_TO_TLP = {
    (0.0, 0.4): TLP_WHITE,
    (0.4, 0.7): TLP_GREEN,
    (0.7, 0.9): TLP_AMBER,
    (0.9, 1.0): TLP_RED
}

# Mapping IOC type → STIX pattern
IOC_TYPE_MAPPING = {
    'ip': "[ipv4-addr:value = '{}']",
    'domain': "[domain-name:value = '{}']",
    'url': "[url:value = '{}']",
    'hash_sha256': "[file:hashes.'SHA-256' = '{}']",
    'hash_sha1': "[file:hashes.'SHA-1' = '{}']",
    'hash_md5': "[file:hashes.'MD5' = '{}']"
}


class STIXExportEngine:
    """Engine per esportare IOC in formato STIX 2.1"""

    def __init__(self):
        from modules.ti_feed_aggregator import _get_conn
        self.get_ti_conn = _get_conn

    def export_stix_bundle(self, 
                          ioc_types: Optional[List[str]] = None,
                          sources: Optional[List[str]] = None,
                          min_confidence: float = 0.0,
                          max_age_days: Optional[int] = None,
                          limit: int = 10000) -> Dict[str, Any]:
        """
        Esporta IOC in formato STIX 2.1 Bundle.
        
        Args:
            ioc_types: lista tipi IOC da esportare (None = tutti)
            sources: lista fonti da esportare (None = tutte)
            min_confidence: confidence score minimo (0.0-1.0)
            max_age_days: max età IOC in giorni (None = tutti)
            limit: max numero IOC
            
        Returns:
            dict con STIX Bundle JSON
        """
        try:
            from stix2 import v21
            
            # Recupera IOC dal DB
            iocs = self._fetch_iocs(ioc_types, sources, min_confidence, max_age_days, limit)
            
            if not iocs:
                logger.warning("[STIX_EXPORT] Nessun IOC trovato con i filtri specificati")
                return self._empty_bundle()
            
            # Crea STIX objects
            bundle_objects = []
            
            # 1. Identity (organizzazione che genera il feed)
            identity = self._create_identity()
            bundle_objects.append(identity)
            
            # 2. Marking Definitions (TLP)
            bundle_objects.extend(self._create_marking_definitions())
            
            # 3. Indicators (IOC)
            for ioc in iocs:
                indicator = self._create_indicator(ioc, identity['id'])
                if indicator:
                    bundle_objects.append(indicator)
            
            # Crea Bundle
            bundle = v21.Bundle(objects=bundle_objects)
            
            # Converti a dict
            bundle_dict = json.loads(bundle.serialize())
            
            logger.info(f"[STIX_EXPORT] Bundle generato: {len(iocs)} IOC, {len(bundle_objects)} oggetti totali")
            
            return bundle_dict
            
        except Exception as e:
            logger.error(f"[STIX_EXPORT] Errore generazione bundle: {e}")
            import traceback
            traceback.print_exc()
            return self._empty_bundle()

    def _fetch_iocs(self, ioc_types, sources, min_confidence, max_age_days, limit) -> List[Dict]:
        """Recupera IOC dal DB con filtri"""
        conn = self.get_ti_conn()
        cursor = conn.cursor()
        
        # Costruisci query con filtri
        query = "SELECT ioc_value, ioc_type, source, confidence, tags, threat_type, first_seen, last_seen FROM ioc WHERE confidence >= ?"
        params = [min_confidence]
        
        if ioc_types:
            placeholders = ','.join(['?' for _ in ioc_types])
            query += f" AND ioc_type IN ({placeholders})"
            params.extend(ioc_types)
        
        if sources:
            placeholders = ','.join(['?' for _ in sources])
            query += f" AND source IN ({placeholders})"
            params.extend(sources)
        
        if max_age_days:
            cutoff = (datetime.now(timezone.utc) - __import__('datetime').timedelta(days=max_age_days)).isoformat()
            query += " AND last_seen >= ?"
            params.append(cutoff)
        
        query += " ORDER BY confidence DESC, last_seen DESC LIMIT ?"
        params.append(limit)
        
        cursor.execute(query, params)
        
        iocs = []
        for row in cursor.fetchall():
            iocs.append({
                'ioc_value': row[0],
                'ioc_type': row[1],
                'source': row[2],
                'confidence': row[3],
                'tags': json.loads(row[4]) if row[4] else [],
                'threat_type': row[5],
                'first_seen': row[6],
                'last_seen': row[7]
            })
        
        conn.close()
        return iocs

    def _create_identity(self) -> Dict:
        """Crea STIX Identity object (organizzazione)"""
        from stix2 import v21
        
        identity = v21.Identity(
            name="Nanobot SOC",
            identity_class="organization",
            description="AI-Powered Security Operations Center",
            contact_information="https://github.com/nanobot-soc"
        )
        
        return json.loads(identity.serialize())

    def _create_marking_definitions(self) -> List[Dict]:
        """Crea STIX Marking Definitions (TLP)"""
        # TLP markings sono già definiti in STIX 2.1 spec, non serve crearli
        # Ritorna lista vuota (bundle referenzia TLP_WHITE/GREEN/AMBER/RED by ID)
        return []

    def _create_indicator(self, ioc: Dict, identity_id: str) -> Optional[Dict]:
        """Crea STIX Indicator object da IOC"""
        try:
            from stix2 import v21
            
            # Pattern STIX
            pattern_template = IOC_TYPE_MAPPING.get(ioc['ioc_type'])
            if not pattern_template:
                logger.warning(f"[STIX_EXPORT] Tipo IOC non supportato: {ioc['ioc_type']}")
                return None
            
            pattern = pattern_template.format(ioc['ioc_value'])
            
            # TLP based on confidence
            tlp_marking = TLP_WHITE
            for (min_conf, max_conf), marking in CONFIDENCE_TO_TLP.items():
                if min_conf <= ioc['confidence'] < max_conf:
                    tlp_marking = marking
                    break
            
            # Labels (threat type)
            labels = []
            if ioc['threat_type']:
                labels.append(ioc['threat_type'])
            else:
                labels.append("malicious-activity")
            
            # External references (source)
            external_refs = [
                {
                    "source_name": ioc['source'],
                    "description": f"Threat Intelligence feed: {ioc['source']}"
                }
            ]
            
            # Parse valid_from timestamp
            from datetime import datetime as dt
            valid_from_ts = ioc.get('first_seen')
            if valid_from_ts:
                try:
                    # Parse ISO timestamp e converti in oggetto datetime
                    if valid_from_ts.endswith('Z'):
                        valid_from_ts = valid_from_ts[:-1] + '+00:00'
                    # Rimuovi microsecondi se presenti (stix2 non li supporta bene)
                    if '.' in valid_from_ts:
                        base, rest = valid_from_ts.split('.', 1)
                        if '+' in rest:
                            micros, tz = rest.split('+', 1)
                            valid_from_ts = base + '+' + tz
                        elif '-' in rest:
                            # Gestisci caso negativo (raro)
                            micros, tz = rest.split('-', 1)
                            valid_from_ts = base + '-' + tz
                        else:
                            valid_from_ts = base
                    valid_from_ts = dt.fromisoformat(valid_from_ts)
                except Exception:
                    valid_from_ts = dt.now(timezone.utc)
            else:
                valid_from_ts = dt.now(timezone.utc)
            
            # Create Indicator
            indicator = v21.Indicator(
                pattern=pattern,
                pattern_type="stix",
                valid_from=valid_from_ts,
                labels=labels,
                confidence=int(ioc['confidence'] * 100),
                created_by_ref=identity_id,
                object_marking_refs=[tlp_marking],
                external_references=external_refs
            )
            
            return json.loads(indicator.serialize())
            
        except Exception as e:
            logger.error(f"[STIX_EXPORT] Errore creazione indicator: {e}")
            return None

    def _empty_bundle(self) -> Dict[str, Any]:
        """Ritorna STIX Bundle vuoto"""
        return {
            "type": "bundle",
            "id": "bundle--" + __import__('uuid').uuid4().__str__(),
            "objects": []
        }

    def get_export_stats(self) -> Dict[str, Any]:
        """Ritorna statistiche IOC disponibili per export"""
        conn = self.get_ti_conn()
        cursor = conn.cursor()
        
        # Totale IOC
        cursor.execute("SELECT COUNT(*) FROM ioc")
        total_iocs = cursor.fetchone()[0]
        
        # Per tipo
        cursor.execute("SELECT ioc_type, COUNT(*) FROM ioc GROUP BY ioc_type")
        by_type = dict(cursor.fetchall())
        
        # Per source
        cursor.execute("SELECT source, COUNT(*) FROM ioc GROUP BY source")
        by_source = dict(cursor.fetchall())
        
        # Confidence distribution
        cursor.execute("""
            SELECT 
                CASE 
                    WHEN confidence >= 0.9 THEN 'HIGH (>=0.9)'
                    WHEN confidence >= 0.7 THEN 'MEDIUM (>=0.7)'
                    WHEN confidence >= 0.4 THEN 'LOW (>=0.4)'
                    ELSE 'VERY LOW (<0.4)'
                END as confidence_level,
                COUNT(*) as count
            FROM ioc
            GROUP BY confidence_level
        """)
        confidence_dist = dict(cursor.fetchall())
        
        conn.close()
        
        return {
            'total_iocs': total_iocs,
            'by_type': by_type,
            'by_source': by_source,
            'confidence_distribution': confidence_dist,
            'supported_ioc_types': list(IOC_TYPE_MAPPING.keys())
        }




    # ═══════════════════════════════════════════════════════════════
    # FASE 27 Step 5: STIX Import
    # ═══════════════════════════════════════════════════════════════
    
    def import_stix_bundle(self, bundle_json: Dict, source: str = "stix_import") -> Dict[str, Any]:
        """
        Importa STIX Bundle nel database IOC locale.
        
        Args:
            bundle_json: STIX Bundle dict
            source: nome source per tracciamento
        
        Returns:
            dict con statistiche import
        """
        from modules.ti_feed_aggregator import _get_conn, _upsert_ioc
        
        if bundle_json.get("type") != "bundle":
            return {"error": "Invalid STIX bundle", "imported": 0}
        
        objects = bundle_json.get("objects", [])
        
        conn = _get_conn()
        imported = 0
        errors = 0
        
        try:
            for obj in objects:
                if obj.get("type") != "indicator":
                    continue
                
                try:
                    # Estrai pattern STIX
                    pattern = obj.get("pattern", "")
                    pattern_type = obj.get("pattern_type", "stix")
                    
                    if pattern_type != "stix":
                        errors += 1
                        continue
                    
                    # Parsa pattern STIX per estrarre valore e tipo
                    ioc_value, ioc_type = self._parse_stix_pattern(pattern)
                    
                    if not ioc_value or not ioc_type:
                        errors += 1
                        continue
                    
                    # Confidence (0-100 in STIX, converti a 0.0-1.0)
                    confidence = obj.get("confidence", 50) / 100.0
                    
                    # Tags da labels
                    tags = obj.get("labels", [])
                    
                    # Threat type da external references
                    threat_type = ""
                    for ref in obj.get("external_references", []):
                        if ref.get("source_name") != source:
                            threat_type = ref.get("description", "")
                            break
                    
                    # Upsert IOC
                    if _upsert_ioc(conn, ioc_value, ioc_type, source, confidence,
                                  tags[:5], threat_type):
                        imported += 1
                
                except Exception as e:
                    logger.error(f"[STIX_IMPORT] Errore parsing indicator: {e}")
                    errors += 1
            
            conn.commit()
            logger.info(f"[STIX_IMPORT] Importato {imported} IOC, {errors} errori")
            
            return {
                "status": "success",
                "imported": imported,
                "errors": errors,
                "source": source
            }
        
        except Exception as e:
            logger.error(f"[STIX_IMPORT] Errore generale: {e}")
            return {"error": str(e), "imported": imported, "errors": errors}
        finally:
            conn.close()
    
    def _parse_stix_pattern(self, pattern: str) -> tuple:
        """Parsa pattern STIX per estrarre valore e tipo IOC"""
        # Pattern STIX esempi:
        # [ipv4-addr:value = '8.8.8.8']
        # [domain-name:value = 'example.com']
        # [url:value = 'http://...']
        # [file:hashes.'SHA-256' = 'abc123...']
        
        pattern_lower = pattern.lower()
        
        # Estrai valore tra apici
        import re
        value_match = re.search(r"'([^']+)'", pattern)
        if not value_match:
            return None, None
        
        value = value_match.group(1)
        
        # Determina tipo
        if "ipv4-addr" in pattern_lower or "ipv6-addr" in pattern_lower:
            return value, "ip"
        elif "domain-name" in pattern_lower:
            return value, "domain"
        elif "url:value" in pattern_lower:
            return value, "url"
        elif "sha-256" in pattern_lower:
            return value, "hash_sha256"
        elif "sha-1" in pattern_lower:
            return value, "hash_sha1"
        elif "md5" in pattern_lower:
            return value, "hash_md5"
        
        return None, None

# Singleton
_stix_export = None

def get_stix_export():
    """Ritorna istanza singleton del STIX export engine"""
    global _stix_export
    if _stix_export is None:
        _stix_export = STIXExportEngine()
    return _stix_export


if __name__ == "__main__":
    # Test CLI
    import sys
    sys.path.insert(0, '/opt/nanobot')
    engine = get_stix_export()

    print("📤 STIX 2.1 Export Engine - Test")
    print("=" * 60)

    # Stats
    print("\n📊 Statistiche IOC disponibili:")
    stats = engine.get_export_stats()
    print(f"   Totale IOC: {stats['total_iocs']}")
    print(f"   Per tipo: {stats['by_type']}")
    print(f"   Per source: {stats['by_source']}")
    print(f"   Confidence: {stats['confidence_distribution']}")

    # Test export (IP con confidence alta)
    print("\n🔍 Test export STIX (IP, confidence>=0.7, limit=5)...")
    bundle = engine.export_stix_bundle(
        ioc_types=['ip'],
        min_confidence=0.7,
        limit=5
    )
    
    print(f"   Bundle ID: {bundle['id']}")
    print(f"   Oggetti totali: {len(bundle['objects'])}")
    
    # Mostra primo indicator
    indicators = [obj for obj in bundle['objects'] if obj.get('type') == 'indicator']
    if indicators:
        print(f"\n   Primo indicator:")
        ind = indicators[0]
        print(f"      Pattern: {ind['pattern']}")
        print(f"      Confidence: {ind['confidence']}")
        print(f"      Valid from: {ind['valid_from']}")

    # Salva bundle per verifica
    with open('/tmp/stix_test_bundle.json', 'w') as f:
        json.dump(bundle, f, indent=2)
    print(f"\n✅ Bundle salvato in /tmp/stix_test_bundle.json ({len(json.dumps(bundle))} bytes)")

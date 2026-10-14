"""
TAXII 2.1 Server - FASE 27 (Step 2)

Implementa TAXII 2.1 API per distribuzione feed Threat Intelligence.

Endpoints:
- GET /taxii2/ - Discovery (server info)
- GET /taxii2/api-root - API Root info
- GET /taxii2/collections/ - List Collections
- GET /taxii2/collections/{id}/ - Collection info
- GET /taxii2/collections/{id}/objects - Get Objects (STIX bundle)

Autenticazione: API key (header X-API-Key o query param)
"""

import json
import logging
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional
from pathlib import Path

logger = logging.getLogger("taxii_server")

# TAXII 2.1 Constants
TAXII_VERSION = "2.1"
TAXII_CONTENT_TYPE = "application/taxii+json;version=2.1"

# API Key per autenticazione (in produzione usare secrets/env vars)
DEFAULT_API_KEY = "nanobot-taxii-2026-secure-key"


class TAXIIServer:
    """TAXII 2.1 Server implementation"""

    def __init__(self):
        from modules.stix_export import get_stix_export
        from modules.ti_feed_aggregator import _get_conn
        
        self.stix_export = get_stix_export()
        self.get_ti_conn = _get_conn
        self.api_key = DEFAULT_API_KEY
        
        # Collections (una per source)
        self.collections = self._build_collections()

    def _build_collections(self) -> List[Dict]:
        """Costruisce lista collections (una per source TI)"""
        conn = self.get_ti_conn()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT source, COUNT(*) as count, MAX(last_seen) as last_update
            FROM ioc
            GROUP BY source
        """)
        
        collections = []
        for row in cursor.fetchall():
            source, count, last_update = row
            
            collection = {
                "id": source.replace("_", "-"),  # TAXII ID format: no underscores
                "title": f"{source.upper()} Feed",
                "description": f"Threat Intelligence feed from {source}",
                "can_read": True,
                "can_write": False,
                "media_types": [TAXII_CONTENT_TYPE],
                "ioc_count": count,
                "last_update": last_update or datetime.now(timezone.utc).isoformat()
            }
            collections.append(collection)
        
        conn.close()
        return collections

    def validate_api_key(self, api_key: str) -> bool:
        """Valida API key per autenticazione"""
        return api_key == self.api_key

    def get_discovery(self) -> Dict[str, Any]:
        """TAXII Discovery endpoint (/taxii2/)"""
        return {
            "title": "Nanobot SOC TAXII Server",
            "description": "Threat Intelligence Sharing via TAXII 2.1",
            "contact": "admin@nanobot-soc.local",
            "default": "/taxii2/api-root",
            "api_roots": ["/taxii2/api-root"]
        }

    def get_api_root(self) -> Dict[str, Any]:
        """TAXII API Root info (/taxii2/api-root)"""
        return {
            "title": "Nanobot TI API Root",
            "description": "API Root for Threat Intelligence Collections",
            "versions": [TAXII_VERSION],
            "max_content_length": 10 * 1024 * 1024  # 10 MB
        }

    def get_collections(self) -> Dict[str, Any]:
        """List Collections (/taxii2/collections/)"""
        return {
            "collections": self.collections
        }

    def get_collection(self, collection_id: str) -> Optional[Dict[str, Any]]:
        """Get Collection info (/taxii2/collections/{id}/)"""
        for coll in self.collections:
            if coll["id"] == collection_id:
                return coll
        return None

    def get_objects(self, collection_id: str, 
                   limit: int = 1000,
                   min_confidence: float = 0.5) -> Optional[Dict[str, Any]]:
        """Get Objects from Collection (/taxii2/collections/{id}/objects)"""
        # Trova collection
        collection = self.get_collection(collection_id)
        if not collection:
            return None
        
        # Converti collection ID back to source name
        source = collection_id.replace("-", "_")
        
        # Export STIX bundle per questa collection
        bundle = self.stix_export.export_stix_bundle(
            sources=[source],
            min_confidence=min_confidence,
            limit=limit
        )
        
        # Aggiungi metadata TAXII
        bundle["more"] = False  # No pagination for now
        bundle["next"] = None
        
        return bundle


# Singleton
_taxii_server = None

def get_taxii_server():
    """Ritorna istanza singleton del TAXII server"""
    global _taxii_server
    if _taxii_server is None:
        _taxii_server = TAXIIServer()
    return _taxii_server


if __name__ == "__main__":
    # Test CLI
    import sys
    sys.path.insert(0, '/opt/nanobot')
    
    server = get_taxii_server()

    print("📡 TAXII 2.1 Server - Test")
    print("=" * 60)

    # Test Discovery
    print("\n🔍 Discovery:")
    discovery = server.get_discovery()
    print(f"   Title: {discovery['title']}")
    print(f"   API Roots: {discovery['api_roots']}")

    # Test API Root
    print("\n📂 API Root:")
    api_root = server.get_api_root()
    print(f"   Title: {api_root['title']}")
    print(f"   Versions: {api_root['versions']}")

    # Test Collections
    print("\n📋 Collections:")
    collections = server.get_collections()
    for coll in collections['collections']:
        print(f"   • {coll['id']}: {coll['ioc_count']} IOC (last: {coll['last_update'][:10]})")

    # Test Get Objects
    if collections['collections']:
        first_coll = collections['collections'][0]
        print(f"\n📦 Get Objects from {first_coll['id']} (limit=3):")
        objects = server.get_objects(first_coll['id'], limit=3)
        if objects:
            print(f"   Bundle ID: {objects['id']}")
            print(f"   Objects: {len(objects['objects'])}")
            indicators = [o for o in objects['objects'] if o.get('type') == 'indicator']
            print(f"   Indicators: {len(indicators)}")

    # Test API Key validation
    print("\n🔐 API Key Validation:")
    print(f"   Valid key: {server.validate_api_key(DEFAULT_API_KEY)}")
    print(f"   Invalid key: {server.validate_api_key('wrong-key')}")

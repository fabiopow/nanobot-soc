"""
SOAR Playbook Marketplace Engine - FASE 30 (Step 1)

Engine per marketplace playbooks SOAR:
- Registrazione playbooks con metadata (autore, versione, tags)
- Sistema rating/reviews (stelle + commenti)
- Download/install tracking
- Search/filter avanzato

Database: SQLite /opt/nanobot/data/marketplace.db

Tabelle:
- marketplace_playbooks: catalogo playbooks
- marketplace_reviews: recensioni e rating
- marketplace_downloads: tracking download/install
"""

import sqlite3
import json
import logging
import hashlib
import re
import yaml
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional
from pathlib import Path

logger = logging.getLogger("marketplace_engine")

DB_PATH = "/opt/nanobot/data/marketplace.db"
PLAYBOOKS_DIR = Path("/opt/nanobot/playbooks")


class MarketplaceEngine:
    """Engine per SOAR Playbook Marketplace"""

    def __init__(self):
        self.db_path = DB_PATH
        self.playbooks_dir = PLAYBOOKS_DIR
        self._init_db()

    def _init_db(self):
        """Inizializza database con tabelle necessarie"""
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Tabella marketplace_playbooks (catalogo playbooks)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS marketplace_playbooks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                playbook_id TEXT UNIQUE NOT NULL,
                filename TEXT NOT NULL,
                name TEXT NOT NULL,
                description TEXT DEFAULT '',
                author TEXT DEFAULT 'Unknown',
                version TEXT DEFAULT '1.0.0',
                category TEXT DEFAULT 'general',
                tags TEXT DEFAULT '[]',
                rating_avg REAL DEFAULT 0.0,
                rating_count INTEGER DEFAULT 0,
                download_count INTEGER DEFAULT 0,
                install_count INTEGER DEFAULT 0,
                is_official INTEGER DEFAULT 0,
                is_active INTEGER DEFAULT 1,
                file_hash TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                metadata TEXT DEFAULT '{}'
            )
        """)

        # Tabella marketplace_reviews (recensioni)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS marketplace_reviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                playbook_id TEXT NOT NULL,
                user_id TEXT DEFAULT 'anonymous',
                rating INTEGER NOT NULL CHECK(rating >= 1 AND rating <= 5),
                title TEXT,
                comment TEXT,
                is_verified INTEGER DEFAULT 0,
                helpful_count INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (playbook_id) REFERENCES marketplace_playbooks(playbook_id)
            )
        """)

        # Tabella marketplace_downloads (tracking download/install)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS marketplace_downloads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                playbook_id TEXT NOT NULL,
                user_id TEXT DEFAULT 'anonymous',
                action TEXT NOT NULL,  -- 'download' or 'install'
                ip_address TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (playbook_id) REFERENCES marketplace_playbooks(playbook_id)
            )
        """)

        # Indici per performance
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_playbooks_id ON marketplace_playbooks(playbook_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_playbooks_category ON marketplace_playbooks(category)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_playbooks_rating ON marketplace_playbooks(rating_avg)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_playbooks_downloads ON marketplace_playbooks(download_count)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_reviews_playbook ON marketplace_reviews(playbook_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_downloads_playbook ON marketplace_downloads(playbook_id)")

        conn.commit()
        conn.close()
        logger.info("[MARKETPLACE] Database inizializzato")

    # ═══════════════════════════════════════════════════════════════
    # Playbook Registration
    # ═══════════════════════════════════════════════════════════════

    def register_playbook(self, filename: str, name: str, description: str = "",
                         author: str = "Unknown", version: str = "1.0.0",
                         category: str = "general", tags: List[str] = None,
                         is_official: bool = False) -> Dict[str, Any]:
        """Registra un playbook nel marketplace"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Genera playbook_id univoco
        playbook_id = hashlib.md5(filename.encode()).hexdigest()[:12]

        # Calcola file hash se file esiste
        file_hash = None
        file_path = self.playbooks_dir / filename
        if file_path.exists():
            file_hash = hashlib.sha256(file_path.read_bytes()).hexdigest()

        now = datetime.now(timezone.utc).isoformat()

        # Insert o update
        cursor.execute("""
            INSERT OR REPLACE INTO marketplace_playbooks 
            (playbook_id, filename, name, description, author, version, category,
             tags, file_hash, is_official, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            playbook_id, filename, name, description, author, version, category,
            json.dumps(tags or []), file_hash, int(is_official), now, now
        ))

        conn.commit()
        conn.close()

        logger.info(f"[MARKETPLACE] Playbook registrato: {name} ({playbook_id})")
        return {
            'playbook_id': playbook_id,
            'name': name,
            'filename': filename,
            'status': 'registered'
        }

    def register_existing_playbooks(self) -> Dict[str, Any]:
        """Registra automaticamente tutti i playbooks esistenti nella directory"""
        if not self.playbooks_dir.exists():
            return {'registered': 0, 'error': 'Directory playbooks non trovata'}

        registered = 0
        errors = 0

        for yaml_file in self.playbooks_dir.glob("*.yml"):
            try:
                # Leggi YAML per estrarre metadata
                with open(yaml_file, 'r') as f:
                    playbook_data = yaml.safe_load(f)

                # Estrai metadata dal YAML
                name = playbook_data.get('name', yaml_file.stem)
                description = playbook_data.get('description', '')
                author = playbook_data.get('author', 'Unknown')
                version = playbook_data.get('version', '1.0.0')
                category = playbook_data.get('category', 'general')
                tags = playbook_data.get('tags', [])

                # Registra
                self.register_playbook(
                    filename=yaml_file.name,
                    name=name,
                    description=description,
                    author=author,
                    version=version,
                    category=category,
                    tags=tags,
                    is_official=True  # Playbooks locali sono ufficiali
                )
                registered += 1

            except Exception as e:
                logger.error(f"[MARKETPLACE] Errore registrazione {yaml_file}: {e}")
                errors += 1

        logger.info(f"[MARKETPLACE] Auto-registrazione completata: {registered} playbooks")
        return {
            'registered': registered,
            'errors': errors,
            'total': len(list(self.playbooks_dir.glob("*.yml")))
        }

    # ═══════════════════════════════════════════════════════════════
    # Rating System
    # ═══════════════════════════════════════════════════════════════

    def rate_playbook(self, playbook_id: str, rating: int, user_id: str = "anonymous",
                     title: str = "", comment: str = "") -> Dict[str, Any]:
        """Aggiungi rating e recensione a un playbook"""
        if rating < 1 or rating > 5:
            return {'error': 'Rating deve essere tra 1 e 5'}

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Verifica che playbook esista
        cursor.execute("SELECT id FROM marketplace_playbooks WHERE playbook_id = ?", (playbook_id,))
        if not cursor.fetchone():
            conn.close()
            return {'error': 'Playbook non trovato'}

        # Inserisci review
        cursor.execute("""
            INSERT INTO marketplace_reviews 
            (playbook_id, user_id, rating, title, comment)
            VALUES (?, ?, ?, ?, ?)
        """, (playbook_id, user_id, rating, title, comment))

        # Aggiorna rating medio
        cursor.execute("""
            UPDATE marketplace_playbooks 
            SET rating_avg = (SELECT AVG(rating) FROM marketplace_reviews WHERE playbook_id = ?),
                rating_count = rating_count + 1,
                updated_at = ?
            WHERE playbook_id = ?
        """, (playbook_id, datetime.now(timezone.utc).isoformat(), playbook_id))

        conn.commit()
        conn.close()

        logger.info(f"[MARKETPLACE] Rating aggiunto: playbook={playbook_id}, rating={rating}")
        return {
            'playbook_id': playbook_id,
            'rating': rating,
            'status': 'review_added'
        }

    def get_reviews(self, playbook_id: str, limit: int = 20) -> List[Dict]:
        """Recupera recensioni per un playbook"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id, user_id, rating, title, comment, is_verified, helpful_count, created_at
            FROM marketplace_reviews
            WHERE playbook_id = ?
            ORDER BY created_at DESC
            LIMIT ?
        """, (playbook_id, limit))

        reviews = []
        for row in cursor.fetchall():
            reviews.append({
                'id': row[0],
                'user_id': row[1],
                'rating': row[2],
                'title': row[3],
                'comment': row[4],
                'is_verified': bool(row[5]),
                'helpful_count': row[6],
                'created_at': row[7]
            })

        conn.close()
        return reviews

    # ═══════════════════════════════════════════════════════════════
    # Download/Install Tracking
    # ═══════════════════════════════════════════════════════════════

    def track_download(self, playbook_id: str, user_id: str = "anonymous",
                      ip_address: str = None, action: str = "download") -> bool:
        """Traccia download/install di un playbook"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Inserisci tracking
        cursor.execute("""
            INSERT INTO marketplace_downloads 
            (playbook_id, user_id, action, ip_address)
            VALUES (?, ?, ?, ?)
        """, (playbook_id, user_id, action, ip_address))

        # Aggiorna contatore
        if action == 'download':
            cursor.execute("""
                UPDATE marketplace_playbooks 
                SET download_count = download_count + 1
                WHERE playbook_id = ?
            """, (playbook_id,))
        elif action == 'install':
            cursor.execute("""
                UPDATE marketplace_playbooks 
                SET install_count = install_count + 1
                WHERE playbook_id = ?
            """, (playbook_id,))

        conn.commit()
        conn.close()
        return True

    # ═══════════════════════════════════════════════════════════════
    # Search & Filter
    # ═══════════════════════════════════════════════════════════════

    def search_playbooks(self, query: str = "", category: str = None,
                        min_rating: float = None, sort_by: str = "rating",
                        limit: int = 50) -> List[Dict]:
        """Cerca playbooks con filtri"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        query_sql = """
            SELECT playbook_id, filename, name, description, author, version,
                   category, tags, rating_avg, rating_count, download_count,
                   install_count, is_official, created_at
            FROM marketplace_playbooks
            WHERE is_active = 1
        """
        params = []

        # Filtri
        if query:
            query_sql += " AND (name LIKE ? OR description LIKE ? OR author LIKE ?)"
            search_term = f"%{query}%"
            params.extend([search_term, search_term, search_term])

        if category:
            query_sql += " AND category = ?"
            params.append(category)

        if min_rating is not None:
            query_sql += " AND rating_avg >= ?"
            params.append(min_rating)

        # Ordinamento
        if sort_by == "rating":
            query_sql += " ORDER BY rating_avg DESC"
        elif sort_by == "downloads":
            query_sql += " ORDER BY download_count DESC"
        elif sort_by == "newest":
            query_sql += " ORDER BY created_at DESC"
        else:
            query_sql += " ORDER BY name ASC"

        query_sql += " LIMIT ?"
        params.append(limit)

        cursor.execute(query_sql, params)

        playbooks = []
        for row in cursor.fetchall():
            playbooks.append({
                'playbook_id': row[0],
                'filename': row[1],
                'name': row[2],
                'description': row[3],
                'author': row[4],
                'version': row[5],
                'category': row[6],
                'tags': json.loads(row[7]) if row[7] else [],
                'rating_avg': row[8],
                'rating_count': row[9],
                'download_count': row[10],
                'install_count': row[11],
                'is_official': bool(row[12]),
                'created_at': row[13]
            })

        conn.close()
        return playbooks

    def get_playbook(self, playbook_id: str) -> Optional[Dict]:
        """Recupera dettaglio di un playbook"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT playbook_id, filename, name, description, author, version,
                   category, tags, rating_avg, rating_count, download_count,
                   install_count, is_official, file_hash, created_at, updated_at
            FROM marketplace_playbooks
            WHERE playbook_id = ?
        """, (playbook_id,))

        row = cursor.fetchone()
        conn.close()

        if not row:
            return None

        return {
            'playbook_id': row[0],
            'filename': row[1],
            'name': row[2],
            'description': row[3],
            'author': row[4],
            'version': row[5],
            'category': row[6],
            'tags': json.loads(row[7]) if row[7] else [],
            'rating_avg': row[8],
            'rating_count': row[9],
            'download_count': row[10],
            'install_count': row[11],
            'is_official': bool(row[12]),
            'file_hash': row[13],
            'created_at': row[14],
            'updated_at': row[15]
        }

    # ═══════════════════════════════════════════════════════════════
    # Statistics
    # ═══════════════════════════════════════════════════════════════

    def get_statistics(self) -> Dict[str, Any]:
        """Ritorna statistiche marketplace"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Totale playbooks
        cursor.execute("SELECT COUNT(*) FROM marketplace_playbooks WHERE is_active = 1")
        total_playbooks = cursor.fetchone()[0]

        # Rating medio globale
        cursor.execute("SELECT AVG(rating_avg) FROM marketplace_playbooks WHERE rating_count > 0")
        avg_rating = cursor.fetchone()[0] or 0

        # Totale downloads
        cursor.execute("SELECT SUM(download_count) FROM marketplace_playbooks")
        total_downloads = cursor.fetchone()[0] or 0

        # Totale installs
        cursor.execute("SELECT SUM(install_count) FROM marketplace_playbooks")
        total_installs = cursor.fetchone()[0] or 0

        # Top rated playbooks
        cursor.execute("""
            SELECT name, rating_avg, rating_count
            FROM marketplace_playbooks
            WHERE rating_count > 0
            ORDER BY rating_avg DESC
            LIMIT 5
        """)
        top_rated = [{'name': row[0], 'rating': row[1], 'count': row[2]} for row in cursor.fetchall()]

        # Most downloaded
        cursor.execute("""
            SELECT name, download_count
            FROM marketplace_playbooks
            ORDER BY download_count DESC
            LIMIT 5
        """)
        most_downloaded = [{'name': row[0], 'downloads': row[1]} for row in cursor.fetchall()]

        # Categories
        cursor.execute("""
            SELECT category, COUNT(*) as count
            FROM marketplace_playbooks
            GROUP BY category
            ORDER BY count DESC
        """)
        categories = {row[0]: row[1] for row in cursor.fetchall()}

        conn.close()

        return {
            'total_playbooks': total_playbooks,
            'avg_rating': round(avg_rating, 2),
            'total_downloads': total_downloads,
            'total_installs': total_installs,
            'top_rated': top_rated,
            'most_downloaded': most_downloaded,
            'categories': categories
        }




    # ═══════════════════════════════════════════════════════════════
    # FASE 30 Step 2: Import YAML + Validation
    # ═══════════════════════════════════════════════════════════════

    def import_playbook_yaml(self, yaml_content: str, filename: str = None,
                            author: str = "Imported", validate_only: bool = False) -> Dict[str, Any]:
        """
        Importa playbook da YAML content con validation e security checks.
        
        Args:
            yaml_content: contenuto YAML come stringa
            filename: nome file (opzionale)
            author: autore del playbook
            validate_only: se True valida solo senza salvare
        
        Returns:
            dict con risultato import
        """
        errors = []
        warnings = []

        # 1. Security check: YAML non deve contenere comandi pericolosi
        security_issues = self._security_check_yaml(yaml_content)
        if security_issues:
            errors.extend(security_issues)

        # 2. Parse YAML
        try:
            playbook_data = yaml.safe_load(yaml_content)
            if not playbook_data:
                errors.append("YAML vuoto o non valido")
                return {'success': False, 'errors': errors, 'warnings': warnings}
        except yaml.YAMLError as e:
            errors.append(f"Errore parsing YAML: {str(e)}")
            return {'success': False, 'errors': errors, 'warnings': warnings}

        # 3. Validazione struttura playbook
        structure_errors = self._validate_playbook_structure(playbook_data)
        errors.extend(structure_errors)

        # Se ci sono errori bloccanti, fallisci
        if errors:
            return {'success': False, 'errors': errors, 'warnings': warnings}

        # Se solo validate, ritorna OK
        if validate_only:
            return {
                'success': True,
                'errors': [],
                'warnings': warnings,
                'playbook_name': playbook_data.get('name', 'Unknown')
            }

        # 4. Genera filename se non fornito
        if not filename:
            name = playbook_data.get('name', 'imported_playbook')
            filename = f"{name.lower().replace(' ', '_')}.yml"

        # 5. Salva file YAML nella directory playbooks
        try:
            target_path = self.playbooks_dir / filename
            
            # Evita overwrite senza permesso
            if target_path.exists():
                # Aggiungi timestamp al nome per evitare collisioni
                timestamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
                filename = f"{timestamp}_{filename}"
                target_path = self.playbooks_dir / filename

            with open(target_path, 'w') as f:
                f.write(yaml_content)

        except Exception as e:
            errors.append(f"Errore salvataggio file: {str(e)}")
            return {'success': False, 'errors': errors, 'warnings': warnings}

        # 6. Registra nel marketplace
        name = playbook_data.get('name', filename)
        description = playbook_data.get('description', '')
        version = playbook_data.get('version', '1.0.0')
        category = playbook_data.get('category', 'general')
        tags = playbook_data.get('tags', [])

        result = self.register_playbook(
            filename=filename,
            name=name,
            description=description,
            author=author,
            version=version,
            category=category,
            tags=tags,
            is_official=False  # Playbooks importati non sono ufficiali
        )

        logger.info(f"[MARKETPLACE] Playbook importato: {name} ({result['playbook_id']})")
        return {
            'success': True,
            'errors': [],
            'warnings': warnings,
            'playbook_id': result['playbook_id'],
            'playbook_name': name,
            'filename': filename
        }

    def _security_check_yaml(self, yaml_content: str) -> List[str]:
        """Security check sul contenuto YAML (string-based, no regex)"""
        issues = []
        
        # Normalizza per check case-insensitive
        content_lower = yaml_content.lower()
        
        # Check patterns pericolosi (string-based per robustezza)
        if 'eval(' in content_lower or 'eval (' in content_lower:
            issues.append("CRITICAL: Uso di eval() non permesso")
        
        if 'exec(' in content_lower or 'exec (' in content_lower:
            issues.append("CRITICAL: Uso di exec() non permesso")
        
        if 'os.system(' in content_lower or 'os.system (' in content_lower:
            issues.append("CRITICAL: Uso di os.system() non permesso")
        
        if 'shell=true' in content_lower or 'shell = true' in content_lower:
            issues.append("CRITICAL: Subprocess shell=True non permesso")
        
        if '__import__(' in content_lower or '__import__ (' in content_lower:
            issues.append("HIGH: Dynamic import non permesso")
        
        if 'pickle.load' in content_lower or 'pickle.loads' in content_lower:
            issues.append("CRITICAL: Pickle deserialization non permessa")
        
        if '!!python/object' in content_lower:
            issues.append("CRITICAL: Python object tags non permessi in YAML")
        
        if '!!python/name' in content_lower:
            issues.append("CRITICAL: Python name tags non permessi in YAML")
        
        if 'subprocess' in content_lower and 'shell' in content_lower:
            issues.append("HIGH: Possibile subprocess con shell (verificare)")
        
        return issues
    def _validate_playbook_structure(self, playbook_data: Dict) -> List[str]:
        """Valida struttura playbook YAML"""
        errors = []

        # Campi obbligatori
        required_fields = ['name', 'trigger']
        for field in required_fields:
            if field not in playbook_data:
                errors.append(f"Campo obbligatorio mancante: {field}")

        # Name deve essere stringa non vuota
        if 'name' in playbook_data:
            if not isinstance(playbook_data['name'], str) or not playbook_data['name'].strip():
                errors.append("Campo 'name' deve essere una stringa non vuota")

        # Trigger deve essere presente
        if 'trigger' in playbook_data:
            trigger = playbook_data['trigger']
            if not isinstance(trigger, (str, dict)):
                errors.append("Campo 'trigger' deve essere stringa o dict")

        # Actions devono essere lista se presenti
        if 'actions' in playbook_data:
            if not isinstance(playbook_data['actions'], list):
                errors.append("Campo 'actions' deve essere una lista")

        # Version deve essere semver-like se presente
        if 'version' in playbook_data:
            version = str(playbook_data['version'])
            if not re.match(r'^\d+\.\d+\.\d+', version):
                errors.append(f"Versione non valida: {version} (atteso formato X.Y.Z)")

        return errors

    def export_playbook_yaml(self, playbook_id: str) -> Optional[str]:
        """Esporta playbook come YAML string"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT filename FROM marketplace_playbooks WHERE playbook_id = ?
        """, (playbook_id,))

        row = cursor.fetchone()
        conn.close()

        if not row:
            return None

        filename = row[0]
        file_path = self.playbooks_dir / filename

        if not file_path.exists():
            return None

        try:
            return file_path.read_text()
        except Exception as e:
            logger.error(f"[MARKETPLACE] Errore export {filename}: {e}")
            return None

    def install_playbook(self, playbook_id: str, user_id: str = "anonymous",
                        ip_address: str = None) -> Dict[str, Any]:
        """Installa playbook (tracking + copia in active playbooks)"""
        playbook = self.get_playbook(playbook_id)
        if not playbook:
            return {'error': 'Playbook non trovato'}

        # Track install
        self.track_download(playbook_id, user_id, ip_address, action='install')

        # Qui potresti aggiungere logica per attivare il playbook
        # Per ora solo tracking

        logger.info(f"[MARKETPLACE] Playbook installato: {playbook['name']}")
        return {
            'status': 'installed',
            'playbook_id': playbook_id,
            'playbook_name': playbook['name']
        }


# Singleton
_marketplace_engine = None

def get_marketplace_engine():
    """Ritorna istanza singleton del Marketplace engine"""
    global _marketplace_engine
    if _marketplace_engine is None:
        _marketplace_engine = MarketplaceEngine()
    return _marketplace_engine


if __name__ == "__main__":
    # Test CLI
    import sys
    sys.path.insert(0, '/opt/nanobot')
    
    engine = get_marketplace_engine()

    print("🏪 SOAR Playbook Marketplace Engine - Test")
    print("=" * 60)

    # Auto-register playbooks esistenti
    print("\n📦 Auto-registrazione playbooks esistenti...")
    result = engine.register_existing_playbooks()
    print(f"   ✅ Registrati: {result['registered']}")
    print(f"   ❌ Errori: {result['errors']}")

    # Cerca playbooks
    print("\n🔍 Ricerca playbooks...")
    playbooks = engine.search_playbooks(limit=10)
    print(f"   Trovati: {len(playbooks)}")
    for pb in playbooks[:5]:
        print(f"     • {pb['name']} (rating: {pb['rating_avg']}, downloads: {pb['download_count']})")

    # Test rating
    if playbooks:
        test_pb = playbooks[0]
        print(f"\n⭐ Test rating su '{test_pb['name']}'...")
        rate_result = engine.rate_playbook(
            playbook_id=test_pb['playbook_id'],
            rating=5,
            user_id="test_user",
            title="Ottimo playbook",
            comment="Molto utile per la nostra organizzazione"
        )
        print(f"   Status: {rate_result.get('status')}")

        # Recupera reviews
        reviews = engine.get_reviews(test_pb['playbook_id'])
        print(f"   Reviews totali: {len(reviews)}")

    # Statistiche
    print("\n📊 Statistiche marketplace:")
    stats = engine.get_statistics()
    print(f"   Totale playbooks: {stats['total_playbooks']}")
    print(f"   Rating medio: {stats['avg_rating']}")
    print(f"   Totale downloads: {stats['total_downloads']}")
    print(f"   Categorie: {stats['categories']}")

    print("\n✅ Test completato")

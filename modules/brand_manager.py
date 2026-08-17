#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
🎯 BRAND DATABASE MANAGER (CRUD + persistenza SQLite)
═══════════════════════════════════════════════════════════════
Gestione dinamica dei brand per il motore anti-phishing.
Permette di aggiungere/rimuovere/modificare brand senza codice.
═══════════════════════════════════════════════════════════════
"""

import json
import sqlite3
import logging
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional

logger = logging.getLogger("brand_manager")

DB_PATH = Path('/opt/nanobot/data/brand_database.db')

BRAND_CATEGORIES = {
    'tech': 'Tech Giants',
    'cloud': 'Cloud & SaaS',
    'bank_it': 'Banche Italiane',
    'bank_intl': 'Banche Internazionali',
    'ecommerce': 'E-commerce',
    'payment': 'Payment & Wallet',
    'telco': 'Telco & ISP',
    'government': 'Government & PA',
    'crypto': 'Crypto & DeFi',
    'social': 'Social Media',
    'other': 'Altro'
}

DEFAULT_BRANDS = [
    ('google', 'tech', ['google', 'gmail', 'googledrive', 'googleplay', 'youtube'], 'Google services', 10),
    ('microsoft', 'tech', ['microsoft', 'office365', 'outlook', 'onedrive', 'teams', 'windows', 'azure'], 'Microsoft 365 & Azure', 10),
    ('apple', 'tech', ['apple', 'icloud', 'itunes', 'appstore', 'macos'], 'Apple services', 10),
    ('amazon', 'tech', ['amazon', 'aws', 'primevideo'], 'Amazon & AWS', 10),
    ('meta', 'social', ['facebook', 'instagram', 'whatsapp', 'meta'], 'Meta platforms', 8),
    ('netflix', 'tech', ['netflix'], 'Netflix', 5),
    ('linkedin', 'social', ['linkedin'], 'LinkedIn', 5),
    ('twitter', 'social', ['twitter', 'x.com'], 'Twitter/X', 5),
    ('dropbox', 'cloud', ['dropbox'], 'Dropbox', 5),
    ('adobe', 'tech', ['adobe', 'acrobat'], 'Adobe', 5),
    ('zoom', 'cloud', ['zoom', 'zoomus'], 'Zoom', 5),
    ('slack', 'cloud', ['slack'], 'Slack', 5),
    ('ebay', 'ecommerce', ['ebay'], 'eBay', 5),
    ('paypal', 'payment', ['paypal', 'paypalsecurity'], 'PayPal', 9),
    ('subito', 'ecommerce', ['subito'], 'Subito.it', 6),
    ('vinted', 'ecommerce', ['vinted'], 'Vinted', 5),
    ('aliexpress', 'ecommerce', ['aliexpress', 'alibaba'], 'AliExpress', 5),
    ('poste_italiane', 'bank_it', ['poste', 'posteitaliane', 'postepay', 'bancoposta'], 'Poste Italiane', 9),
    ('intesa_sanpaolo', 'bank_it', ['intesa', 'sanpaolo', 'ispbank', 'intesasanpaolo'], 'Intesa Sanpaolo', 9),
    ('unicredit', 'bank_it', ['unicredit', 'genertel'], 'UniCredit', 9),
    ('mps', 'bank_it', ['mps', 'montepaschi'], 'Banca MPS', 8),
    ('bper', 'bank_it', ['bper'], 'BPER Banca', 7),
    ('banco_bpm', 'bank_it', ['bancobpm', 'bpm'], 'Banco BPM', 8),
    ('credem', 'bank_it', ['credem'], 'Credem', 7),
    ('fineco', 'bank_it', ['fineco'], 'Fineco Bank', 7),
    ('mediolanum', 'bank_it', ['mediolanum'], 'Banca Mediolanum', 7),
    ('hype', 'bank_it', ['hype'], 'HYPE', 6),
    ('revolut', 'bank_intl', ['revolut'], 'Revolut', 7),
    ('n26', 'bank_intl', ['n26'], 'N26', 7),
    ('visa', 'payment', ['visa'], 'Visa', 8),
    ('mastercard', 'payment', ['mastercard'], 'Mastercard', 8),
    ('american_express', 'payment', ['americanexpress', 'amex'], 'American Express', 7),
    ('satispay', 'payment', ['satispay'], 'Satispay', 6),
    ('nexi', 'payment', ['nexi'], 'Nexi', 6),
    ('stripe', 'payment', ['stripe'], 'Stripe', 5),
    ('tim', 'telco', ['tim', 'telecomitalia'], 'TIM', 7),
    ('vodafone', 'telco', ['vodafone'], 'Vodafone', 7),
    ('windtre', 'telco', ['windtre', 'wind', 'tre'], 'WindTre', 6),
    ('iliad', 'telco', ['iliad'], 'Iliad', 6),
    ('fastweb', 'telco', ['fastweb'], 'Fastweb', 6),
    ('inps', 'government', ['inps'], 'INPS', 8),
    ('agenzia_entrate', 'government', ['agenziaentrate', 'ade'], 'Agenzia Entrate', 8),
    ('aruba', 'government', ['aruba', 'pec'], 'Aruba PEC', 7),
    ('spid', 'government', ['spid', 'posteid'], 'SPID', 8),
    ('binance', 'crypto', ['binance'], 'Binance', 6),
    ('coinbase', 'crypto', ['coinbase'], 'Coinbase', 6),
    ('kraken', 'crypto', ['kraken'], 'Kraken', 5),
    ('ledger', 'crypto', ['ledger'], 'Ledger', 5),
]


class BrandManager:
    """Gestisce il database dei brand (CRUD + persistenza)"""
    
    def __init__(self):
        self._init_db()
        self._init_default_brands()
    
    def _init_db(self):
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute('''
            CREATE TABLE IF NOT EXISTS brands (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                category TEXT NOT NULL DEFAULT 'other',
                keywords TEXT NOT NULL,
                description TEXT,
                priority INTEGER DEFAULT 0,
                enabled INTEGER DEFAULT 1,
                created_at TEXT,
                updated_at TEXT
            )
        ''')
        conn.commit()
        conn.close()
        logger.info("[BRAND-MANAGER] Database initialized")
    
    def _init_default_brands(self):
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM brands")
        count = c.fetchone()[0]
        conn.close()
        
        if count == 0:
            self._load_defaults()
    
    def _load_defaults(self):
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        now = datetime.now().isoformat()
        
        for name, category, keywords, desc, priority in DEFAULT_BRANDS:
            try:
                c.execute('''
                    INSERT OR IGNORE INTO brands 
                    (name, category, keywords, description, priority, enabled, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                ''', (name, category, json.dumps(keywords), desc, priority, now, now))
            except Exception as e:
                logger.error(f"[BRAND-MANAGER] Error inserting {name}: {e}")
        
        conn.commit()
        conn.close()
        logger.info(f"[BRAND-MANAGER] Loaded {len(DEFAULT_BRANDS)} default brands")
    
    def get_all_brands(self, enabled_only: bool = True) -> List[Dict]:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        query = "SELECT * FROM brands"
        if enabled_only:
            query += " WHERE enabled = 1"
        query += " ORDER BY priority DESC, name ASC"
        c.execute(query)
        rows = c.fetchall()
        conn.close()
        
        return [self._row_to_dict(r) for r in rows]
    
    def _row_to_dict(self, row):
        return {
            'id': row[0], 'name': row[1], 'category': row[2],
            'keywords': json.loads(row[3]), 'description': row[4],
            'priority': row[5], 'enabled': bool(row[6]),
            'created_at': row[7], 'updated_at': row[8]
        }
    
    def get_brand(self, brand_id: int) -> Optional[Dict]:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT * FROM brands WHERE id = ?", (brand_id,))
        row = c.fetchone()
        conn.close()
        return self._row_to_dict(row) if row else None
    
    def get_by_name(self, name: str) -> Optional[Dict]:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT * FROM brands WHERE name = ?", (name,))
        row = c.fetchone()
        conn.close()
        return self._row_to_dict(row) if row else None
    
    def create_brand(self, name: str, category: str, keywords: List[str], 
                     description: str = '', priority: int = 0) -> Dict:
        if category not in BRAND_CATEGORIES:
            raise ValueError(f"Categoria non valida: {category}")
        
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        now = datetime.now().isoformat()
        
        try:
            c.execute('''
                INSERT INTO brands 
                (name, category, keywords, description, priority, enabled, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?)
            ''', (name, category, json.dumps(keywords), description, priority, now, now))
            conn.commit()
            brand_id = c.lastrowid
            conn.close()
            logger.info(f"[BRAND-MANAGER] Created: {name} (id={brand_id})")
            return self.get_brand(brand_id)
        except sqlite3.IntegrityError:
            conn.close()
            raise ValueError(f"Brand '{name}' già esistente")
    
    def update_brand(self, brand_id: int, **kwargs) -> Optional[Dict]:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        
        allowed = {'name', 'category', 'keywords', 'description', 'priority', 'enabled'}
        updates = {k: v for k, v in kwargs.items() if k in allowed and v is not None}
        
        if not updates:
            conn.close()
            return self.get_brand(brand_id)
        
        if 'keywords' in updates and isinstance(updates['keywords'], list):
            updates['keywords'] = json.dumps(updates['keywords'])
        
        updates['updated_at'] = datetime.now().isoformat()
        set_clause = ', '.join([f"{k} = ?" for k in updates.keys()])
        values = list(updates.values()) + [brand_id]
        
        try:
            c.execute(f"UPDATE brands SET {set_clause} WHERE id = ?", values)
            conn.commit()
            conn.close()
            logger.info(f"[BRAND-MANAGER] Updated id={brand_id}")
            return self.get_brand(brand_id)
        except Exception as e:
            conn.close()
            logger.error(f"[BRAND-MANAGER] Update error: {e}")
            raise
    
    def delete_brand(self, brand_id: int) -> bool:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("DELETE FROM brands WHERE id = ?", (brand_id,))
        deleted = c.rowcount > 0
        conn.commit()
        conn.close()
        if deleted:
            logger.info(f"[BRAND-MANAGER] Deleted id={brand_id}")
        return deleted
    
    def get_database_dict(self) -> Dict[str, List[str]]:
        """Dict {brand_name: [keywords]} per compatibilità con motore"""
        brands = self.get_all_brands(enabled_only=True)
        return {b['name']: b['keywords'] for b in brands}
    
    def get_stats(self) -> Dict:
        brands = self.get_all_brands(enabled_only=False)
        by_cat = {}
        for b in brands:
            by_cat[b['category']] = by_cat.get(b['category'], 0) + 1
        
        return {
            'total': len(brands),
            'enabled': sum(1 for b in brands if b['enabled']),
            'disabled': sum(1 for b in brands if not b['enabled']),
            'by_category': by_cat,
            'total_keywords': sum(len(b['keywords']) for b in brands)
        }
    
    def export_json(self) -> str:
        brands = self.get_all_brands(enabled_only=False)
        return json.dumps(brands, indent=2, ensure_ascii=False)
    
    def import_json(self, json_data: str) -> int:
        try:
            brands = json.loads(json_data)
        except json.JSONDecodeError as e:
            raise ValueError(f"JSON non valido: {e}")
        
        imported = 0
        for b in brands:
            try:
                self.create_brand(
                    name=b['name'],
                    category=b.get('category', 'other'),
                    keywords=b.get('keywords', []),
                    description=b.get('description', ''),
                    priority=b.get('priority', 0)
                )
                imported += 1
            except ValueError:
                existing = self.get_by_name(b['name'])
                if existing:
                    self.update_brand(
                        existing['id'],
                        category=b.get('category', 'other'),
                        keywords=b.get('keywords', []),
                        description=b.get('description', ''),
                        priority=b.get('priority', 0)
                    )
                    imported += 1
        return imported


_manager_instance = None

def get_brand_manager() -> BrandManager:
    global _manager_instance
    if _manager_instance is None:
        _manager_instance = BrandManager()
    return _manager_instance

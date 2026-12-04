#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════
🎣 NANOBOT ANTI-PHISHING ENGINE
═══════════════════════════════════════════════════════════════
Modulo di analisi phishing:
• Similarità dominio (Levenshtein + omoglyph)
• Brand impersonation detection
• Keyword analysis (urgency, suspicious terms)
• Scoring system 0-100
• Storico analisi SQLite
═══════════════════════════════════════════════════════════════
"""

import re
import sqlite3
import unicodedata
# rapidfuzz opzionale (try/except locale nelle funzioni)

from datetime import datetime
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse
import logging

logger = logging.getLogger("anti_phishing")

# ═══════════════════════════════════════════════════════════════
# DATABASE BRAND (Hardcoded - Fase 1)
# ═══════════════════════════════════════════════════════════════
BRAND_DATABASE = {
    # Tech giants
    "google": ["google", "gmail", "googledrive", "googleplay", "youtube"],
    "microsoft": ["microsoft", "office365", "outlook", "onedrive", "teams", "windows", "azure"],
    "apple": ["apple", "icloud", "itunes", "appstore", "macos"],
    "amazon": ["amazon", "aws", "primevideo"],
    "meta": ["facebook", "instagram", "whatsapp", "meta"],
    "netflix": ["netflix"],
    "linkedin": ["linkedin"],
    "twitter": ["twitter", "x.com"],
    "dropbox": ["dropbox"],
    "adobe": ["adobe", "acrobat"],
    "zoom": ["zoom", "zoomus"],
    
    # E-commerce
    "ebay": ["ebay"],
    "paypal": ["paypal", "paypalsecurity"],
    "subito": ["subito"],
    "vinted": ["vinted"],
    
    # Banche italiane
    "poste_italiane": ["poste", "posteitaliane", "postepay", "bancoposta"],
    "intesa_sanpaolo": ["intesa", "sanpaolo", "ispbank", "intesasanpaolo"],
    "unicredit": ["unicredit", "genertel"],
    "mps": ["mps", "montepaschi"],
    "bper": ["bper"],
    "banco_bpm": ["bancobpm", "bpm"],
    "credem": ["credem"],
    "fineco": ["fineco"],
    "mediolanum": ["mediolanum"],
    "illimity": ["illimity"],
    "hype": ["hype"],
    "revolut": ["revolut"],
    "n26": ["n26"],
    
    # Payment
    "visa": ["visa"],
    "mastercard": ["mastercard"],
    "american_express": ["americanexpress", "amex"],
    "satispay": ["satispay"],
    "nexi": ["nexi"],
    
    # Telco italiane
    "tim": ["tim", "telecomitalia"],
    "vodafone": ["vodafone"],
    "windtre": ["windtre", "wind", "tre"],
    "iliad": ["iliad"],
    "fastweb": ["fastweb"],
    
    # Utility/government
    "inps": ["inps"],
    "agenzia_entrate": ["agenziaentrate", "ade"],
    "aruba": ["aruba", "pec"],
    "register": ["register"],
    
    # Crypto
    "binance": ["binance"],
    "coinbase": ["coinbase"],
    "kraken": ["kraken"],
    "ledger": ["ledger"],
}

# Parole chiave sospette (urgency + phishing terms)
SUSPICIOUS_KEYWORDS = {
    "urgency_it": ["urgente", "immediato", "entro 24", "entro 48", "scade", "sospeso", "bloccato", "ultimo avviso", "azione richiesta"],
    "urgency_en": ["urgent", "immediate", "within 24", "within 48", "expires", "suspended", "blocked", "final notice", "action required", "verify now"],
    "account_it": ["verifica account", "conferma identità", "aggiorna dati", "problema accesso", "attività sospetta", "account compromesso"],
    "account_en": ["verify account", "confirm identity", "update info", "login problem", "suspicious activity", "account compromised", "unusual activity"],
    "payment_it": ["pagamento rifiutato", "transazione bloccata", "rimborso", "fattura non pagata", "addebito"],
    "payment_en": ["payment declined", "transaction blocked", "refund", "unpaid invoice", "charge"],
}

# TLD sospetti (gratuiti/economici spesso usati per phishing)
SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".link", ".work", ".icu", ".rest"}

# Omoglyph mapping (caratteri che sembrano latini ma non lo sono)
HOMOGLYPH_MAP = {
    # Cirillico minuscolo
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x',
    'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w',
    'к': 'k', 'м': 'm', 'н': 'h', 'и': 'u', 'в': 'b', 'г': 'g',
    'т': 't', 'п': 'n', 'ь': 'b', 'ъ': 'b', 'э': 'e', 'ы': 'y',
    # Cirillico maiuscolo
    'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
    'Р': 'P', 'С': 'C', 'Т': 'T', 'У': 'Y', 'Х': 'X', 'І': 'I', 'Ј': 'J',
    # Greco
    'α': 'a', 'ε': 'e', 'η': 'h', 'ι': 'i', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
    'τ': 't', 'υ': 'u', 'χ': 'x', 'ω': 'w', 'β': 'b', 'γ': 'y', 'δ': 'd',
    'θ': 'o', 'κ': 'k', 'λ': 'l', 'μ': 'u', 'ξ': 'x', 'π': 'n', 'σ': 'o',
    'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K',
    'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
    # Latino esteso
    'ɑ': 'a', 'ɡ': 'g', 'ɥ': 'h', 'ɪ': 'i', 'ɯ': 'm', 'ɳ': 'n', 'ɵ': 'o',
    'ʀ': 'r', 'ʃ': 's', 'ʊ': 'u', 'ʋ': 'v', 'ʏ': 'y', 'ʒ': 'z',
}

# Whitelist domini legittimi (per evitare falsi positivi)
DOMAIN_WHITELIST = set()
for brand, keywords in BRAND_DATABASE.items():
    for kw in keywords:
        DOMAIN_WHITELIST.add(f"{kw}.com")
        DOMAIN_WHITELIST.add(f"{kw}.it")
        DOMAIN_WHITELIST.add(f"{kw}.org")
        DOMAIN_WHITELIST.add(f"{kw}.net")


# ═══════════════════════════════════════════════════════════════
# URL PARSER
# ═══════════════════════════════════════════════════════════════
class URLParser:
    """Estrae componenti da URL"""
    
    @staticmethod
    def parse(url: str) -> Dict:
        """Parse URL e ritorna componenti"""
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            # Rimuovi porta se presente
            if ':' in domain:
                domain = domain.split(':')[0]
            
            # Rimuovi www.
            clean_domain = domain.replace('www.', '')
            
            # Estrai TLD e dominio principale
            parts = clean_domain.split('.')
            if len(parts) >= 2:
                tld = '.' + parts[-1]
                main_domain = parts[-2] + tld
                subdomain = '.'.join(parts[:-2]) if len(parts) > 2 else ''
            else:
                tld = ''
                main_domain = clean_domain
                subdomain = ''
            
            return {
                'url': url,
                'domain': clean_domain,
                'main_domain': main_domain,
                'tld': tld,
                'subdomain': subdomain,
                'is_https': url.startswith('https://'),
                'path': parsed.path,
                'full_parts': parts
            }
        except Exception as e:
            logger.error(f"URL parse error: {e}")
            return {'url': url, 'domain': '', 'error': str(e)}


# ═══════════════════════════════════════════════════════════════
# SIMILARITY ENGINE
# ═══════════════════════════════════════════════════════════════
class SimilarityEngine:
    """Calcola similarità tra domini"""
    
    @staticmethod
    def levenshtein(s1: str, s2: str) -> int:
        """Distanza Levenshtein standard"""
        if len(s1) < len(s2):
            return SimilarityEngine.levenshtein(s2, s1)
        if len(s2) == 0:
            return len(s1)
        
        prev_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            curr_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = prev_row[j + 1] + 1
                deletions = curr_row[j] + 1
                substitutions = prev_row[j] + (c1 != c2)
                curr_row.append(min(insertions, deletions, substitutions))
            prev_row = curr_row
        return prev_row[-1]
    
    @staticmethod
    def damerau_levenshtein(s1: str, s2: str) -> int:
        """Damerau-Levenshtein (gestisce trasposizioni: payapl -> paypal)"""
        len1, len2 = len(s1), len(s2)
        d = [[0] * (len2 + 1) for _ in range(len1 + 1)]
        
        for i in range(len1 + 1):
            d[i][0] = i
        for j in range(len2 + 1):
            d[0][j] = j
        
        for i in range(1, len1 + 1):
            for j in range(1, len2 + 1):
                cost = 0 if s1[i-1] == s2[j-1] else 1
                d[i][j] = min(
                    d[i-1][j] + 1,      # deletion
                    d[i][j-1] + 1,      # insertion
                    d[i-1][j-1] + cost  # substitution
                )
                # trasposizione
                if i > 1 and j > 1 and s1[i-1] == s2[j-2] and s1[i-2] == s2[j-1]:
                    d[i][j] = min(d[i][j], d[i-2][j-2] + cost)
        return d[len1][len2]
    
    @staticmethod
    def similarity_score(s1: str, s2: str) -> float:
        """Similarità composita con rapidfuzz (con fallback sicuro)"""
        if not s1 or not s2:
            return 0.0
        s1_lower, s2_lower = s1.lower(), s2.lower()
        try:
            from rapidfuzz import fuzz
            jaro = fuzz.WRatio(s1_lower, s2_lower) / 100.0
            partial = fuzz.partial_ratio(s1_lower, s2_lower) / 100.0
            token = fuzz.token_sort_ratio(s1_lower, s2_lower) / 100.0
            return min((jaro * 0.35) + (partial * 0.45) + (token * 0.20), 1.0)
        except (ImportError, Exception):
            max_len = max(len(s1_lower), len(s2_lower))
            if max_len == 0:
                return 1.0
            distance = SimilarityEngine.damerau_levenshtein(s1_lower, s2_lower)
            return 1.0 - (distance / max_len)
    
    @staticmethod
    def normalize_homoglyphs(text: str) -> str:
        """Converte omoglyph in caratteri latini equivalenti"""
        result = []
        for char in text:
            if char in HOMOGLYPH_MAP:
                result.append(HOMOGLYPH_MAP[char])
            else:
                result.append(char)
        return ''.join(result)
    
    @staticmethod
    def detect_homoglyphs(text: str) -> List[str]:
        """Rileva caratteri omoglyph nel testo"""
        found = []
        for char in text:
            if char in HOMOGLYPH_MAP:
                found.append(char)
            # Check per caratteri non-latin
            elif ord(char) > 127:
                try:
                    name = unicodedata.name(char, '')
                    if 'CYRILLIC' in name or 'GREEK' in name:
                        found.append(char)
                except:
                    pass
        return found
    
    @staticmethod
    def detect_typosquatting(domain: str, brand: str) -> List[str]:
        """Rileva pattern typosquatting"""
        patterns = []
        
        # Sostituzione numeri (g00gle, paypa1)
        number_map = {'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b'}
        decoded = domain
        for num, letter in number_map.items():
            decoded = decoded.replace(num, letter)
        
        if decoded != domain and SimilarityEngine.similarity_score(decoded, brand) > 0.8:
            patterns.append(f"Number substitution: {domain} → {decoded}")
        
        # rn → m (rnicrosoft)
        if 'rn' in domain:
            decoded_rn = domain.replace('rn', 'm')
            if SimilarityEngine.similarity_score(decoded_rn, brand) > 0.8:
                patterns.append(f"rn→m substitution: {domain} → {decoded_rn}")
        
        # Doppie lettere rimosse/aggiunte
        for letter in set(brand):
            if letter + letter in brand and letter + letter not in domain:
                if SimilarityEngine.similarity_score(domain, brand) > 0.85:
                    patterns.append(f"Double letter removed: {domain}")
        
        return patterns


# ═══════════════════════════════════════════════════════════════
# BRAND IMPERSONATION DETECTOR
# ═══════════════════════════════════════════════════════════════
class BrandDetector:
    """Rileva impersonation di brand (usa database dinamico se disponibile)"""
    
    @staticmethod
    def _get_brand_db() -> Dict:
        try:
            from modules.brand_manager import get_brand_manager
            db = get_brand_manager().get_database_dict()
            if db:
                return db
        except Exception:
            pass
        return BRAND_DATABASE
    
    @staticmethod
    def check_brand(domain: str, text: str = "") -> Dict:
        """Verifica se dominio/testo impersona un brand"""
        results = {
            'matched_brands': [],
            'similarity_scores': {},
            'impersonation_detected': False,
            'typosquatting': [],
            'homoglyphs_found': []
        }
        
        # Normalizza omoglyph
        normalized_domain = SimilarityEngine.normalize_homoglyphs(domain)
        homoglyphs = SimilarityEngine.detect_homoglyphs(domain)
        results['homoglyphs_found'] = homoglyphs
        
        # Estrai nome dominio senza TLD
        domain_base = normalized_domain.split('.')[0] if '.' in normalized_domain else normalized_domain
        
        # Rimuovi parole comuni (login, secure, account, etc.)
        common_words = ['login', 'secure', 'account', 'verify', 'update', 'support', 'service', 'online', 'banking']
        domain_clean = domain_base
        for word in common_words:
            domain_clean = domain_clean.replace(word, '')
        domain_clean = domain_clean.strip('-_')
        
        # Check whitelist (domini legittimi)
        if normalized_domain in DOMAIN_WHITELIST:
            return results  # Nessun match, è legittimo
        
        brand_db = BrandDetector._get_brand_db()
        for brand, keywords in brand_db.items():
            for keyword in keywords:
                # Check substring diretta
                if keyword in normalized_domain and normalized_domain not in DOMAIN_WHITELIST:
                    results['matched_brands'].append({
                        'brand': brand,
                        'keyword': keyword,
                        'match_type': 'substring'
                    })
                    results['impersonation_detected'] = True
                
                # Check similarità
                score = SimilarityEngine.similarity_score(domain_clean, keyword)
                if score > 0.75 and domain_clean != keyword:
                    results['similarity_scores'][f"{brand}_{keyword}"] = {
                        'brand': brand,
                        'keyword': keyword,
                        'score': score,
                        'match_type': 'similarity'
                    }
                    if score > 0.85:
                        results['impersonation_detected'] = True
                
                # Check typosquatting
                typos = SimilarityEngine.detect_typosquatting(domain_clean, keyword)
                if typos:
                    results['typosquatting'].extend(typos)
                    results['impersonation_detected'] = True
        
        # Check brand nel testo (subject/body)
        text_lower = text.lower() if text else ''
        if text:
            brand_db = BrandDetector._get_brand_db()
        for brand, keywords in brand_db.items():
                for keyword in keywords:
                    if keyword in text_lower:
                        results['matched_brands'].append({
                            'brand': brand,
                            'keyword': keyword,
                            'match_type': 'text_mention'
                        })
        
        return results


# ═══════════════════════════════════════════════════════════════
# KEYWORD ANALYZER
# ═══════════════════════════════════════════════════════════════
class KeywordAnalyzer:
    """Analizza testo per parole chiave sospette"""
    
    @staticmethod
    def analyze(text: str) -> Dict:
        """Analizza testo e ritorna keyword trovate"""
        if not text:
            return {'found': [], 'urgency_score': 0}
        
        text_lower = text.lower()
        found_keywords = []
        urgency_count = 0
        
        for category, keywords in SUSPICIOUS_KEYWORDS.items():
            for keyword in keywords:
                if keyword in text_lower:
                    found_keywords.append({
                        'keyword': keyword,
                        'category': category
                    })
                    if 'urgency' in category:
                        urgency_count += 1
        
        return {
            'found': found_keywords,
            'count': len(found_keywords),
            'urgency_score': min(urgency_count * 5, 15)  # Max 15 punti
        }


# ═══════════════════════════════════════════════════════════════
# EMAIL ANALYZER
# ═══════════════════════════════════════════════════════════════
class EmailAnalyzer:
    """Analizza indirizzo email mittente"""
    
    @staticmethod
    def analyze(email: str) -> Dict:
        """Analizza email e ritorna dettagli"""
        if not email or '@' not in email:
            return {'valid': False}
        
        try:
            local_part, domain = email.rsplit('@', 1)
            domain = domain.lower()
            
            # Entropia local part (random strings = sospetto)
            entropy = EmailAnalyzer._calculate_entropy(local_part)
            
            # Check dominio
            url_info = URLParser.parse(domain)
            brand_check = BrandDetector.check_brand(domain)
            
            return {
                'valid': True,
                'email': email,
                'local_part': local_part,
                'domain': domain,
                'entropy': entropy,
                'high_entropy': entropy > 3.5,
                'brand_impersonation': brand_check['impersonation_detected'],
                'matched_brands': brand_check['matched_brands'],
                'tld': url_info.get('tld', ''),
                'suspicious_tld': url_info.get('tld', '') in SUSPICIOUS_TLDS
            }
        except Exception as e:
            logger.error(f"Email analysis error: {e}")
            return {'valid': False, 'error': str(e)}
    
    @staticmethod
    def _calculate_entropy(text: str) -> float:
        """Calcola entropia Shannon di una stringa"""
        if not text:
            return 0.0
        from collections import Counter
        import math
        counts = Counter(text)
        length = len(text)
        entropy = -sum((count/length) * math.log2(count/length) for count in counts.values())
        return round(entropy, 2)


# ═══════════════════════════════════════════════════════════════
# SCORING ENGINE
# ═══════════════════════════════════════════════════════════════
class ScoringEngine:
    """Calcola punteggio phishing 0-100"""
    
    WEIGHTS = {
        'domain_similarity': 30,
        'brand_in_domain': 20,
        'suspicious_keywords': 15,
        'homoglyphs': 15,
        'typosquatting': 15,
        'no_https': 10,
        'suspicious_tld': 10,
        'email_high_entropy': 10,
        'email_brand_impersonation': 15,
    }
    
    @staticmethod
    def calculate(analysis: Dict) -> Dict:
        """Calcola punteggio finale"""
        score = 0
        factors = []
        
        # Brand impersonation nel dominio
        brand_check = analysis.get('brand_check', {})
        if brand_check.get('impersonation_detected'):
            score += ScoringEngine.WEIGHTS['brand_in_domain']
            factors.append(f"Brand impersonation rilevata: +{ScoringEngine.WEIGHTS['brand_in_domain']}")
        
        # Similarità alta
        max_similarity = 0
        for key, sim_data in brand_check.get('similarity_scores', {}).items():
            max_similarity = max(max_similarity, sim_data['score'])
        
        if max_similarity > 0.75:
            sim_points = int(ScoringEngine.WEIGHTS['domain_similarity'] * max_similarity)
            score += sim_points
            factors.append(f"Similarità dominio {max_similarity:.2f}: +{sim_points}")
        
        # Keyword sospette
        keyword_analysis = analysis.get('keyword_analysis', {})
        if keyword_analysis.get('urgency_score', 0) > 0:
            score += keyword_analysis['urgency_score']
            factors.append(f"Keyword urgency: +{keyword_analysis['urgency_score']}")
        
        # Omoglyph
        if brand_check.get('homoglyphs_found'):
            score += ScoringEngine.WEIGHTS['homoglyphs']
            factors.append(f"Omoglyph rilevati: +{ScoringEngine.WEIGHTS['homoglyphs']}")
        
        # Typosquatting
        if brand_check.get('typosquatting'):
            score += ScoringEngine.WEIGHTS['typosquatting']
            factors.append(f"Typosquatting: +{ScoringEngine.WEIGHTS['typosquatting']}")
        
        # No HTTPS
        url_info = analysis.get('url_info', {})
        if url_info.get('url') and not url_info.get('is_https'):
            score += ScoringEngine.WEIGHTS['no_https']
            factors.append(f"Nessun HTTPS: +{ScoringEngine.WEIGHTS['no_https']}")
        
        # TLD sospetto
        if url_info.get('tld') in SUSPICIOUS_TLDS:
            score += ScoringEngine.WEIGHTS['suspicious_tld']
            factors.append(f"TLD sospetto ({url_info['tld']}): +{ScoringEngine.WEIGHTS['suspicious_tld']}")
        
        # Email analysis
        email_analysis = analysis.get('email_analysis', {})
        if email_analysis.get('high_entropy'):
            score += ScoringEngine.WEIGHTS['email_high_entropy']
            factors.append(f"Email alta entropia: +{ScoringEngine.WEIGHTS['email_high_entropy']}")
        
        if email_analysis.get('brand_impersonation'):
            score += ScoringEngine.WEIGHTS['email_brand_impersonation']
            factors.append(f"Email brand impersonation: +{ScoringEngine.WEIGHTS['email_brand_impersonation']}")
        
        # Cap a 100
        # FASE 3: Aggiungi fattori enrichment al punteggio
        enrichment = analysis.get('enrichment', {})
        if enrichment and enrichment.get('score_addition', 0) > 0:
            score += enrichment['score_addition']
            factors.extend(enrichment.get('factors', []))

        score = min(score, 100)
        
        # Verdetto
        if score <= 30:
            verdict = "SAFE"
            verdict_emoji = "🟢"
            verdict_it = "SICURO"
        elif score <= 60:
            verdict = "SUSPICIOUS"
            verdict_emoji = "🟡"
            verdict_it = "SOSPETTO"
        else:
            verdict = "PHISHING"
            verdict_emoji = "🔴"
            verdict_it = "PHISHING"
        
        return {
            'score': score,
            'verdict': verdict,
            'verdict_it': verdict_it,
            'verdict_emoji': verdict_emoji,
            'factors': factors
        }


# ═══════════════════════════════════════════════════════════════
# ANALYZER PRINCIPALE
# ═══════════════════════════════════════════════════════════════
class PhishingAnalyzer:
    """Orchestratore principale analisi phishing"""
    
    def __init__(self, db_path: str = "/opt/nanobot/data/phishing_history.db"):
        self.db_path = db_path
        self._init_db()
    
    def _init_db(self):
        """Inizializza database storico"""
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        c.execute('''
            CREATE TABLE IF NOT EXISTS phishing_analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                url TEXT,
                email TEXT,
                text_content TEXT,
                score INTEGER,
                verdict TEXT,
                verdict_it TEXT,
                matched_brands TEXT,
                factors TEXT,
                full_analysis TEXT
            )
        ''')
        c.execute('''
            CREATE TABLE IF NOT EXISTS brand_database (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                brand_name TEXT UNIQUE NOT NULL,
                keywords TEXT NOT NULL,
                created_at TEXT,
                updated_at TEXT
            )
        ''')
        conn.commit()
        conn.close()
        logger.info("[ANTI-PHISHING] Database initialized")
    
    def analyze(self, url: str = "", email: str = "", text: str = "") -> Dict:
        """Esegue analisi completa"""
        start_time = datetime.now()
        
        analysis = {
            'timestamp': start_time.isoformat(),
            'input': {'url': url, 'email': email, 'text': text[:500] if text else ''},
            'url_info': {},
            'brand_check': {},
            'keyword_analysis': {},
            'email_analysis': {}
        }
        
        # 1. Analizza URL
        if url:
            analysis['url_info'] = URLParser.parse(url)
            domain = analysis['url_info'].get('domain', '')
            analysis['brand_check'] = BrandDetector.check_brand(domain, text)
        
        # 2. Analizza keyword nel testo
        if text:
            analysis['keyword_analysis'] = KeywordAnalyzer.analyze(text)
        
        # 3. Analizza email
        if email:
            analysis['email_analysis'] = EmailAnalyzer.analyze(email)
            # Se non c'è URL, usa dominio email per brand check
            if not url and analysis['email_analysis'].get('valid'):
                domain = analysis['email_analysis'].get('domain', '')
                analysis['brand_check'] = BrandDetector.check_brand(domain, text)
        
        # 4. Calcola punteggio
        # 3.5 FASE 3: Enrichment avanzato (WHOIS + GeoIP + ASN + TLS + TI)
        try:
            from modules.phishing_enricher import get_enricher
            enricher = get_enricher()
            url_info_data = analysis.get('url_info', {})
            domain = url_info_data.get('domain', '')
            ip = None
            if domain:
                try:
                    import socket
                    ip = socket.gethostbyname(domain)
                except Exception:
                    pass
            enrichment = enricher.enrich(domain, ip)
            analysis['enrichment'] = enrichment
        except Exception as e:
            import logging
            import traceback
            logging.getLogger("anti_phishing").error(f"[ENRICHMENT-ERROR] {type(e).__name__}: {e}")
            traceback.print_exc()
            analysis['enrichment'] = {'error': str(e), 'score_addition': 0}

        scoring = ScoringEngine.calculate(analysis)
        analysis['scoring'] = scoring
        
        # 5. Salva in storico
        self._save_analysis(analysis)
        
        elapsed = (datetime.now() - start_time).total_seconds() * 1000
        analysis['elapsed_ms'] = round(elapsed, 2)
        
        # 7. FASE 6A.3: Auto-Response (blocco automatico)
        auto_ban_reason = None
        try:
            from modules.phishing_auto_response import get_auto_response
            auto_response = get_auto_response()
            auto_ban_reason = auto_response.process_analysis(analysis)
            if auto_ban_reason:
                analysis['auto_banned'] = True
                analysis['auto_ban_reason'] = auto_ban_reason
        except Exception as e:
            import logging
            logging.getLogger('anti_phishing').debug(f'Auto-response check failed: {e}')

        logger.info(f"[ANTI-PHISHING] Analysis completed: score={scoring['score']}, verdict={scoring['verdict']}, elapsed={elapsed:.0f}ms{' [AUTO-BANNED]' if auto_ban_reason else ''}")
        

        # 8. FASE 6A.2: Monitor per alert Telegram
        try:
            from modules.phishing_monitor import get_phishing_monitor
            monitor = get_phishing_monitor()
            alert_reason = monitor.process_analysis(analysis)
            if alert_reason:
                analysis['alert_sent'] = True
                analysis['alert_reason'] = alert_reason
        except Exception as e:
            import logging
            logging.getLogger("anti_phishing").debug(f"Monitor check failed: {e}")

        # 9. FASE 6C: Machine Learning Prediction
        try:
            from modules.phishing_ml import get_ml_classifier
            ml_classifier = get_ml_classifier()
            ml_prediction = ml_classifier.predict(analysis)
            if ml_prediction:
                analysis['ml_prediction'] = ml_prediction
                
                # Alert ML se alta confidenza
                if ml_prediction.get('confidence', 0) > 0.85 and ml_prediction.get('label') == 'PHISHING':
                    try:
                        from modules.phishing_monitor import get_phishing_monitor
                        monitor = get_phishing_monitor()
                        alert_sent = monitor.send_alert(analysis, url=analysis.get('input', {}).get('url'))
                        if alert_sent:
                            analysis['ml_alert_sent'] = True
                    except Exception as e:
                        logger.debug(f"ML alert failed: {e}")
        
                # Aggiungi bonus/penalty basato su ML confidence
                ml_prob = ml_prediction.get('probability', 0.5)
                ml_confidence = ml_prediction.get('confidence', 0.5)
        
                # Se ML è molto sicuro (>0.8 confidence), aggiusta score
                if ml_confidence > 0.8:
                    if ml_prob > 0.7 and scoring['score'] < 60:
                        # ML dice phishing ma score basso → aumenta
                        adjustment = int((ml_prob - 0.5) * 20)
                        analysis['scoring']['score'] = min(100, scoring['score'] + adjustment)
                        analysis['scoring']['factors'].append(f"ML correction +{adjustment} (prob: {ml_prob:.2f})")
                    elif ml_prob < 0.3 and scoring['score'] > 60:
                        # ML dice safe ma score alto → riduci
                        adjustment = int((0.5 - ml_prob) * 20)
                        analysis['scoring']['score'] = max(0, scoring['score'] - adjustment)
                        analysis['scoring']['factors'].append(f"ML correction -{adjustment} (prob: {ml_prob:.2f})")
        except Exception as e:
            import logging
            logging.getLogger('anti_phishing').debug(f'ML prediction failed: {e}')

        return analysis
    
    def _save_analysis(self, analysis: Dict):
        """Salva analisi in storico"""
        try:
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            
            import json
            matched_brands = json.dumps(analysis.get('brand_check', {}).get('matched_brands', []))
            factors = json.dumps(analysis.get('scoring', {}).get('factors', []))
            full_analysis = json.dumps(analysis, default=str)
            
            c.execute('''
                INSERT INTO phishing_analyses 
                (timestamp, url, email, text_content, score, verdict, verdict_it, matched_brands, factors, full_analysis)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                analysis['timestamp'],
                analysis['input']['url'],
                analysis['input']['email'],
                analysis['input']['text'],
                analysis['scoring']['score'],
                analysis['scoring']['verdict'],
                analysis['scoring']['verdict_it'],
                matched_brands,
                factors,
                full_analysis
            ))
            
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"[ANTI-PHISHING] Error saving analysis: {e}")
    
    def get_history(self, limit: int = 50) -> List[Dict]:
        """Ritorna storico analisi"""
        try:
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            c.execute('''
                SELECT id, timestamp, url, email, score, verdict, verdict_it, matched_brands
                FROM phishing_analyses
                ORDER BY timestamp DESC
                LIMIT ?
            ''', (limit,))
            
            rows = c.fetchall()
            conn.close()
            
            import json
            history = []
            for row in rows:
                history.append({
                    'id': row[0],
                    'timestamp': row[1],
                    'url': row[2],
                    'email': row[3],
                    'score': row[4],
                    'verdict': row[5],
                    'verdict_it': row[6],
                    'matched_brands': json.loads(row[7]) if row[7] else []
                })
            return history
        except Exception as e:
            logger.error(f"[ANTI-PHISHING] Error getting history: {e}")
            return []
    
    def get_stats(self) -> Dict:
        """Ritorna statistiche"""
        try:
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            
            c.execute("SELECT COUNT(*) FROM phishing_analyses")
            total = c.fetchone()[0]
            
            c.execute("SELECT verdict, COUNT(*) FROM phishing_analyses GROUP BY verdict")
            verdicts = {row[0]: row[1] for row in c.fetchall()}
            
            conn.close()
            
            return {
                'total_analyses': total,
                'phishing_count': verdicts.get('PHISHING', 0),
                'suspicious_count': verdicts.get('SUSPICIOUS', 0),
                'safe_count': verdicts.get('SAFE', 0)
            }
        except Exception as e:
            logger.error(f"[ANTI-PHISHING] Error getting stats: {e}")
            return {'total_analyses': 0, 'phishing_count': 0, 'suspicious_count': 0, 'safe_count': 0}


# Singleton globale
analyzer_instance = None

def get_analyzer() -> PhishingAnalyzer:
    """Ritorna istanza singleton analyzer"""
    global analyzer_instance
    if analyzer_instance is None:
        analyzer_instance = PhishingAnalyzer()
    return analyzer_instance

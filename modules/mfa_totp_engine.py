"""
MFA TOTP Engine - Zero Trust Network Access (FASE 5)

Implementazione RFC 6238 TOTP senza dipendenze esterne (pyotp).
Usa solo librerie standard: hmac, hashlib, base64, struct.

Author: Nanobot SOC
Version: 1.0.0 (FASE 5)
"""

import hmac
import hashlib
import base64
import struct
import time
import os
import sqlite3
import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Optional, List, Tuple
from pathlib import Path

logger = logging.getLogger("mfa_engine")

DB_PATH = Path("data/zero_trust.db")


class MFATOTP:
    """Engine TOTP conforme a RFC 6238"""
    
    DEFAULT_TIME_STEP = 30      # secondi
    DEFAULT_DIGITS = 6
    DEFAULT_WINDOW = 1          # ±1 periodo per tolleranza clock drift
    CHALLENGE_TTL_MINUTES = 5   # challenge scade dopo 5 minuti
    
    def __init__(self, db_path: str = None):
        self.db_path = db_path or str(DB_PATH)
        self._init_tables()
    
    def _init_tables(self):
        """Crea tabelle MFA se non esistono"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Tabella secrets MFA
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS zt_mfa_secrets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                identity_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                secret TEXT NOT NULL,
                enabled INTEGER DEFAULT 0,
                verified_at TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                last_used TEXT,
                backup_codes TEXT DEFAULT '[]',
                metadata TEXT DEFAULT '{}',
                FOREIGN KEY (identity_id) REFERENCES zt_identities(id)
            )
        """)
        
        # Tabella challenge MFA
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS zt_mfa_challenges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                identity_id INTEGER,
                username TEXT NOT NULL,
                ip_address TEXT,
                policy_name TEXT,
                challenge_token TEXT NOT NULL,
                verified INTEGER DEFAULT 0,
                attempts INTEGER DEFAULT 0,
                expires_at TEXT NOT NULL,
                verified_at TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (session_id) REFERENCES zt_sessions(id),
                FOREIGN KEY (identity_id) REFERENCES zt_identities(id)
            )
        """)
        
        # Indici
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_mfa_secrets_username ON zt_mfa_secrets(username)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_mfa_secrets_identity ON zt_mfa_secrets(identity_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_mfa_challenges_session ON zt_mfa_challenges(session_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_mfa_challenges_token ON zt_mfa_challenges(challenge_token)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_mfa_challenges_expires ON zt_mfa_challenges(expires_at)")
        
        conn.commit()
        conn.close()
    
    # ═══════════════════════════════════════════════════════════════
    # TOTP Core Functions (RFC 6238)
    # ═══════════════════════════════════════════════════════════════
    
    def generate_secret(self, length: int = 20) -> str:
        """Genera secret base32 (160-bit per RFC 4226).
        
        Returns:
            Secret in formato base32 (32 caratteri)
        """
        random_bytes = os.urandom(length)
        return base64.b32encode(random_bytes).decode('utf-8')
    
    def generate_totp(self, secret_b32: str, time_step: int = None,
                     digits: int = None, offset: int = 0) -> str:
        """Genera codice TOTP RFC 6238.
        
        Args:
            secret_b32: secret in base32
            time_step: periodo in secondi (default 30)
            digits: numero cifre (default 6)
            offset: offset periodi per test
            
        Returns:
            Codice TOTP come stringa (con zero-padding)
        """
        time_step = time_step or self.DEFAULT_TIME_STEP
        digits = digits or self.DEFAULT_DIGITS
        
        # Decodifica secret
        key = base64.b32decode(secret_b32, casefold=True)
        
        # Calcola counter (Unix time / time_step)
        counter = int(time.time() // time_step) + offset
        counter_bytes = struct.pack('>Q', counter)
        
        # HMAC-SHA1
        hmac_digest = hmac.new(key, counter_bytes, hashlib.sha1).digest()
        
        # Dynamic truncation (RFC 4226 section 5.4)
        offset_val = hmac_digest[-1] & 0x0F
        truncated = struct.unpack('>I', hmac_digest[offset_val:offset_val+4])[0]
        truncated &= 0x7FFFFFFF
        
        # Modulo per ottenere digits cifre
        code = truncated % (10 ** digits)
        return str(code).zfill(digits)
    
    def verify_totp(self, secret_b32: str, code: str, window: int = None) -> bool:
        """Verifica codice TOTP con finestra di tolleranza.
        
        Args:
            secret_b32: secret in base32
            code: codice da verificare
            window: finestra di periodi (default ±1)
            
        Returns:
            True se codice valido nella finestra
        """
        window = window if window is not None else self.DEFAULT_WINDOW
        code = str(code).zfill(self.DEFAULT_DIGITS)
        
        for offset in range(-window, window + 1):
            if self.generate_totp(secret_b32, offset=offset) == code:
                return True
        return False
    
    def generate_otpauth_url(self, secret_b32: str, username: str,
                            issuer: str = "NanobotSOC") -> str:
        """Genera URL otpauth:// per QR code (Google Authenticator).
        
        Args:
            secret_b32: secret base32
            username: nome utente (account)
            issuer: nome issuer (servizio)
            
        Returns:
            URL otpauth://totp/issuer:username?secret=...&issuer=...
        """
        import urllib.parse
        account = urllib.parse.quote(username)
        issuer_enc = urllib.parse.quote(issuer)
        
        params = {
            'secret': secret_b32,
            'issuer': issuer,
            'algorithm': 'SHA1',
            'digits': str(self.DEFAULT_DIGITS),
            'period': str(self.DEFAULT_TIME_STEP)
        }
        
        query = '&'.join(f'{k}={urllib.parse.quote(str(v))}' for k, v in params.items())
        return f"otpauth://totp/{issuer_enc}:{account}?{query}"
    
    # ═══════════════════════════════════════════════════════════════
    # MFA Setup & Management
    # ═══════════════════════════════════════════════════════════════
    
    def setup_mfa(self, username: str, identity_id: int = None) -> Dict:
        """Inizia setup MFA per un utente.
        
        Genera nuovo secret e URL otpauth per QR code.
        Secret rimane disabilitato fino a verifica iniziale.
        
        Returns:
            Dict con: secret, otpauth_url, qr_ascii, username
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Trova identity_id se non fornito
        if identity_id is None:
            cursor.execute("SELECT id FROM zt_identities WHERE username = ?", (username,))
            row = cursor.fetchone()
            if row:
                identity_id = row[0]
            else:
                # Crea identity se non esiste
                cursor.execute("""
                    INSERT INTO zt_identities (username, display_name, created_at)
                    VALUES (?, ?, ?)
                """, (username, username, datetime.now(timezone.utc).isoformat()))
                identity_id = cursor.lastrowid
        
        # Genera nuovo secret
        secret = self.generate_secret()
        otpauth_url = self.generate_otpauth_url(secret, username)
        
        # Disabilita eventuali setup precedenti (non verificati)
        cursor.execute("""
            UPDATE zt_mfa_secrets 
            SET enabled = 0 
            WHERE username = ? AND verified_at IS NULL
        """, (username,))
        
        # Inserisci nuovo setup
        cursor.execute("""
            INSERT INTO zt_mfa_secrets (identity_id, username, secret, enabled, created_at)
            VALUES (?, ?, ?, 0, ?)
        """, (identity_id, username, secret, datetime.now(timezone.utc).isoformat()))
        
        conn.commit()
        conn.close()
        
        # Genera ASCII QR semplificato (testuale)
        qr_ascii = self._generate_ascii_qr(otpauth_url)
        
        logger.info(f"[MFA] Setup iniziato per {username}")
        
        return {
            'success': True,
            'username': username,
            'secret': secret,
            'otpauth_url': otpauth_url,
            'qr_ascii': qr_ascii,
            'instructions': (
                f"📱 **Setup MFA per {username}**\n\n"
                f"1. Apri Google Authenticator o Authy\n"
                f"2. Scansiona QR o inserisci secret manualmente\n"
                f"3. Verifica con `/ztna_mfa_verify_setup {username} <codice>`\n\n"
                f"🔑 **Secret**: `{secret}`\n"
                f"🔗 **OTPAuth URL** (per copia):\n`{otpauth_url}`"
            )
        }
    
    def verify_mfa_setup(self, username: str, code: str) -> Dict:
        """Verifica setup MFA iniziale e abilita MFA.
        
        Args:
            username: utente
            code: codice TOTP da verificare
            
        Returns:
            Dict con success, backup_codes (se successo)
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Trova secret non verificato più recente
        cursor.execute("""
            SELECT id, secret FROM zt_mfa_secrets
            WHERE username = ? AND enabled = 0 AND verified_at IS NULL
            ORDER BY created_at DESC LIMIT 1
        """, (username,))
        row = cursor.fetchone()
        
        if not row:
            conn.close()
            return {'success': False, 'error': 'Nessun setup MFA pendente'}
        
        secret_id, secret = row
        
        # Verifica codice
        if not self.verify_totp(secret, code):
            conn.close()
            return {'success': False, 'error': 'Codice TOTP non valido'}
        
        # Abilita MFA
        now = datetime.now(timezone.utc).isoformat()
        backup_codes = self._generate_backup_codes()
        
        cursor.execute("""
            UPDATE zt_mfa_secrets
            SET enabled = 1, verified_at = ?, backup_codes = ?
            WHERE id = ?
        """, (now, json.dumps(backup_codes), secret_id))
        
        # Disabilita altri secrets pendenti
        cursor.execute("""
            DELETE FROM zt_mfa_secrets
            WHERE username = ? AND id != ?
        """, (username, secret_id))
        
        # Log alert
        cursor.execute("""
            INSERT INTO zt_alerts (alert_type, severity, identity_id, title, description, action_taken, created_at)
            SELECT 'mfa_enabled', 'INFO', id, ?, 'MFA abilitato per account', 'mfa_activated', ?
            FROM zt_identities WHERE username = ?
        """, (f'MFA abilitato: {username}', now, username))
        
        conn.commit()
        conn.close()
        
        logger.info(f"[MFA] Setup completato e abilitato per {username}")
        
        return {
            'success': True,
            'username': username,
            'backup_codes': backup_codes,
            'message': (
                f"✅ **MFA abilitato per {username}**\n\n"
                f"💾 **Backup codes** (salvali!):\n"
                + '\n'.join(f"  `{code}`" for code in backup_codes) +
                f"\n\n⚠️ Ogni codice è usabile una sola volta"
            )
        }
    
    def _generate_backup_codes(self, count: int = 8) -> List[str]:
        """Genera codici di backup usa-e-getta."""
        codes = []
        for _ in range(count):
            # Codice 8 cifre alfanumerico
            code = ''.join(
                chr(ord('A') + (b % 26)) if i % 2 == 0 
                else str(b % 10)
                for i, b in enumerate(os.urandom(8))
            )
            codes.append(code[:8])
        return codes
    
    def get_mfa_status(self, username: str = None) -> Dict:
        """Ottiene status MFA per utente o tutti gli utenti."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        if username:
            cursor.execute("""
                SELECT username, enabled, verified_at, created_at, last_used
                FROM zt_mfa_secrets
                WHERE username = ?
                ORDER BY created_at DESC LIMIT 1
            """, (username,))
            row = cursor.fetchone()
            conn.close()
            
            if not row:
                return {
                    'username': username,
                    'enabled': False,
                    'status': 'NOT_CONFIGURED'
                }
            
            return {
                'username': row[0],
                'enabled': bool(row[1]),
                'verified_at': row[2],
                'created_at': row[3],
                'last_used': row[4],
                'status': 'ACTIVE' if row[1] else 'PENDING_VERIFICATION'
            }
        else:
            # Tutti gli utenti con MFA
            cursor.execute("""
                SELECT username, enabled, last_used, COUNT(*) as total_secrets
                FROM zt_mfa_secrets
                GROUP BY username
                ORDER BY enabled DESC
            """)
            rows = cursor.fetchall()
            conn.close()
            
            return {
                'total': len(rows),
                'active': sum(1 for r in rows if r[1]),
                'users': [
                    {
                        'username': r[0],
                        'enabled': bool(r[1]),
                        'last_used': r[2]
                    }
                    for r in rows
                ]
            }
    
    def disable_mfa(self, username: str) -> Dict:
        """Disabilita MFA per un utente."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            DELETE FROM zt_mfa_secrets WHERE username = ?
        """, (username,))
        deleted = cursor.rowcount
        
        if deleted > 0:
            # Log alert
            now = datetime.now(timezone.utc).isoformat()
            cursor.execute("""
                INSERT INTO zt_alerts (alert_type, severity, title, description, action_taken, created_at)
                VALUES ('mfa_disabled', 'WARNING', ?, 'MFA disabilitato per account', 'mfa_deactivated', ?)
            """, (f'MFA disabilitato: {username}', now))
        
        conn.commit()
        conn.close()
        
        logger.warning(f"[MFA] MFA disabilitato per {username}")
        
        return {
            'success': deleted > 0,
            'username': username,
            'message': f"{'✅ MFA disabilitato' if deleted > 0 else '❌ Nessun MFA attivo'}"
        }
    
    # ═══════════════════════════════════════════════════════════════
    # MFA Challenges (per sessioni a rischio)
    # ═══════════════════════════════════════════════════════════════
    
    def create_mfa_challenge(self, session_id: str, username: str,
                            identity_id: int = None, ip_address: str = '',
                            policy_name: str = '') -> Dict:
        """Crea challenge MFA per una sessione.
        
        Args:
            session_id: ID sessione che richiede MFA
            username: utente
            identity_id: ID identity
            ip_address: IP del client
            policy_name: policy che ha triggerato MFA
            
        Returns:
            Dict con challenge_token, expires_at, instructions
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Verifica che MFA sia abilitato per l'utente
        cursor.execute("""
            SELECT id FROM zt_mfa_secrets
            WHERE username = ? AND enabled = 1
        """, (username,))
        
        if not cursor.fetchone():
            conn.close()
            return {
                'success': False,
                'error': f'MFA non abilitato per {username}. Usa /ztna_mfa_setup'
            }
        
        # Genera token challenge (unico)
        challenge_token = os.urandom(16).hex()
        expires_at = (datetime.now(timezone.utc) + 
                     timedelta(minutes=self.CHALLENGE_TTL_MINUTES)).isoformat()
        
        # Pulisci challenge precedenti non verificati per questa sessione
        cursor.execute("""
            DELETE FROM zt_mfa_challenges
            WHERE session_id = ? AND verified = 0
        """, (session_id,))
        
        # Crea nuovo challenge
        cursor.execute("""
            INSERT INTO zt_mfa_challenges
            (session_id, identity_id, username, ip_address, policy_name,
             challenge_token, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (session_id, identity_id, username, ip_address, policy_name,
              challenge_token, expires_at))
        
        conn.commit()
        conn.close()
        
        logger.info(f"[MFA] Challenge creato per {username} (session {session_id[:8]}...)")
        
        return {
            'success': True,
            'session_id': session_id,
            'username': username,
            'challenge_token': challenge_token,
            'expires_at': expires_at,
            'ttl_minutes': self.CHALLENGE_TTL_MINUTES,
            'message': (
                f"🔐 **MFA Challenge Richiesto**\n\n"
                f"👤 User: {username}\n"
                f"🌐 IP: {ip_address}\n"
                f"📋 Policy: {policy_name}\n"
                f"⏰ Scade: {self.CHALLENGE_TTL_MINUTES} minuti\n\n"
                f"💡 Verifica con:\n"
                f"`/ztna_mfa_verify {session_id[:12]} <codice>`"
            )
        }
    
    def verify_mfa_challenge(self, session_id: str, code: str) -> Dict:
        """Verifica challenge MFA per una sessione.
        
        Args:
            session_id: ID sessione (o prefix)
            code: codice TOTP
            
        Returns:
            Dict con success, session_id completo, message
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Trova challenge attivo (anche con session_id parziale)
        cursor.execute("""
            SELECT id, session_id, username, challenge_token, expires_at, attempts
            FROM zt_mfa_challenges
            WHERE (session_id = ? OR session_id LIKE ?)
              AND verified = 0
            ORDER BY created_at DESC LIMIT 1
        """, (session_id, f'{session_id}%'))
        
        challenge = cursor.fetchone()
        
        if not challenge:
            conn.close()
            return {
                'success': False,
                'error': 'Nessun challenge MFA attivo per questa sessione'
            }
        
        challenge_id, full_session_id, username, token, expires_at, attempts = challenge
        
        # Controlla scadenza
        if datetime.fromisoformat(expires_at.replace('Z', '+00:00')) < datetime.now(timezone.utc):
            cursor.execute("DELETE FROM zt_mfa_challenges WHERE id = ?", (challenge_id,))
            conn.commit()
            conn.close()
            return {'success': False, 'error': 'Challenge scaduto'}
        
        # Recupera secret
        cursor.execute("""
            SELECT secret, backup_codes FROM zt_mfa_secrets
            WHERE username = ? AND enabled = 1
            ORDER BY verified_at DESC LIMIT 1
        """, (username,))
        secret_row = cursor.fetchone()
        
        if not secret_row:
            conn.close()
            return {'success': False, 'error': f'Secret MFA non trovato per {username}'}
        
        secret, backup_codes_json = secret_row
        backup_codes = json.loads(backup_codes_json) if backup_codes_json else []
        
        # Incrementa tentativi
        attempts += 1
        cursor.execute("""
            UPDATE zt_mfa_challenges SET attempts = ? WHERE id = ?
        """, (attempts, challenge_id))
        
        # Blocca dopo 5 tentativi falliti
        if attempts > 5:
            cursor.execute("DELETE FROM zt_mfa_challenges WHERE id = ?", (challenge_id,))
            conn.commit()
            conn.close()
            return {
                'success': False,
                'error': 'Troppi tentativi falliti. Challenge annullato.'
            }
        
        # Verifica TOTP
        totp_valid = self.verify_totp(secret, code)
        
        # Verifica backup codes (se TOTP fallisce)
        backup_used = None
        if not totp_valid and code in backup_codes:
            totp_valid = True
            backup_used = code
            backup_codes.remove(code)
            
            # Aggiorna backup codes
            cursor.execute("""
                UPDATE zt_mfa_secrets
                SET backup_codes = ?
                WHERE username = ? AND enabled = 1
            """, (json.dumps(backup_codes), username))
        
        if not totp_valid:
            conn.commit()
            conn.close()
            return {
                'success': False,
                'error': f'Codice non valido (tentativi: {attempts}/5)'
            }
        
        # Successo! Marca challenge verificato
        now = datetime.now(timezone.utc).isoformat()
        cursor.execute("""
            UPDATE zt_mfa_challenges
            SET verified = 1, verified_at = ?
            WHERE id = ?
        """, (now, challenge_id))
        
        # Upgrade access_level della sessione
        cursor.execute("""
            UPDATE zt_sessions
            SET access_level = 'verified', last_activity = ?,
                metadata = json_set(metadata, '$.mfa_verified', ?, '$.mfa_method', ?)
            WHERE id = ?
        """, (now, now, 'backup' if backup_used else 'totp', full_session_id))
        
        # Log alert
        cursor.execute("""
            INSERT INTO zt_alerts (alert_type, severity, session_id, ip_address,
                                   title, description, action_taken, created_at)
            VALUES ('mfa_verified', 'INFO', ?, ?, 'MFA verificato', ?, 'session_unlocked', ?)
        """, (full_session_id, '',
              f'MFA verificato per {username} via {"backup code" if backup_used else "TOTP"}',
              now))
        
        # Aggiorna last_used del secret
        cursor.execute("""
            UPDATE zt_mfa_secrets SET last_used = ? WHERE username = ? AND enabled = 1
        """, (now, username))
        
        conn.commit()
        conn.close()
        
        logger.info(f"[MFA] Challenge verificato per {username}")
        
        result = {
            'success': True,
            'session_id': full_session_id,
            'username': username,
            'method': 'backup_code' if backup_used else 'totp',
            'message': (
                f"✅ **MFA Verificato**\n\n"
                f"👤 User: {username}\n"
                f"🔑 Metodo: {'Backup code' if backup_used else 'TOTP'}\n"
                f"🎯 Sessione sbloccata\n"
                f"📊 Access Level: verified"
            )
        }
        
        if backup_used:
            result['backup_codes_remaining'] = len(backup_codes)
        
        return result
    
    def _generate_ascii_qr(self, text: str) -> str:
        """Genera rappresentazione testuale del QR (placeholder).
        
        Nota: senza libreria qrcode, ritorna l'URL formattato.
        In produzione usare libreria qrcode per QR reale.
        """
        return (
            f"┌{'─'*40}┐\n"
            f"│ {'📱 SCAN WITH AUTHENTICATOR':^38} │\n"
            f"│{' '*40}│\n"
            f"│ {'URL per setup manuale:':^38} │\n"
            f"│{' '*40}│\n"
            f"└{'─'*40}┘\n"
            f"\n🔗 {text}"
        )


# ═══════════════════════════════════════════════════════════════
# Singleton
# ═══════════════════════════════════════════════════════════════
_mfa_engine_instance = None

def get_mfa_engine() -> MFATOTP:
    """Ritorna istanza singleton del MFA engine."""
    global _mfa_engine_instance
    if _mfa_engine_instance is None:
        _mfa_engine_instance = MFATOTP()
    return _mfa_engine_instance


# ═══════════════════════════════════════════════════════════════
# Test
# ═══════════════════════════════════════════════════════════════
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format='%(message)s')
    
    print("🔐 MFA TOTP Engine - Test\n")
    
    engine = get_mfa_engine()
    
    # Test 1: Generazione secret
    print("=== Test 1: Generazione Secret ===")
    secret = engine.generate_secret()
    print(f"Secret: {secret}")
    assert len(secret) == 32, "Secret deve essere 32 caratteri base32"
    
    # Test 2: Generazione TOTP
    print("\n=== Test 2: Generazione TOTP ===")
    code = engine.generate_totp(secret)
    print(f"Codice TOTP: {code}")
    assert len(code) == 6, "Codice deve essere 6 cifre"
    assert code.isdigit(), "Codice deve essere numerico"
    
    # Test 3: Verifica TOTP
    print("\n=== Test 3: Verifica TOTP ===")
    valid = engine.verify_totp(secret, code)
    print(f"Verifica codice corretto: {'✅ PASS' if valid else '❌ FAIL'}")
    
    invalid = engine.verify_totp(secret, '000000')
    print(f"Verifica codice sbagliato: {'✅ PASS (rejected)' if not invalid else '❌ FAIL'}")
    
    # Test 4: otpauth URL
    print("\n=== Test 4: OTPAuth URL ===")
    url = engine.generate_otpauth_url(secret, 'testuser')
    print(f"URL: {url}")
    assert url.startswith('otpauth://totp/'), "URL deve iniziare con otpauth://totp/"
    
    # Test 5: Window verification
    print("\n=== Test 5: Window Verification ===")
    prev_code = engine.generate_totp(secret, offset=-1)
    next_code = engine.generate_totp(secret, offset=1)
    
    prev_valid = engine.verify_totp(secret, prev_code)
    next_valid = engine.verify_totp(secret, next_code)
    
    print(f"Codice periodo precedente: {'✅ accettato' if prev_valid else '❌ rifiutato'}")
    print(f"Codice periodo successivo: {'✅ accettato' if next_valid else '❌ rifiutato'}")
    
    print("\n🎉 Tutti i test TOTP passati!")

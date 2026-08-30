"""
Canary Tokens Engine v1.0 - Deception Module
Genera e valida file civetta per rilevare lateral movement e reconnaissance.

Tipi supportati:
- AWS Credentials (AKIA format)
- SSH Keypairs (RSA/Ed25519)
- JWT Tokens (firmati con chiave civetta)
- Environment Files (.env con password fake)

Quando un token viene usato, triggera:
- Alert CRITICAL immediato
- Auto-ban IP
- Log dettagliato con GeoIP enrichment
"""

import os
import json
import sqlite3
import hashlib
import secrets
import string
import base64
from datetime import datetime, timedelta
from typing import Optional, Dict, List, Tuple


# Cryptography library (opzionale - per SSH keypairs)
try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, ed25519
    from cryptography.hazmat.backends import default_backend
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

# PyJWT library (opzionale - per JWT tokens)
try:
    import jwt
    JWT_AVAILABLE = True
except ImportError:
    JWT_AVAILABLE = False
# ============================================================
# RESPONSE POLICY CONFIGURATION (FASE 3)
# ============================================================

RESPONSE_POLICY = {
    "aws": {
        "severity": "CRITICAL",
        "auto_ban": True,
        "ban_duration": "24h",
        "telegram_alert": True,
        "alert_template": "critical",
        "playbook": "critical.yml",
        "correlation_check": True,
        "mitre_techniques": ["T1552.001"]
    },
    "kubeconfig": {
        "severity": "CRITICAL",
        "auto_ban": True,
        "ban_duration": "24h",
        "telegram_alert": True,
        "alert_template": "critical",
        "playbook": "critical.yml",
        "correlation_check": True,
        "mitre_techniques": ["T1552.001"]
    },
    "vault": {
        "severity": "CRITICAL",
        "auto_ban": True,
        "ban_duration": "24h",
        "telegram_alert": True,
        "alert_template": "critical",
        "playbook": "critical.yml",
        "correlation_check": True,
        "mitre_techniques": ["T1552.001"]
    },
    "docker": {
        "severity": "HIGH",
        "auto_ban": False,
        "ban_duration": None,
        "telegram_alert": True,
        "alert_template": "high",
        "playbook": "high.yml",
        "correlation_check": True,
        "mitre_techniques": ["T1552.001"]
    },
    "ssh": {
        "severity": "HIGH",
        "auto_ban": False,
        "ban_duration": None,
        "telegram_alert": True,
        "alert_template": "high",
        "playbook": "high.yml",
        "correlation_check": True,
        "mitre_techniques": ["T1552.004"]
    },
    "known_hosts": {
        "severity": "MEDIUM",
        "auto_ban": False,
        "ban_duration": None,
        "telegram_alert": True,
        "alert_template": "medium",
        "playbook": "medium.yml",
        "correlation_check": True,
        "mitre_techniques": ["T1552.004"]
    },
    "pgpass": {
        "severity": "HIGH",
        "auto_ban": False,
        "ban_duration": None,
        "telegram_alert": True,
        "alert_template": "high",
        "playbook": "high.yml",
        "correlation_check": True,
        "mitre_techniques": ["T1552"]
    },
    "jwt": {
        "severity": "MEDIUM",
        "auto_ban": False,
        "ban_duration": None,
        "telegram_alert": True,
        "alert_template": "medium",
        "playbook": "medium.yml",
        "correlation_check": True,
        "mitre_techniques": ["T1550.001"]
    },
    "env": {
        "severity": "LOW",
        "auto_ban": False,
        "ban_duration": None,
        "telegram_alert": True,
        "alert_template": "low",
        "playbook": "low.yml",
        "correlation_check": False,
        "mitre_techniques": ["T1552"]
    }
}

# ============================================================
# MITRE ATT&CK TACTICS MAPPING (FASE 4 - Mini Matrix)
# ============================================================
MITRE_TACTICS = {
    # Credential Access
    "T1552": "Credential Access",
    "T1552.001": "Credential Access",  # Credentials In Files
    "T1552.004": "Credential Access",  # Private Keys
    "T1552.005": "Credential Access",  # Cloud Instance Metadata API
    "T1555": "Credential Access",      # Credentials from Password Stores
    "T1003": "Credential Access",      # OS Credential Dumping
    "T1110": "Credential Access",      # Brute Force
    
    # Defense Evasion
    "T1550": "Defense Evasion",
    "T1550.001": "Defense Evasion",    # Application Access Token
    "T1027": "Defense Evasion",        # Obfuscated Files
    "T1070": "Defense Evasion",        # Indicator Removal
    "T1036": "Defense Evasion",        # Masquerading
    
    # Discovery
    "T1046": "Discovery",              # Network Service Scanning
    "T1082": "Discovery",              # System Information Discovery
    "T1083": "Discovery",              # File and Directory Discovery
    "T1057": "Discovery",              # Process Discovery
    "T1518": "Discovery",              # Software Discovery
    
    # Lateral Movement
    "T1021": "Lateral Movement",       # Remote Services
    "T1021.004": "Lateral Movement",   # SSH
    "T1570": "Lateral Movement",       # Lateral Tool Transfer
    
    # Collection
    "T1005": "Collection",             # Data from Local System
    "T1530": "Collection",             # Data from Cloud Storage
    
    # Initial Access
    "T1190": "Initial Access",         # Exploit Public-Facing Application
    "T1078": "Initial Access",         # Valid Accounts
    
    # Execution
    "T1059": "Execution",              # Command and Scripting Interpreter
    "T1053": "Execution",              # Scheduled Task/Job
}





import logging
logger = logging.getLogger("nanobot.canary")


# ============================================================
# DEPLOYMENT HINTS - Guida al posizionamento dei token
# ============================================================


# ============================================================
# DEPLOYMENT HINTS - Guida al posizionamento dei token
# ============================================================

DEPLOYMENT_HINTS = {
    "aws": {
        "path": "~/.aws/credentials",
        "environment": "Developer workstations, CI/CD runners, backup servers",
        "risk": "Credential theft + cloud pivot",
        "description": "Credenziali AWS archiviate in file di configurazione. Se triggerato, indica che un attaccante ha ottenuto accesso al filesystem e sta cercando credenziali cloud.",
        "mitre": "T1552.001 - Credentials In Files",
        "detection_value": "HIGH - Indica lateral movement verso cloud infrastructure"
    },
    "kubeconfig": {
        "path": "~/.kube/config",
        "environment": "CI/CD runners, developer laptops, admin workstations",
        "risk": "Container escape + cluster takeover",
        "description": "Configurazione Kubernetes con credenziali di accesso al cluster. Se triggerato, indica tentativo di accesso non autorizzato a infrastrutture containerizzate.",
        "mitre": "T1552.001 - Credentials In Files",
        "detection_value": "CRITICAL - Indica possibile compromissione completa del cluster"
    },
    "vault": {
        "path": "/etc/vault/token o ~/.vault-token",
        "environment": "Application servers, config management systems",
        "risk": "Secrets exfiltration",
        "description": "Token HashiCorp Vault per accesso a secrets management. Se triggerato, indica tentativo di furto di segreti aziendali.",
        "mitre": "T1552.001 - Credentials In Files",
        "detection_value": "CRITICAL - Indica accesso a secrets sensibili"
    },
    "docker": {
        "path": "~/.docker/config.json",
        "environment": "Developer workstations, CI/CD runners, build servers",
        "risk": "Registry access + image poisoning",
        "description": "Configurazione Docker con credenziali registry. Se triggerato, indica tentativo di accesso a container registry privati.",
        "mitre": "T1552.001 - Credentials In Files",
        "detection_value": "HIGH - Indica possibile supply chain attack"
    },
    "ssh": {
        "path": "~/.ssh/id_rsa o ~/.ssh/id_ed25519",
        "environment": "Backup servers, admin workstations, jump hosts",
        "risk": "Lateral movement via SSH",
        "description": "Chiave privata SSH per accesso remoto. Se triggerato, indica che un attaccante ha copiato la chiave e sta tentando di usarla per muoversi lateralmente.",
        "mitre": "T1552.004 - Private Keys",
        "detection_value": "CRITICAL - Indica lateral movement attivo"
    },
    "known_hosts": {
        "path": "~/.ssh/known_hosts",
        "environment": "Any system with SSH client",
        "risk": "Reconnaissance + trust relationship mapping",
        "description": "File known_hosts con lista di host attendibili. Se triggerato, indica reconnaissance per mappare relazioni di trust tra sistemi.",
        "mitre": "T1552.004 - Private Keys",
        "detection_value": "MEDIUM - Indica reconnaissance attiva"
    },
    "jwt": {
        "path": "Application config, environment variables, cookies",
        "environment": "Web applications, API gateways, mobile backends",
        "risk": "Session hijacking + privilege escalation",
        "description": "JSON Web Token per autenticazione applicativa. Se triggerato, indica tentativo di riuso di token rubati.",
        "mitre": "T1550.001 - Application Access Token",
        "detection_value": "HIGH - Indica uso di credenziali rubate"
    },
    "env": {
        "path": "/app/.env, ~/.env, /etc/environment",
        "environment": "Web applications, microservices, containers",
        "risk": "Configuration disclosure + credential theft",
        "description": "File .env con variabili d'ambiente contenenti secrets. Se triggerato, indica che un attaccante sta cercando di leggere configurazioni sensibili.",
        "mitre": "T1552 - Unsecured Credentials",
        "detection_value": "MEDIUM - Indica ricerca di secrets"
    },
    "pgpass": {
        "path": "~/.pgpass",
        "environment": "Database clients, admin workstations, ETL servers",
        "risk": "Database access + data exfiltration",
        "description": "File password PostgreSQL con credenziali in chiaro. Se triggerato, indica tentativo di accesso non autorizzato a database.",
        "mitre": "T1552 - Unsecured Credentials",
        "detection_value": "HIGH - Indica tentativo di accesso a dati sensibili"
    }
}


class CanaryTokensEngine:
    """
    Canary Tokens Generator & Validator
    
    Genera tokens realistici che, se usati, triggerano alert immediati.
    Tutti i tokens sono memorizzati nel DB con hash (non in plaintext).
    """
    
    def __init__(self):
        self.db_path = "/opt/nanobot/data/canary_tokens.db"
        self._correlation_cache = {}  # Cache server-side per IP correlation
        self._cache_ttl = 300  # 5 minuti TTL
        self._init_db()
        

    def get_policy_for_token(self, token_type: str, token_id: str = None) -> dict:
        """
        Recupera la policy per un token.
        Se esiste un override per il token specifico, usa quello.
        Altrimenti usa la policy standard per il tipo.
        """
        # Cerca override per token specifico
        if token_id:
            try:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT override_policy FROM token_policies 
                    WHERE token_id = ?
                """, (token_id,))
                result = cursor.fetchone()
                conn.close()
                
                if result and result[0]:
                    import json
                    override = json.loads(result[0])
                    return override
            except Exception as e:
                print(f"Error fetching token policy override: {e}")
        
        # Usa policy standard per il tipo
        return RESPONSE_POLICY.get(token_type, RESPONSE_POLICY["env"])
    
    def save_policy_for_type(self, token_type: str, policy: dict):
        """Salva policy custom per un tipo di token."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO token_policies (token_id, token_type, override_policy)
                VALUES (?, ?, ?)
            """, (f"__type__{token_type}", token_type, json.dumps(policy)))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            print(f"Error saving policy for type: {e}")
            return False
    
    def save_policy_override(self, token_id: str, token_type: str, policy: dict):
        """Salva override policy per un token specifico."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO token_policies (token_id, token_type, override_policy)
                VALUES (?, ?, ?)
            """, (token_id, token_type, json.dumps(policy)))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            print(f"Error saving policy override: {e}")
            return False
    
    def get_all_policies(self) -> dict:
        """Recupera tutte le policy (standard + custom)."""
        policies = RESPONSE_POLICY.copy()
        
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("""
                SELECT token_type, override_policy FROM token_policies 
                WHERE token_id LIKE '__type__%'
            """)
            results = cursor.fetchall()
            conn.close()
            
            for token_type, override_json in results:
                if override_json:
                    import json
                    policies[token_type] = json.loads(override_json)
        except Exception as e:
            print(f"Error fetching all policies: {e}")
        
        return policies


    def get_mitre_matrix(self, token_id: str) -> dict:
        """
        Ritorna la mini-matrix MITRE per un token specifico.
        Aggrega tecniche, tattiche e numero hit.
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Query: tutti i hit per questo token con MITRE technique
            cursor.execute("""
                SELECT mitre_technique
                FROM canary_hits
                WHERE token_id = ? AND mitre_technique IS NOT NULL AND mitre_technique != ''
            """, (token_id,))
            
            # Aggrega tecniche (gestendo JSON array, liste, valori singoli)
            technique_counts = {}
            import json
            
            for (mitre_value,) in cursor.fetchall():
                if not mitre_value:
                    continue
                
                # Prova a parsare come JSON array
                techniques_in_hit = []
                try:
                    parsed = json.loads(mitre_value)
                    if isinstance(parsed, list):
                        techniques_in_hit = parsed
                    else:
                        techniques_in_hit = [mitre_value]
                except (json.JSONDecodeError, TypeError):
                    # Se non è JSON, potrebbe essere CSV o valore singolo
                    # Gestisci casi come "T1552.001,T1046" o "T1552.001"
                    techniques_in_hit = [t.strip() for t in mitre_value.split(',') if t.strip()]
                
                for tech in techniques_in_hit:
                    tech = tech.strip()
                    if tech:
                        technique_counts[tech] = technique_counts.get(tech, 0) + 1
            
            conn.close()
            
            # Costruisci risposta con mapping tattiche
            techniques = []
            for technique_id, hit_count in sorted(technique_counts.items(), key=lambda x: -x[1]):
                tactic = MITRE_TACTICS.get(technique_id, "Unknown")
                techniques.append({
                    "technique": technique_id,
                    "tactic": tactic,
                    "hits": hit_count
                })
            
            return {
                "token_id": token_id,
                "techniques": techniques,
                "total_techniques": len(techniques),
                "total_hits": sum(t["hits"] for t in techniques)
            }
        except Exception as e:
            print(f"Error getting MITRE matrix: {e}")
            import traceback
            traceback.print_exc()
            return {"token_id": token_id, "techniques": [], "total_techniques": 0, "total_hits": 0}


    def _init_db(self):
        """Inizializza il database SQLite con le tabelle necessarie."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Tabella tokens
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS canary_tokens (
                id TEXT PRIMARY KEY,
                type TEXT NOT NULL,
                value_hash TEXT NOT NULL,
                metadata TEXT,
                created_at TEXT NOT NULL,
                deployed_at TEXT,
                status TEXT DEFAULT 'active',
                triggered_by TEXT,
                triggered_at TEXT
            )
        """)
        
        # Tabella hits
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS canary_hits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                src_ip TEXT,
                user_agent TEXT,
                validation_endpoint TEXT,
                geo TEXT,
                asn TEXT,
                FOREIGN KEY (token_id) REFERENCES canary_tokens(id)
            )
        """)
        
        conn.commit()
        conn.close()
        logger.info("Canary tokens database initialized")
    
    def _generate_id(self) -> str:
        """Genera un ID univoco per il token."""
        return secrets.token_hex(16)
    
    def _hash_value(self, value: str) -> str:
        """Hash SHA256 del valore del token (non salviamo in plaintext)."""
        return hashlib.sha256(value.encode()).hexdigest()
    
    # ============================================================
    # GENERATORI CANARY TOKENS
    # ============================================================
    
    def generate_aws_credentials(self, metadata: Optional[Dict] = None, ttl_hours: int = 0, one_shot: int = 0, auto_rotate: int = 0) -> Dict:
        """
        Genera credenziali AWS fake ma realistiche.
        
        Formato:
        - Access Key: AKIA + 16 caratteri alfanumerici
        - Secret Key: 40 caratteri base64-like
        
        Ritorna dict con id, access_key, secret_key, metadata
        """
        # Access Key: AKIA + 16 chars (formato AWS reale)
        access_key = "AKIA" + ''.join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16))
        
        # Secret Key: 40 chars base64-like
        secret_key = ''.join(secrets.choice(string.ascii_letters + string.digits + '+/') for _ in range(40))
        
        token_id = self._generate_id()
        value_to_hash = f"{access_key}:{secret_key}"
        value_hash = self._hash_value(value_to_hash)
        
        metadata = metadata or {}
        metadata.update({
            "access_key": access_key,
            "secret_key": secret_key,
            "type_display": "AWS Credentials"
        })
        
        # Salva nel DB
        self._save_token(token_id, "aws", value_hash, metadata, ttl_hours=ttl_hours, one_shot=one_shot, auto_rotate=auto_rotate)
        
        logger.info(f"Generated AWS canary token: {token_id}")
        
        return {
            "id": token_id,
            "type": "aws",
            "access_key": access_key,
            "secret_key": secret_key,
            "metadata": metadata
        }
    
    def generate_ssh_keypair(self, key_type: str = "ed25519", metadata: Optional[Dict] = None, ttl_hours: int = 0, one_shot: int = 0, auto_rotate: int = 0) -> Dict:
        """
        Genera una coppia SSH keypair (pub + priv).
        
        Args:
            key_type: 'rsa' (4096 bit) o 'ed25519'
            metadata: info aggiuntive
            
        Ritorna dict con id, private_key, public_key, metadata
        """
        if not CRYPTO_AVAILABLE:
            raise RuntimeError("cryptography library non disponibile")
        
        if key_type == "rsa":
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=4096,
                backend=default_backend()
            )
        elif key_type == "ed25519":
            private_key = ed25519.Ed25519PrivateKey.generate()
        else:
            raise ValueError(f"Key type non supportato: {key_type}")
        
        # Serializza in formato PEM
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.OpenSSH,
            encryption_algorithm=serialization.NoEncryption()
        ).decode('utf-8')
        
        public_key = private_key.public_key()
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH
        ).decode('utf-8')
        
        token_id = self._generate_id()
        value_to_hash = private_pem
        value_hash = self._hash_value(value_to_hash)
        
        metadata = metadata or {}
        metadata.update({
            "key_type": key_type,
            "public_key": public_pem,
            "private_key": private_pem,
            "type_display": f"SSH Keypair ({key_type.upper()})"
        })
        
        self._save_token(token_id, "ssh", value_hash, metadata, ttl_hours=ttl_hours, one_shot=one_shot, auto_rotate=auto_rotate)
        
        logger.info(f"Generated SSH canary token: {token_id}")
        
        return {
            "id": token_id,
            "type": "ssh",
            "private_key": private_pem,
            "public_key": public_pem,
            "metadata": metadata
        }
    
    def generate_jwt_token(self, payload: Optional[Dict] = None, metadata: Optional[Dict] = None, ttl_hours: int = 0, one_shot: int = 0, auto_rotate: int = 0) -> Dict:
        """
        Genera un JWT token firmato con chiave civetta.
        
        Args:
            payload: contenuto del token (default: user/admin fake)
            metadata: info aggiuntive
            
        Ritorna dict con id, token, secret_key, metadata
        """
        if not JWT_AVAILABLE:
            raise RuntimeError("PyJWT library non disponibile")
        
        # Chiave segreta fake
        secret_key = secrets.token_urlsafe(32)
        
        # Payload realistico
        if not payload:
            payload = {
                "sub": "admin",
                "name": "Canary Admin",
                "role": "superuser",
                "iat": datetime.utcnow().timestamp(),
                "exp": (datetime.utcnow() + timedelta(days=365)).timestamp()
            }
        
        # Firma il token
        token = jwt.encode(payload, secret_key, algorithm="HS256")
        
        token_id = self._generate_id()
        value_to_hash = token
        value_hash = self._hash_value(value_to_hash)
        
        metadata = metadata or {}
        metadata.update({
            "secret_key": secret_key,
            "payload": payload,
            "token": token,
            "type_display": "JWT Token"
        })
        
        self._save_token(token_id, "jwt", value_hash, metadata, ttl_hours=ttl_hours, one_shot=one_shot, auto_rotate=auto_rotate)
        
        logger.info(f"Generated JWT canary token: {token_id}")
        
        return {
            "id": token_id,
            "type": "jwt",
            "token": token,
            "secret_key": secret_key,
            "payload": payload,
            "metadata": metadata
        }
    
    def generate_env_file(self, variables: Optional[Dict] = None, metadata: Optional[Dict] = None, ttl_hours: int = 0, one_shot: int = 0, auto_rotate: int = 0) -> Dict:
        """
        Genera un file .env con variabili fake realistiche.
        
        Args:
            variables: dict di variabili (default: set standard)
            metadata: info aggiuntive
            
        Ritorna dict con id, env_content, metadata
        """
        if not variables:
            variables = {
                "DB_HOST": "db.internal.company.com",
                "DB_PORT": "5432",
                "DB_USER": "admin",
                "DB_PASSWORD": secrets.token_urlsafe(24),
                "API_KEY": "sk-" + secrets.token_urlsafe(32),
                "SECRET_KEY": secrets.token_urlsafe(48),
                "AWS_ACCESS_KEY_ID": "AKIA" + ''.join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16)),
                "AWS_SECRET_ACCESS_KEY": ''.join(secrets.choice(string.ascii_letters + string.digits + '+/') for _ in range(40))
            }
        
        # Genera contenuto .env
        env_content = "# Environment Configuration\n"
        env_content += "# Generated: " + datetime.utcnow().isoformat() + "\n\n"
        for key, value in variables.items():
            env_content += f"{key}={value}\n"
        
        token_id = self._generate_id()
        value_to_hash = env_content
        value_hash = self._hash_value(value_to_hash)
        
        metadata = metadata or {}
        metadata.update({
            "variables": variables,
            "env_content": env_content,
            "type_display": "Environment File (.env)"
        })
        
        self._save_token(token_id, "env", value_hash, metadata, ttl_hours=ttl_hours, one_shot=one_shot, auto_rotate=auto_rotate)
        
        logger.info(f"Generated ENV canary token: {token_id}")
        
        return {
            "id": token_id,
            "type": "env",
            "env_content": env_content,
            "variables": variables,
            "metadata": metadata
        }
    
    def generate_docker_config(self, metadata: Optional[Dict] = None, ttl_hours: int = 0, one_shot: int = 0, auto_rotate: int = 0) -> Dict:
        """
        Genera un fake docker config.json con registry credentials.
        
        Formato realistico di ~/.docker/config.json
        """
        registry_url = "registry.internal.company.com"
        username = "deploy-bot"
        password = secrets.token_urlsafe(24)
        
        import base64
        auth_string = f"{username}:{password}"
        auth_b64 = base64.b64encode(auth_string.encode()).decode()
        
        config = {
            "auths": {
                registry_url: {
                    "auth": auth_b64,
                    "email": f"{username}@company.com"
                }
            },
            "HttpHeaders": {
                "User-Agent": "Docker-Client/20.10.12 (linux)"
            }
        }
        
        import json
        config_content = json.dumps(config, indent=2)
        
        token_id = self._generate_id()
        value_hash = self._hash_value(config_content)
        
        metadata = metadata or {}
        metadata.update({
            "config_content": config_content,
            "registry_url": registry_url,
            "username": username,
            "password": password,
            "type_display": "Docker Config (~/.docker/config.json)"
        })
        
        self._save_token(token_id, "docker", value_hash, metadata, ttl_hours=ttl_hours, one_shot=one_shot, auto_rotate=auto_rotate)
        logger.info(f"Generated Docker config canary: {token_id}")
        
        return {
            "id": token_id,
            "type": "docker",
            "config_content": config_content,
            "metadata": metadata
        }
    
    def generate_kubeconfig(self, metadata: Optional[Dict] = None, ttl_hours: int = 0, one_shot: int = 0, auto_rotate: int = 0) -> Dict:
        """
        Genera un fake kubeconfig file per Kubernetes.
        
        Formato YAML standard di ~/.kube/config
        """
        cluster_name = "prod-cluster"
        server_url = "https://k8s-api.internal.company.com:6443"
        username = "admin"
        token = secrets.token_urlsafe(64)
        ca_cert = """-----BEGIN CERTIFICATE-----
MIIDXTCCAkWgAwIBAgIJAJC1HiIAZAiUMA0GCSqGSIb3Qw0teleQDf4teleQDf4
teleQDf4teleQDf4teleQDf4teleQDf4teleQDf4teleQDf4teleQDf4teleQDf4
-----END CERTIFICATE-----"""
        
        kubeconfig_content = f"""apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: {ca_cert.replace(chr(10), '')}
    server: {server_url}
  name: {cluster_name}
contexts:
- context:
    cluster: {cluster_name}
    user: {username}
  name: {cluster_name}
current-context: {cluster_name}
preferences: {{}}
users:
- name: {username}
  user:
    token: {token}
"""
        
        token_id = self._generate_id()
        value_hash = self._hash_value(kubeconfig_content)
        
        metadata = metadata or {}
        metadata.update({
            "kubeconfig_content": kubeconfig_content,
            "cluster_name": cluster_name,
            "server_url": server_url,
            "username": username,
            "token": token,
            "type_display": "Kubeconfig (~/.kube/config)"
        })
        
        self._save_token(token_id, "kubeconfig", value_hash, metadata, ttl_hours=ttl_hours, one_shot=one_shot, auto_rotate=auto_rotate)
        logger.info(f"Generated Kubeconfig canary: {token_id}")
        
        return {
            "id": token_id,
            "type": "kubeconfig",
            "kubeconfig_content": kubeconfig_content,
            "metadata": metadata
        }
    
    def generate_vault_token(self, metadata: Optional[Dict] = None, ttl_hours: int = 0, one_shot: int = 0, auto_rotate: int = 0) -> Dict:
        """
        Genera un fake Vault token (HashiCorp Vault).
        
        Formato: s.xxxxxxxxxxxxxxxxxxxxxxx (24 chars)
        """
        token = "s." + secrets.token_urlsafe(24)[:24]
        
        token_id = self._generate_id()
        value_hash = self._hash_value(token)
        
        metadata = metadata or {}
        metadata.update({
            "token": token,
            "vault_addr": "https://vault.internal.company.com:8200",
            "type_display": "Vault Token"
        })
        
        self._save_token(token_id, "vault", value_hash, metadata, ttl_hours=ttl_hours, one_shot=one_shot, auto_rotate=auto_rotate)
        logger.info(f"Generated Vault token canary: {token_id}")
        
        return {
            "id": token_id,
            "type": "vault",
            "token": token,
            "metadata": metadata
        }
    
    def generate_ssh_known_hosts(self, metadata: Optional[Dict] = None, ttl_hours: int = 0, one_shot: int = 0, auto_rotate: int = 0) -> Dict:
        """
        Genera un fake ~/.ssh/known_hosts file con host keys.
        
        Formato standard di known_hosts
        """
        import base64
        
        # Genera fake host keys
        hosts = [
            ("prod-db.internal.company.com", "ssh-rsa", secrets.token_urlsafe(80)),
            ("prod-web.internal.company.com", "ssh-ed25519", secrets.token_urlsafe(40)),
            ("prod-api.internal.company.com", "ecdsa-sha2-nistp256", secrets.token_urlsafe(60))
        ]
        
        known_hosts_content = ""
        for host, key_type, key_data in hosts:
            known_hosts_content += f"{host} {key_type} {key_data}\n"
        
        token_id = self._generate_id()
        value_hash = self._hash_value(known_hosts_content)
        
        metadata = metadata or {}
        metadata.update({
            "known_hosts_content": known_hosts_content,
            "hosts": [h[0] for h in hosts],
            "type_display": "SSH Known Hosts (~/.ssh/known_hosts)"
        })
        
        self._save_token(token_id, "known_hosts", value_hash, metadata, ttl_hours=ttl_hours, one_shot=one_shot, auto_rotate=auto_rotate)
        logger.info(f"Generated SSH known_hosts canary: {token_id}")
        
        return {
            "id": token_id,
            "type": "known_hosts",
            "known_hosts_content": known_hosts_content,
            "metadata": metadata
        }
    
    def generate_pgpass(self, metadata: Optional[Dict] = None, ttl_hours: int = 0, one_shot: int = 0, auto_rotate: int = 0) -> Dict:
        """
        Genera un fake ~/.pgpass file (PostgreSQL credentials).
        
        Formato: hostname:port:database:username:password
        """
        entries = [
            f"prod-db.internal.company.com:5432:production:admin:{secrets.token_urlsafe(24)}",
            f"prod-db.internal.company.com:5432:analytics:readonly:{secrets.token_urlsafe(24)}",
            f"staging-db.internal.company.com:5432:staging:developer:{secrets.token_urlsafe(24)}"
        ]
        
        pgpass_content = "\n".join(entries) + "\n"
        
        token_id = self._generate_id()
        value_hash = self._hash_value(pgpass_content)
        
        metadata = metadata or {}
        metadata.update({
            "pgpass_content": pgpass_content,
            "entries": entries,
            "type_display": "PostgreSQL Password (~/.pgpass)"
        })
        
        self._save_token(token_id, "pgpass", value_hash, metadata, ttl_hours=ttl_hours, one_shot=one_shot, auto_rotate=auto_rotate)
        logger.info(f"Generated pgpass canary: {token_id}")
        
        return {
            "id": token_id,
            "type": "pgpass",
            "pgpass_content": pgpass_content,
            "metadata": metadata
        }


    # ============================================================
    # NOISE CONTROL: Rate Limit & Whitelist
    # ============================================================
    
    def _is_whitelisted(self, ip: str) -> bool:
        """Controlla se un IP è nella whitelist canary."""
        import ipaddress
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT ip_or_subnet FROM canary_whitelist")
            entries = [row[0] for row in cursor.fetchall()]
            conn.close()
            
            ip_obj = ipaddress.ip_address(ip)
            for entry in entries:
                try:
                    if "/" in entry:
                        if ip_obj in ipaddress.ip_network(entry, strict=False):
                            return True
                    else:
                        if ip_obj == ipaddress.ip_address(entry):
                            return True
                except:
                    pass
            return False
        except Exception as e:
            print(f"Whitelist check error: {e}")
            return False
    
    def check_rate_limit(self, token_id: str, src_ip: str, window_seconds: int = 300, max_alerts: int = 1) -> bool:
        """
        Verifica se un alert può essere inviato.
        Returns True se alert consentito, False se rate-limited
        """
        import time
        now = int(time.time())
        window_start = now - window_seconds
        
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute("""
                SELECT first_alert_ts, alert_count
                FROM canary_rate_limits
                WHERE token_id = ? AND src_ip = ?
            """, (token_id, src_ip))
            row = cursor.fetchone()
            
            if not row:
                cursor.execute("""
                    INSERT INTO canary_rate_limits (token_id, src_ip, first_alert_ts, last_alert_ts, alert_count)
                    VALUES (?, ?, ?, ?, 1)
                """, (token_id, src_ip, now, now))
                conn.commit()
                conn.close()
                return True
            
            first_ts, count = row
            
            if first_ts < window_start:
                cursor.execute("""
                    UPDATE canary_rate_limits 
                    SET first_alert_ts = ?, last_alert_ts = ?, alert_count = 1
                    WHERE token_id = ? AND src_ip = ?
                """, (now, now, token_id, src_ip))
                conn.commit()
                conn.close()
                return True
            
            cursor.execute("""
                UPDATE canary_rate_limits 
                SET last_alert_ts = ?, alert_count = alert_count + 1
                WHERE token_id = ? AND src_ip = ?
            """, (now, token_id, src_ip))
            conn.commit()
            conn.close()
            
            return count < max_alerts
            
        except Exception as e:
            print(f"Rate limit error: {e}")
            return True
    
    def get_whitelist(self) -> list:
        """Ritorna whitelist canary."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT ip_or_subnet, reason, added_at FROM canary_whitelist")
            result = [{"ip": r[0], "reason": r[1], "added_at": r[2]} for r in cursor.fetchall()]
            conn.close()
            return result
        except:
            return []


    def get_mitre_technique(self, token_type: str) -> str:
        """Ritorna tecnica MITRE ATT&CK per tipo token."""
        mapping = {
            "aws": "T1552.001",
            "kubeconfig": "T1552.001",
            "vault": "T1552.001",
            "docker": "T1552.001",
            "ssh": "T1552.004",
            "known_hosts": "T1552.004",
            "jwt": "T1550.001",
            "env": "T1552",
            "pgpass": "T1552",
        }
        return mapping.get(token_type, "T1552")

    def get_ip_correlation(self, ip: str) -> dict:
        """
        Correla IP con canary hits (SOLO DB locale - VELOCE!).
        Evita chiamate HTTP lente a RASP/CrowdSec che causano timeout.
        """
        import ipaddress
        
        result = {
            "ip": ip,
            "is_valid_ip": True,
            "canary_hits": 0,
            "canary_tokens": [],
            "rasp_events": 0,
            "rasp_details": [],
            "is_banned": False,
            "ban_source": None,
            "ban_reason": None,
            "kill_chain": [],
            "first_seen": None,
            "last_seen": None,
            "risk_score": 0
        }
        
        # Verifica IP valido
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            result["is_valid_ip"] = False
        
        # SOLO canary hits dal DB locale (istantaneo!)
        try:
            conn = sqlite3.connect(self.db_path, timeout=2)
            cursor = conn.cursor()
            cursor.execute("""
                SELECT token_id, timestamp, mitre_technique, user_agent, geo, asn
                FROM canary_hits
                WHERE src_ip = ?
                ORDER BY timestamp DESC
            """, (ip,))
            hits = cursor.fetchall()
            result["canary_hits"] = len(hits)
            
            if hits:
                result["first_seen"] = hits[-1][1]
                result["last_seen"] = hits[0][1]
                
                for hit in hits:
                    if hit[2] and hit[2] not in result["kill_chain"]:
                        result["kill_chain"].append(hit[2])
                    if hit[0] not in result["canary_tokens"]:
                        result["canary_tokens"].append(hit[0])
            
            conn.close()
        except Exception as e:
            pass  # Silenzioso per performance
        
        # Risk score basato SOLO su canary hits
        risk_score = min(100, result["canary_hits"] * 20)
        result["risk_score"] = risk_score
        
        return result


    def _save_token(self, token_id: str, token_type: str, value_hash: str, metadata: Dict,
                    ttl_hours: int = 0, one_shot: int = 0, auto_rotate: int = 0):
        """Salva un token nel database (FASE 24 Step 3: supporto TTL/one_shot/auto_rotate)."""
        from datetime import timedelta
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        created_at = datetime.utcnow().isoformat()
        metadata_json = json.dumps(metadata, default=str)

        # Calcola expires_at se TTL specificato
        expires_at = ""
        if ttl_hours > 0:
            expires_at = (datetime.utcnow() + timedelta(hours=ttl_hours)).isoformat()

        cursor.execute("""
            INSERT INTO canary_tokens (id, type, value_hash, metadata, created_at, status,
                                       expires_at, one_shot, auto_rotate)
            VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)
        """, (token_id, token_type, value_hash, metadata_json, created_at,
              expires_at, one_shot, auto_rotate))

        conn.commit()
        conn.close()
    
    def get_all_tokens(self) -> List[Dict]:
        """Ritorna tutti i tokens con i loro metadati."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT id, type, metadata, created_at, deployed_at, status, triggered_by, triggered_at
            FROM canary_tokens
            ORDER BY created_at DESC
        """)
        
        tokens = []
        for row in cursor.fetchall():
            token = {
                "id": row[0],
                "type": row[1],
                "metadata": json.loads(row[2]) if row[2] else {},
                "created_at": row[3],
                "deployed_at": row[4],
                "status": row[5],
                "triggered_by": row[6],
                "triggered_at": row[7]
            }
            tokens.append(token)
        
        conn.close()
        return tokens
    
    def get_token(self, token_id: str) -> Optional[Dict]:
        """Ritorna un token specifico."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT id, type, value_hash, metadata, created_at, deployed_at, status, triggered_by, triggered_at
            FROM canary_tokens WHERE id = ?
        """, (token_id,))
        
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            return None
        
        return {
            "id": row[0],
            "type": row[1],
            "value_hash": row[2],
            "metadata": json.loads(row[3]) if row[3] else {},
            "created_at": row[4],
            "deployed_at": row[5],
            "status": row[6],
            "triggered_by": row[7],
            "triggered_at": row[8]
        }
    
    def disable_token(self, token_id: str) -> bool:
        """Disabilita un token."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            UPDATE canary_tokens SET status = 'disabled' WHERE id = ?
        """, (token_id,))
        
        conn.commit()
        affected = cursor.rowcount
        conn.close()
        
        return affected > 0
    
    def delete_token(self, token_id: str) -> bool:
        """Elimina un token e i suoi hits."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("DELETE FROM canary_hits WHERE token_id = ?", (token_id,))
        cursor.execute("DELETE FROM canary_tokens WHERE id = ?", (token_id,))
        
        conn.commit()
        affected = cursor.rowcount
        conn.close()
        
        return affected > 0
    
    # ============================================================
    # VALIDATION & HIT LOGGING
    # ============================================================
    
    def validate_token(self, token_type: str, value: str, src_ip: Optional[str] = None, 
                      user_agent: Optional[str] = None, endpoint: Optional[str] = None) -> Tuple[bool, Optional[str]]:
        """
        Valida se un valore corrisponde a un canary token.
        
        Args:
            token_type: tipo del token ('aws', 'ssh', 'jwt', 'env')
            value: valore da validare
            src_ip: IP sorgente (opzionale)
            user_agent: User-Agent (opzionale)
            endpoint: endpoint di validazione (opzionale)
            
        Ritorna: (is_valid, token_id)
        """
        value_hash = self._hash_value(value)
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT id, status, expires_at, one_shot FROM canary_tokens
            WHERE type = ? AND value_hash = ?
        """, (token_type, value_hash))
        
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            return False, None
        
        token_id, status, expires_at, one_shot = row
        
        # Se il token è disabilitato, non triggerare
        if status == "disabled":
            logger.warning(f"Canary token {token_id} disabled, ignoring validation attempt")
            return False, None
        # ═══════════════════════════════════════════════════════
        # FASE 24 Step 3: Check scadenza TTL + one-shot
        # ═══════════════════════════════════════════════════════
        if expires_at:
            try:
                exp_dt = datetime.fromisoformat(expires_at)
                if datetime.utcnow() > exp_dt:
                    logger.info(f"Canary token {token_id} expired (TTL), ignoring validation")
                    return False, None
            except Exception as e:
                logger.debug(f"Errore parsing expires_at: {e}")

        if one_shot == 1 and status == "triggered":
            logger.info(f"Canary token {token_id} one-shot già usato, ignoring")
            return False, None

        
        # Token valido! Logga l'hit
        self._log_hit(token_id, src_ip, user_agent, endpoint)
        
        # Aggiorna il token come triggered
        self._mark_triggered(token_id, src_ip)
        
        logger.critical(f"🚨 CANARY TOKEN TRIGGERED: {token_id} (type={token_type}) by {src_ip}")
        
        return True, token_id
    
    def _log_hit(self, token_id: str, src_ip: Optional[str], user_agent: Optional[str], endpoint: Optional[str]):
        """Logga un hit nel database."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        timestamp = datetime.utcnow().isoformat()
        
        # GeoIP enrichment (se disponibile)
        geo = None
        asn = None
        if src_ip:
            try:
                from modules.net_utils import get_geo_info
                geo_info = get_geo_info(src_ip)
                geo = geo_info.get("geo")
                asn = geo_info.get("asn")
            except Exception as e:
                logger.debug(f"GeoIP enrichment failed: {e}")
        
        # ═══════════════════════════════════════════════════════
        # TI ENRICHMENT (FASE 24 - Step 1)
        # Lookup nei feed Threat Intelligence (FASE 21)
        # ═══════════════════════════════════════════════════════
        ti_matched = 0
        ti_score = 0.0
        ti_sources = ""
        ti_tags = ""
        if src_ip:
            try:
                from modules.ti_feed_aggregator import check_ip
                import json as _json
                ti_results = check_ip(src_ip)
                if ti_results:
                    ti_matched = 1
                    # Prendi il match con confidence più alta
                    best = max(ti_results, key=lambda x: x.get('confidence', 0))
                    ti_score = best.get('confidence', 0)
                    # Raccolgo tutte le sorgenti e tag unici
                    sources = sorted(set(r.get('source', '') for r in ti_results))
                    tags = set()
                    for r in ti_results:
                        tags_str = r.get('tags', '[]')
                        if isinstance(tags_str, str):
                            try:
                                tags_list = _json.loads(tags_str)
                                tags.update(tags_list)
                            except:
                                pass
                    ti_sources = ",".join(sources)
                    ti_tags = ",".join(sorted(tags))
                    logger.warning(f"[CANARY-TI] Hit + TI match: {src_ip} -> {ti_sources} (score: {ti_score})")
            except Exception as e:
                logger.debug(f"TI enrichment failed: {e}")

        # ═══════════════════════════════════════════════════════
        # AI ANOMALY ENRICHMENT (FASE 24 - Step 2)
        # Calcola anomaly score corrente (FASE 22)
        # ═══════════════════════════════════════════════════════
        anomaly_score = 0.0
        anomaly_level = ""
        try:
            from modules.ai_anomaly_engine import compute_anomaly_score, get_anomaly_level
            anomaly_result = compute_anomaly_score(window_minutes=60)
            anomaly_score = anomaly_result.get('score', 0.0)
            anomaly_level = anomaly_result.get('level', 'LOW')
            
            # Alert speciale se TI match + anomaly score alto
            if ti_matched == 1 and anomaly_score >= 50:
                logger.critical(f"[CANARY-TI-AI] CRITICAL: {src_ip} -> TI match + anomaly score {anomaly_score} ({anomaly_level})")
        except Exception as e:
            logger.debug(f"AI Anomaly enrichment failed: {e}")


        cursor.execute("""
            INSERT INTO canary_hits 
            (token_id, timestamp, src_ip, user_agent, validation_endpoint, geo, asn,
             ti_matched, ti_score, ti_sources, ti_tags,
             anomaly_score, anomaly_level)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (token_id, timestamp, src_ip, user_agent, endpoint, geo, asn,
              ti_matched, ti_score, ti_sources, ti_tags,
              anomaly_score, anomaly_level))
        
        conn.commit()
        conn.close()
    
    def _mark_triggered(self, token_id: str, src_ip: Optional[str]):
        """Marca un token come triggered."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        triggered_at = datetime.utcnow().isoformat()
        
        cursor.execute("""
            UPDATE canary_tokens 
            SET status = 'triggered', triggered_by = ?, triggered_at = ?
            WHERE id = ?
        """, (src_ip, triggered_at, token_id))
        
        conn.commit()
        conn.close()
    
    def get_hits(self, token_id: Optional[str] = None, limit: int = 100) -> List[Dict]:
        """Ritorna gli hits recenti."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        if token_id:
            cursor.execute("""
                SELECT id, token_id, timestamp, src_ip, user_agent, validation_endpoint, geo, asn
                FROM canary_hits WHERE token_id = ?
                ORDER BY timestamp DESC LIMIT ?
            """, (token_id, limit))
        else:
            cursor.execute("""
                SELECT id, token_id, timestamp, src_ip, user_agent, validation_endpoint, geo, asn
                FROM canary_hits
                ORDER BY timestamp DESC LIMIT ?
            """, (limit,))
        
        hits = []
        for row in cursor.fetchall():
            hits.append({
                "id": row[0],
                "token_id": row[1],
                "timestamp": row[2],
                "src_ip": row[3],
                "user_agent": row[4],
                "validation_endpoint": row[5],
                "geo": row[6],
                "asn": row[7]
            })
        
        conn.close()
        return hits
    
    def get_stats(self) -> Dict:
        """Ritorna statistiche sui tokens e hits."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Totale tokens
        cursor.execute("SELECT COUNT(*) FROM canary_tokens")
        total_tokens = cursor.fetchone()[0]
        
        # Tokens attivi
        cursor.execute("SELECT COUNT(*) FROM canary_tokens WHERE status = 'active'")
        active_tokens = cursor.fetchone()[0]
        
        # Tokens triggered
        cursor.execute("SELECT COUNT(*) FROM canary_tokens WHERE status = 'triggered'")
        triggered_tokens = cursor.fetchone()[0]
        
        # Totale hits
        cursor.execute("SELECT COUNT(*) FROM canary_hits")
        total_hits = cursor.fetchone()[0]
        
        # Hits ultime 24h
        cursor.execute("""
            SELECT COUNT(*) FROM canary_hits 
            WHERE timestamp >= datetime('now', '-1 day')
        """)
        hits_24h = cursor.fetchone()[0]
        
        # Ultimo hit
        cursor.execute("SELECT timestamp FROM canary_hits ORDER BY timestamp DESC LIMIT 1")
        last_hit = cursor.fetchone()
        last_hit_time = last_hit[0] if last_hit else None
        
        conn.close()
        
        return {
            "total_tokens": total_tokens,
            "active_tokens": active_tokens,
            "triggered_tokens": triggered_tokens,
            "total_hits": total_hits,
            "hits_24h": hits_24h,
            "last_hit": last_hit_time
        }

    # ═══════════════════════════════════════════════════════════════
    # FASE 24 Step 3: Dynamic Token Rotation
    # ═══════════════════════════════════════════════════════════════
    def rotate_expired_tokens(self) -> dict:
        """
        Ruota i token scaduti: disabilita quelli expirati e genera
        sostituti per quelli con auto_rotate=1.
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        now = datetime.utcnow().isoformat()
        rotated = 0
        disabled = 0
        one_shot_disabled = 0

        # 1. Trova token scaduti (expires_at < now e status=active)
        cursor.execute("""
            SELECT id, type, metadata, auto_rotate FROM canary_tokens
            WHERE status = 'active' AND expires_at != '' AND expires_at < ?
        """, (now,))
        expired_tokens = cursor.fetchall()

        for token_id, token_type, metadata_json, auto_rotate in expired_tokens:
            try:
                metadata = json.loads(metadata_json) if metadata_json else {}
            except:
                metadata = {}

            # Disabilita il token scaduto
            cursor.execute("""
                UPDATE canary_tokens SET status = 'expired' WHERE id = ?
            """, (token_id,))
            disabled += 1

            # Se auto_rotate, genera un sostituto
            if auto_rotate == 1:
                try:
                    new_token = self._regenerate_token(token_type, metadata)
                    if new_token:
                        rotated += 1
                        logger.info(f"[ROTATE] Token {token_id} -> nuovo generato")
                except Exception as e:
                    logger.error(f"[ROTATE] Errore rigenerazione {token_id}: {e}")

        # 2. Disabilita token one-shot già triggerati
        cursor.execute("""
            UPDATE canary_tokens SET status = 'disabled'
            WHERE one_shot = 1 AND status = 'triggered'
        """)
        one_shot_disabled = cursor.rowcount

        conn.commit()
        conn.close()

        result = {
            'expired_found': len(expired_tokens),
            'disabled': disabled,
            'rotated': rotated,
            'one_shot_disabled': one_shot_disabled,
            'timestamp': now
        }
        logger.info(f"[ROTATE] Completato: {result}")
        return result

    def _regenerate_token(self, token_type: str, metadata: dict):
        """Rigenera un token dello stesso tipo mantenendo i metadati."""
        clean_meta = {k: v for k, v in metadata.items()
                      if k not in ('auto_rotate', 'ttl_hours', 'one_shot')}

        generators = {
            'aws': self.generate_aws_credentials,
            'ssh': self.generate_ssh_keypair,
            'jwt': self.generate_jwt_token,
            'env': self.generate_env_file,
            'docker': self.generate_docker_config,
            'kubeconfig': self.generate_kubeconfig,
            'vault': self.generate_vault_token,
            'ssh_known_hosts': self.generate_ssh_known_hosts,
            'pgpass': self.generate_pgpass,
        }

        generator = generators.get(token_type)
        if not generator:
            logger.warning(f"[ROTATE] Nessun generatore per tipo {token_type}")
            return None

        ttl = metadata.get('ttl_hours', 0)
        one_shot = metadata.get('one_shot', 0)
        try:
            return generator(metadata=clean_meta, ttl_hours=ttl,
                            one_shot=one_shot, auto_rotate=1)
        except TypeError:
            return generator(metadata=clean_meta)



# Singleton instance
_canary_engine = None

def get_canary_engine() -> CanaryTokensEngine:
    """Ritorna l'istanza singleton del CanaryTokensEngine."""
    global _canary_engine
    if _canary_engine is None:
        _canary_engine = CanaryTokensEngine()
    return _canary_engine

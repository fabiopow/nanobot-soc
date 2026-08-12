# -*- coding: utf-8 -*-
"""
Configurazione Auto-Investigation
Definisce soglie, timeout e parametri operativi
"""

# === THRESHOLDS ===
MIN_SEVERITY = "high"
COOLDOWN_MINUTES = 30
MAX_INVESTIGATIONS_PER_HOUR = 5

# === IP PIPELINE ===
IP_PIPELINE_COMMANDS = [
    {"cmd": "/osintip", "timeout": 90},       # Aumentato: lookup multipli OSINT
    {"cmd": "/huntip", "timeout": 60},
    {"cmd": "/incident", "timeout": 90},      # Aumentato: analisi incidenti
    {"cmd": "/statsanalyst", "timeout": 30},
    {"cmd": "/map", "timeout": 30},
    {"cmd": "/incident ai", "timeout": 60},
]

# === HOST PIPELINE ===
HOST_PIPELINE_COMMANDS = [
    {"cmd": "/host", "timeout": 30},
    {"cmd": "/hostprofile", "timeout": 60},
    {"cmd": "/persona", "timeout": 30},
    {"cmd": "/incident", "timeout": 30},
    {"cmd": "/incident ai", "timeout": 60},
]

# === USER PIPELINE ===
USER_PIPELINE_COMMANDS = [
    {"name": "user_info", "timeout": 15},
    {"name": "user_alerts", "timeout": 15},
    {"name": "user_commands", "timeout": 30},
    {"name": "host_users", "timeout": 15},
]

# === CAMPAIGN PIPELINE ===
CAMPAIGN_PIPELINE_COMMANDS = [
    {"cmd": "/campaigns", "timeout": 30},
    {"cmd": "/campaignstory", "timeout": 60},
    {"cmd": "/campaigngraph", "timeout": 60},
    {"cmd": "/campaignheatmap", "timeout": 30},
]

# === BASELINE PIPELINE ===
BASELINE_PIPELINE_COMMANDS = [
    {"step": "analyze", "timeout": 60},
]

# === FULL PIPELINE ===
FULL_COOLDOWN_MINUTES = 60  # Cooldown più lungo per investigazioni complete

# Soglie per trigger automatico investigazione completa
BASELINE_Z_THRESHOLD_HIGH = 2.0
BASELINE_Z_THRESHOLD_CRITICAL = 3.0

# === REPORT ===
REPORT_DIR = "/opt/nanobot/data/investigations"
TIMESTAMP_FORMAT = "%Y%m%d_%H%M%S"

# === PARALLEL EXECUTION ===
ENABLE_PARALLEL_EXECUTION = True  # Esegui comandi pipeline in parallelo
MAX_CONCURRENT_COMMANDS = 5       # Max comandi paralleli (evita overload)

# === ADAPTIVE TIMEOUT ===
ENABLE_ADAPTIVE_TIMEOUT = True
TIMEOUT_MIN = 30          # Timeout minimo (secondi)
TIMEOUT_MAX = 180         # Timeout massimo (secondi)
TIMEOUT_BASE_MULTIPLIER = 1.0  # Moltiplicatore base

# === SMART SKIPPING ===
ENABLE_SMART_SKIPPING = True      # Evita esecuzioni duplicate
SMART_CACHE_TTL_MINUTES = 5       # Cache risultati per 5 minuti

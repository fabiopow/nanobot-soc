# -*- coding: utf-8 -*-
"""
Configurazione Auto-Investigation
Definisce soglie, timeout e parametri operativi
"""

# === THRESHOLDS ===
# Severity minima per trigger automatico (low, medium, high, critical)
MIN_SEVERITY = "high"

# Cooldown per evitare investigazioni ripetute (minuti)
COOLDOWN_MINUTES = 30

# Rate limit investigazioni per ora
MAX_INVESTIGATIONS_PER_HOUR = 5

# === IP PIPELINE ===
# Sequenza comandi per investigazione IP
IP_PIPELINE_COMMANDS = [
    {"cmd": "/osintip", "timeout": 30},
    {"cmd": "/huntip", "timeout": 60},
    {"cmd": "/incident", "timeout": 30},
    {"cmd": "/statsanalyst", "timeout": 30},
    {"cmd": "/map", "timeout": 30},
    {"cmd": "/incident ai", "timeout": 60},
]

# === HOST PIPELINE ===
# Sequenza comandi per investigazione host
HOST_PIPELINE_COMMANDS = [
    {"cmd": "/host", "timeout": 30},
    {"cmd": "/hostprofile", "timeout": 60},
    {"cmd": "/persona", "timeout": 30},
    {"cmd": "/incident", "timeout": 30},
    {"cmd": "/incident ai", "timeout": 60},
]

# === REPORT ===
# Directory dove salvare i report
REPORT_DIR = "/opt/nanobot/data/investigations"

# Formato timestamp per i report
TIMESTAMP_FORMAT = "%Y%m%d_%H%M%S"

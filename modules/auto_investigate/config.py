"""
Configurazione per Auto-Investigation Pipeline
"""

# === SOGLIE DI ATTIVAZIONE ===
# Attiva investigazione automatica solo per alert con severity >= MIN_SEVERITY
MIN_SEVERITY = "high"  # low | medium | high | critical

# === COOLDOWN ===
# Non re-investiga lo stesso IP per COOLDOWN_MINUTES minuti
COOLDOWN_MINUTES = 30

# === RATE LIMITING ===
# Massimo MAX_INVESTIGATIONS_PER_HOUR investigazioni all'ora
MAX_INVESTIGATIONS_PER_HOUR = 5

# === PIPELINE ===
# Timeout per ogni comando della pipeline (secondi)
COMMAND_TIMEOUT = 30
AI_COMMAND_TIMEOUT = 60  # Comandi AI possono essere più lenti

# Sequenza comandi da eseguire (ordine importante)
PIPELINE_COMMANDS = [
    {"cmd": "/osintip", "timeout": COMMAND_TIMEOUT},
    {"cmd": "/huntip", "timeout": COMMAND_TIMEOUT},
    {"cmd": "/incident", "timeout": COMMAND_TIMEOUT},
    {"cmd": "/statsanalyst", "timeout": COMMAND_TIMEOUT},
    {"cmd": "/map", "timeout": COMMAND_TIMEOUT},
    {"cmd": "/incident ai", "timeout": AI_COMMAND_TIMEOUT},  # AI summary finale
]

# === REPORT ===
# Salva report in questa directory
REPORT_DIR = "/opt/nanobot/data/investigations"

# Formato timestamp per filename
TIMESTAMP_FORMAT = "%Y%m%d_%H%M%S"

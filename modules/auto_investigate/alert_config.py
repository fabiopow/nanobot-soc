"""
Configurazione per Alert-Driven Auto-Investigate (Fase 7)
Soglie e filtri per investigazioni automatiche su alert
"""

# === SOGLIE MINIME PER TRIGGER (Alert severity) ===
# Solo alert con severity >= MIN_ALERT_SEVERITY attivano investigazione
MIN_ALERT_SEVERITY = "high"

# === SOGLIE BEHAVIORAL (Drift/Stability/Risk) ===
# Trigger se UNA qualsiasi di queste soglie è superata
MIN_INSTABILITY_SCORE = 80          # drift.instability_score >= 80 (0-100)
MIN_RISK_SCORE = 70                 # risk.risk_score >= 70 (0-100)
RISK_LEVELS_TRIGGER = ["HIGH", "CRITICAL"]  # risk.risk_level in questa lista
STABILITY_LEVELS_TRIGGER = ["HIGHLY_UNSTABLE"]  # psi.stability in questa lista
MAX_PSI_SCORE = 20                  # psi.psi <= 20 (0-100, più basso = più instabile)

# Soglie aggiuntive (per futuro uso)
MIN_DRIFT_SCORE = 50
MIN_UBA_RISK = 40

# === COOLDOWN E RATE LIMITING ===
# Max investigazioni automatiche per ora (per evitare flood)
MAX_AUTO_INVESTIGATIONS_PER_HOUR = 5

# Cooldown per IP già investigato (minuti)
ALERT_COOLDOWN_MINUTES = 30

# Cooldown specifico per trigger behavioral (per evitare spam)
BEHAVIORAL_TRIGGER_COOLDOWN_MINUTES = 60

# === FILTRI IP ===
# Domini da ignorare (traffico legittimo che non richiede investigazione)
IGNORE_DOMAINS = [
    "windowsupdate.com",
    "microsoft.com",
    "cloudflare-dns.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "akamaiedge.net",
    "akamai.net",
    "azure.com",
    "office.com",
    "live.com",
]

# Categorie whitelist da controllare
WHITELIST_CATEGORIES = ["ban", "soc"]

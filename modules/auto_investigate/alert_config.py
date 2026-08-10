"""
Configurazione per Alert-Driven Auto-Investigate (Fase 7)
Soglie e filtri per investigazioni automatiche su alert
"""

# === SOGLIE MINIME PER TRIGGER ===
# Solo alert con severity >= MIN_ALERT_SEVERITY attivano investigazione
MIN_ALERT_SEVERITY = "high"

# Soglie aggiuntive (per futuro uso se alert contiene questi dati)
MIN_DRIFT_SCORE = 50
MIN_RISK_SCORE = 50
MIN_STABILITY_LEVEL = "UNSTABLE"
MIN_UBA_RISK = 40

# === COOLDOWN E RATE LIMITING ===
# Max investigazioni automatiche per ora (per evitare flood)
MAX_AUTO_INVESTIGATIONS_PER_HOUR = 5

# Cooldown per IP già investigato (minuti)
ALERT_COOLDOWN_MINUTES = 30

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

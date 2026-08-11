# 🛰️ NANOBOT SOC — SNAPSHOT TECNICO v14.10.142
Aggiornato al: 2026-08-11 04:00

## 📊 Performance Reali (Misurate)
| Componente | Valore |
|------------|--------|
| Import Time | 2.372s |
| Comandi Totali | 302 |
| Memory Totale | 2108 MB |
| CPU Idle | 96.7% |
| Anomalie Totali | 0 |
| Unused Imports | 177 |
| Redefinitions | 82 |

## 📝 Ultimi Commit
- b589a4d docs: aggiungi auto_investigate.md - guida completa modulo
- b9f4363 docs: aggiorna COMMANDS.md con sezione Auto-Investigate
- 1b22fa7 docs: aggiorna README.md con feature Auto-Investigate v14.10.142
- d6e5105 feat: implementa Alert-Driven multi-metrica (drift, stability, risk)
- 1744037 feat: implementa pipeline fallback (full → run)
- 46820b6 fix: aggiungi import Path mancante in auto_discovery.py
- d9acce0 feat: implementa auto-discovery IP per schedulazioni (--auto flag)
- c4db076 fix: watchdog invia messaggi accurati con verifica successo
- dc89be8 fix: dashboard auto-investigate adatta a struttura reale tabella cooldowns
- 9468952 feat: implementa Dashboard Auto-Investigate (Fase 9)
- e61199a feat: implementa Alert-Driven Auto-Investigate (Fase 7)
- 8b1e05d ux: arricchisce messaggio status con dettagli
- f43d47e fix: schedulazioni rispettano stato on/off
- 68ebf63 docs: allinea help con comandi schedule (302 totali)
- 7e70322 feat: implementa schedulazione investigazioni automatiche (Fase 6)

## 🚀 Feature Nuove v14.10.142

### Micro-Migliorie Auto-Investigate
- ✅ Supporto monthly: schedulazioni daily/weekly/monthly
- ✅ Auto-discovery IP: flag --auto per investigare IP attivi (24h, max 20)
- ✅ Pipeline fallback: full → run se pipeline principale fallisce
- ✅ Alert-driven multi-metrica: trigger su drift/stability/risk
- ✅ Watchdog messaggi accurati: verifica reale successo azioni
- ✅ Dashboard web: pagina /auto-investigate con KPI e gestione
- ✅ Cron baseline fix: script funzionante eseguito ogni ora

### Documentazione Aggiornata
- ✅ README.md: feature Auto-Investigate complete
- ✅ COMMANDS.md: 302 comandi totali (inclusi 19 Auto-Investigate)
- ✅ ARCHITECTURE.md: architettura dettagliata sistema
- ✅ auto_investigate.md: guida completa modulo (969 righe)

## 🔧 Configurazione Attuale

### Soglie Alert-Driven
python
MIN_ALERT_SEVERITY = "high"
MIN_INSTABILITY_SCORE = 80
MIN_RISK_SCORE = 70
RISK_LEVELS_TRIGGER = ["HIGH", "CRITICAL"]
STABILITY_LEVELS_TRIGGER = ["HIGHLY_UNSTABLE"]
MAX_PSI_SCORE = 20
MAX_AUTO_INVESTIGATIONS_PER_HOUR = 5
ALERT_COOLDOWN_MINUTES = 30
BEHAVIORAL_TRIGGER_COOLDOWN_MINUTES = 60


### Auto-Discovery
```python
MAX_AUTO_TARGETS = 20
MIN_EVENT_COUNT = 5
LOOKBACK_HOURS = 24

📊 Stato Sistema
Database

    nanobot_soc.db: database principale (bans, whitelist, cooldowns)
    baseline.db: baseline comportamentale (aggiornata ogni ora)
    persona_drift.json: drift history (1.5 MB, 2000+ IP)

Scheduler

    Worker thread: attivo, check ogni 60s
    Schedulazioni attive: 3 (daily, monthly, auto-discovery)
    Heartbeat: OK

Cron Jobs

    Baseline update: ogni ora (cron_baseline.py)
    Report cleanup: ogni giorno alle 03:00

🎯 Pipeline Disponibili
Pipeline           Target          Durata          Trigger
run                IP              10-20s          Manuale
full               Multi-target    30-90s          Alert/Behavioral/Schedule
host               Hostname/IP     15-30s          Manuale/Alert
user               Username        20-40s          Manuale
campaign           Campagna        30-60s          Manuale/Alert
baseline           IP storico      10-15s          Manuale/Schedule
schedule           Programmato     Variabile       Cron

📈 Metriche Recenti
Investigazioni (ultime 24h)

    Totale: 13 report salvati
    FULL: 2 investigazioni complete
    Baseline: 2 analisi deviazioni
    Campaign: 1 detection campagna
    Host: 1 investigazione host
    User: 1 investigazione utente
    Run IP: 6 investigazioni base

Dashboard Web

    URL: http://localhost:8000/auto-investigate
    KPI Cards: report totali, per tipo, cooldown, schedulazioni
    Auto-refresh: ogni 30 secondi


---

## 📄 Blocco 3 di 3 (Protezioni + Container + Docs + Link)

```markdown
## 🔐 Protezioni Attive

### Cooldown
- IP: 30 minuti (persistente in SQLite)
- Behavioral: 60 minuti (per trigger comportamentali)

### Rate Limiting
- Max investigazioni/ora: 5
- Reset: ogni ora

### Whitelist
- Categorie: ban, soc
- IP trusted: 3 (configurati)
- Domini ignorati: 11 (microsoft, google, cloudflare, etc.)

## 🐳 Container Docker

```bash
# Container attivi
nanobot-bot       # Core XDR Engine (healthy)
nanobot-web       # Dashboard FastAPI (healthy)
nanobot-webhook   # Webhook Listener (healthy)

📚 Documentazione

    README.md: panoramica generale (v14.10.142)
    docs/ARCHITECTURE.md: architettura dettagliata
    docs/COMMANDS.md: 302 comandi con sintassi
    docs/auto_investigate.md: guida completa modulo (969 righe)
    docs/snapshot_tecnico.md: questo file

🔗 Link Utili

    Gitea: https://gitea.powerhouse.ddns.net:444/fabiopow/nanobot
    Dashboard: http://localhost:8000
    Auto-Investigate: http://localhost:8000/auto-investigate

Versione: v14.10.142
Ultimo aggiornamento: 2026-08-11 04:00
Autore: Fabio Power



# 🤖 Auto-Investigate - Guida Completa

**Modulo SOAR autonomo enterprise-grade per investigazioni automatiche su alert critici**

---

## 📋 Indice

1. [Panoramica](#panoramica)
2. [Architettura](#architettura)
3. [Pipeline di Investigazione](#pipeline-di-investigazione)
4. [Trigger Multi-Modalità](#trigger-multi-modalità)
5. [Auto-Discovery](#auto-discovery)
6. [Configurazione](#configurazione)
7. [Protezioni](#protezioni)
8. [Report e Dashboard](#report-e-dashboard)
9. [Comandi Completi](#comandi-completi)
10. [Troubleshooting](#troubleshooting)
11. [FAQ](#faq)
12. [Best Practices](#best-practices)
13. [Performance Optimizations v14.10.149](#performance-optimizations-v1410145)

---


## 🧠 AI/ML Integration ⭐ *v14.10.149*

### MITRE ATT&CK Predictor
Auto-Investigate integra predictions ML per identificare tecniche ATT&CK probabili:
- Random Forest model trained su historical alerts
- Top-3 tecniche predette con confidence score
- Dashboard real-time: `/mitre-predictor`

### Beaconing Detection (C2 Trigger)
Detection automatica C2 patterns che trigger investigazione:
- Jitter Analysis per comunicazioni periodiche
- Entropy Scoring per encrypted channels
- Adaptive Thresholds con baseline per host
- Comando: `/auto_investigate beaconing <IP>`

### Context-Aware Scoring
Scoring investigazione basato su contesto multi-source:
- Historical Data (baseline comportamentale)
- Threat Intel (OSINT enrichment)
- Network Context (topologia + asset criticality)

---

## 🎯 Panoramica

**Auto-Investigate** è un modulo SOAR (Security Orchestration, Automation and Response) completamente autonomo che:
- **Indaga automaticamente** sugli alert con severity HIGH/CRITICAL
- **Orchestra 8 pipeline** di investigazione specializzate
- **Si adatta al contesto** con trigger multi-modalità (alert, behavioral, schedulazioni)
- **Protegge il sistema** con cooldown, rate limiting e whitelist
- **Genera report completi** con narrativa AI finale

### Casi d'Uso

| Scenario | Trigger | Pipeline | Risultato |
|----------|---------|----------|-----------|
| Alert Suricata critico | `send_alert()` hook | `full` | Report completo + Telegram |
| Anomalia comportamentale | Drift/Risk/PSI threshold | `full` | Investigazione automatica |
| IP attivo sospetto | Scheduler daily + auto-discovery | `baseline` | Analisi deviazioni |
| Campagna coordinata | Alert multipli correlati | `campaign` | Detection + Story + Graph |
| Host compromesso | Alert Wazuh/Sysmon | `host` | Persona + UBA + Forensics |

### Vantaggi

✅ **Zero-touch**: nessuna interazione manuale necessaria  
✅ **Multi-fonte**: integra 12+ sorgenti OSINT e telemetry  
✅ **Resiliente**: fallback automatici se pipeline fallisce  
✅ **Protetto**: cooldown, rate limiting, whitelist  
✅ **Trasparente**: report dettagliati con narrativa AI  
✅ **Scalabile**: max 5 investigazioni/ora (configurabile)

---

## 🏗️ Architettura

### Struttura Moduli
modules/auto_investigate/
├── init.py                    # Entry point + scheduler worker
├── dispatcher.py                  # Routing comandi (9 righe)
├── trigger.py                     # Hook alert + behavioral trigger
├── schedule.py                    # CRUD schedulazioni (JSON storage)
├── scheduler_worker.py            # Thread dedicato (60s check interval)
├── alert_config.py                # Soglie multi-metrica
├── auto_discovery.py              # Auto-discovery IP attivi
├── store.py                       # Settings DB (SQLite)
├── cooldown.py                    # Cooldown management
├── pipeline.py                    # Pipeline IP base (run)
├── report.py                      # Report generation
│
├── commands_admin.py              # /auto_investigate on/off/status/config
├── commands_ip.py                 # /auto_investigate run
├── commands_host.py               # /auto_investigate host
├── commands_user.py               # /auto_investigate user
├── commands_campaign.py           # /auto_investigate campaign
├── commands_baseline.py           # /auto_investigate baseline
├── commands_full.py               # /auto_investigate full
├── commands_schedule.py           # /auto_investigate schedule
│
└── pipelines/
    ├── full_pipeline.py           # Orchestratore con fallback
    ├── ip_pipeline.py             # Pipeline IP (OSINT+Hunting+Incident)
    ├── host_pipeline.py           # Pipeline host (Persona+UBA)
    ├── user_pipeline.py           # Pipeline user (UBA+Forensics)
    ├── campaign_pipeline.py       # Pipeline campaign (Detection+Story)
    └── baseline_pipeline.py       # Pipeline baseline (deviazioni storiche)


### Componenti Principali

#### 1. Dispatcher (`dispatcher.py`)
Routing leggero dei comandi `/auto_investigate`:
- Parsa sotto-comandi (on, off, run, host, schedule, etc.)
- Delega a handler specifici (`commands_*.py`)
- Solo 9 righe di codice (principio KISS)

#### 2. Trigger Engine (`trigger.py`)
Due modalità di trigger:

**Alert-Driven (on_alert)**:
```python
# Hook chiamato da telegram_alert.py
def on_alert(alert: dict):
    # Check: is_enabled, whitelist, cooldown, rate_limit
    # Esegui run_full_pipeline()
    # Notifica Telegram

Behavioral (check_behavioral_trigger):
# Hook chiamato da persona_engine.py
def check_behavioral_trigger(ip, drift, psi, risk):
    # Check soglie multi-metrica (OR logic)
    # Check behavioral cooldown (60 min)
    # Thread separato: run_full_pipeline()

3. Scheduler Worker (scheduler_worker.py)
Thread dedicato che gira in background:

    Check ogni 60 secondi le schedulazioni dovute
    Gestisce auto-discovery (espande --auto in lista IP)
    Calcola next_run per daily/weekly/monthly
    Heartbeat logging per troubleshooting

4. Pipeline Orchestrator (full_pipeline.py)
Orchestratore intelligente con:

    Rilevamento tipo target (IP/hostname/username)
    Esecuzione parallela di pipeline pertinenti
    Fallback automatico se tutte falliscono
    Narrativa AI finale con /incident ai
    Correlazioni cross-pipeline

🔬 Pipeline di Investigazione
1. Pipeline IP (run)
Target: IP specifico
Durata: 10-20 secondi
Comando: /auto_investigate run <IP>
Fasi:

    OSINT IP (/osintip)
        AbuseIPDB reputation
        VirusTotal detections
        MaxMind GeoIP
        ASN/WHOIS
    Threat Hunting (/huntip)
        Analisi 50K eventi recenti
        Correlazione alert
        Pattern detection
    Incident Timeline (/incident)
        Ricostruzione eventi
        Drift calculation
        Risk projection
    Statistical Analysis (/statsanalyst)
        Metriche traffico
        Anomalie volume
        Protocol distribution
    Network Map (/map)
        Adjacency graph
        Peer correlati
        Flow analysis
    AI Narrative (/incident ai)
        Sintesi AI
        Raccomandazioni
        Risk assessment

Output: Report strutturato + salvataggio file .txt
2. Pipeline Host (host)
Target: Hostname o IP
Durata: 15-30 secondi
Comando: /auto_investigate host <hostname|IP>
Fasi:

    Host Analysis (/host)
        Persona profile
        UBA integration
        Process tree
    Host Profile (/hostprofile)
        Behavioral fingerprint
        Historical patterns
        Asset classification
    Persona Analysis (/persona)
        Drift detection
        Stability analysis (PSI)
        Risk projection
    Incident Timeline (/incident)
        Eventi correlati
        Temporal analysis
    AI Narrative (/incident ai)
        Debriefing SOC
        Raccomandazioni

Output: Report host completo + UBA findings
3. Pipeline User (user)
Target: Username Unix
Durata: 20-40 secondi
Comando: /auto_investigate user <username>
Fasi:

    UBA Analysis (/user)
        Baseline comportamentale
        Anomalie attività
        Risk scoring
    Forensics (/host_users)
        Command history
        Resource usage
        Process lineage
    Persona Analysis (/persona)
        Drift detection
        Stability analysis
    Incident Timeline (/incident)
        Eventi correlati
    AI Narrative (/incident ai)
        Risk assessment
        Raccomandazioni

Output: Report utente con forensics + UBA
4. Pipeline Campaign (campaign)
Target: Campagna o target correlato
Durata: 30-60 secondi
Comando: /auto_investigate campaign <target>
Fasi:

    Campaign Detection (/campaigns-adv)
        Multi-host correlation
        Temporal clustering
        IOC extraction
    Story Mode (/campaignstory_v2)
        Narrative multimodale
        Attack reconstruction
        MITRE mapping
    Graph Analysis (/campaigngraph)
        Network topology
        Lateral movement
        Pivot points
    Incident Timeline (/incident)
        Campaign timeline
        Peer correlation
    AI Narrative (/incident ai)
        Executive summary
        Attribution attempt

Output: Report campagna con graph + story
5. Pipeline Baseline (baseline)
Target: IP specifico
Durata: 10-15 secondi
Comando: /auto_investigate baseline <IP>
Fasi:

    Current Metrics
        Query eve.json (ultime 2 ore)
        Event count per protocollo
        Alert count
        Ratio calculations
    Historical Baseline
        Query baseline.db
        Media storica per protocollo
        Standard deviation
        Trend analysis
    Deviation Analysis
        Z-score calculation
        Anomaly detection
        Severity assessment
    Drift Comparison
        Persona drift history
        Behavioral shift detection
        PSI calculation
    AI Summary
        Deviation narrative
        Root cause hypothesis

Output: Report deviazioni con z-score + grafici ASCII
6. Pipeline Full (full) ⭐
Target: Multi-target (IP/hostname/username)
Durata: 30-90 secondi
Comando: /auto_investigate full <target>
Orchestrazione:

Rileva tipo target
    ↓
┌─────────────────┬─────────────────┬─────────────────┐
│   IP            │   Hostname      │   Username      │
├─────────────────┼─────────────────┼─────────────────┤
│ Pipeline IP     │ Pipeline Host   │ Pipeline User   │
│ + Baseline      │ + Baseline      │                 │
└─────────────────┴─────────────────┴─────────────────┘
    ↓
Fallback automatico (se tutte falliscono)
    ↓
Narrativa AI finale (/incident ai)
    ↓
Correlazioni cross-pipeline
    ↓
Report unificato completo

Output: Dossier completo con tutte le analisi
7. Pipeline Schedule (schedule)
Target: Programmato (daily/weekly/monthly)
Durata: Variabile (dipende dalla pipeline)
Comando: /auto_investigate schedule <frequency> <time> <target> [pipeline]
Modalità:

    daily: ogni giorno alle HH:MM
    weekly: ogni settimana (domenica) alle HH:MM
    monthly: il 1° del mese alle HH:MM
    auto-discovery: flag --auto per investigare tutti gli IP attivi

Worker thread:

    Check ogni 60 secondi
    Esegue schedulazioni dovute
    Aggiorna next_run
    Logga esecuzioni

Output: Report pipeline specificata + log schedulazione
🎯 Trigger Multi-Modalità
1. Alert-Driven (Severity)
Hook: telegram_alert.py → _trigger_auto_investigate()
Flusso:

Output: Dossier completo con tutte le analisi
7. Pipeline Schedule (schedule)
Target: Programmato (daily/weekly/monthly)
Durata: Variabile (dipende dalla pipeline)
Comando: /auto_investigate schedule <frequency> <time> <target> [pipeline]
Modalità:

    daily: ogni giorno alle HH:MM
    weekly: ogni settimana (domenica) alle HH:MM
    monthly: il 1° del mese alle HH:MM
    auto-discovery: flag --auto per investigare tutti gli IP attivi

Worker thread:

    Check ogni 60 secondi
    Esegue schedulazioni dovute
    Aggiorna next_run
    Logga esecuzioni

Output: Report pipeline specificata + log schedulazione
🎯 Trigger Multi-Modalità
1. Alert-Driven (Severity)
Hook: telegram_alert.py → _trigger_auto_investigate()

Flusso:
Alert Suricata (severity=HIGH/CRITICAL)
    ↓
send_alert() invia a Telegram
    ↓
_trigger_auto_investigate() hook
    ↓
on_alert() in trigger.py
    ↓
Check:
  ✓ is_enabled() == True
  ✓ IP not in whitelist (ban/soc)
  ✓ Not in cooldown (30 min)
  ✓ Rate limit OK (< 5/hour)
    ↓
Notifica Telegram: "🚨 Alert critico..."
    ↓
run_full_pipeline(target)
    ↓
Salva report + invia Telegram
    ↓
Set cooldown (30 min)

Configurazione:
# alert_config.py
MIN_ALERT_SEVERITY = "high"  # Trigger solo su HIGH/CRITICAL

2. Behavioral Multi-Metrica ⭐
Hook: persona_engine.py dopo calcolo drift/stability/risk
Flusso:

persona_engine.py: calcolo drift/stability/risk
    ↓
check_behavioral_trigger(ip, drift, psi, risk)
    ↓
Check soglie (OR logic):
  ✓ drift.instability_score >= 80
  ✓ risk.risk_score >= 70
  ✓ risk.risk_level in [HIGH, CRITICAL]
  ✓ stability.psi <= 20
  ✓ stability.stability == HIGHLY_UNSTABLE
    ↓
Check behavioral cooldown (60 min)
    ↓
Notifica Telegram: "🚨 Behavioral Anomaly..."
    ↓
Thread separato: run_full_pipeline()
    ↓
Set behavioral cooldown

Configurazione:
# alert_config.py
MIN_INSTABILITY_SCORE = 80          # drift.instability_score >= 80
MIN_RISK_SCORE = 70                 # risk.risk_score >= 70
RISK_LEVELS_TRIGGER = ["HIGH", "CRITICAL"]
STABILITY_LEVELS_TRIGGER = ["HIGHLY_UNSTABLE"]
MAX_PSI_SCORE = 20                  # psi.psi <= 20
BEHAVIORAL_TRIGGER_COOLDOWN_MINUTES = 60

Vantaggi:

    Trigger prima che l'attacco sia evidente
    Basato su anomalie comportamentali
    Anti-spam: cooldown specifico 60 minuti

3. Pipeline Fallback ⭐
Trigger: automatico se tutte le pipeline principali falliscono
Flusso:
run_full_pipeline(target)
    ↓
Esegui pipeline principale (es. full)
    ↓
Se TUTTE le pipeline hanno status="error":
    ↓
enable_fallback == True?
    ↓
YES: esegui run base
    ↓
Salva report con nota: "Fallback automatico"

Configurazione:
# full_pipeline.py
async def run_full_pipeline(target, force=False, enable_fallback=True):
    # enable_fallback=True di default

Vantaggi:

    Investigazioni non falliscono mai completamente
    Fallback trasparente all'utente
    Log dettagliato per troubleshooting

4. Schedulazioni + Auto-Discovery ⭐
Worker: scheduler_worker.py (thread dedicato)
Flusso schedulazione standard:
scheduler_worker: check ogni 60s
    ↓
check_due_schedules()
    ↓
Schedulazione dovuta (next_run <= now)?
    ↓
Esegui pipeline su target specifico
    ↓
Aggiorna last_run
    ↓
Calcola next_run (daily/weekly/monthly)

Flusso auto-discovery:
scheduler_worker: check schedule (auto=true)
    ↓
get_active_ips(lookback=24h, max=20)
    ↓
Query baseline.db:
  SELECT ip, proto, event_count, avg_hourly, last_update
  FROM ip_stats
  WHERE last_update > now() - 24h
  GROUP BY ip
  HAVING event_count >= 5
  ORDER BY event_count DESC
  LIMIT 20
    ↓
Filter:
  ✗ IP in whitelist
  ✗ IP multicast/broadcast
  ✗ IP locali critici
    ↓
Per ogni IP trovato:
  run_full_pipeline(ip)
    ↓
Notifica: "🔍 Auto-discovery: N IP investigati"

Configurazione:
# auto_discovery.py
MAX_AUTO_TARGETS = 20           # Max IP per esecuzione
MIN_EVENT_COUNT = 5             # Soglia minima eventi
LOOKBACK_HOURS = 24             # Finestra temporale

🔍 Auto-Discovery
Come Funziona
Auto-discovery estrae IP attivi dal database baseline.db e li investiga automaticamente.
Criteri di Selezione

    Finestra temporale: ultime 24 ore (configurabile)
    Soglia eventi: minimo 5 eventi (configurabile)
    Ordinamento: per event_count decrescente
    Limite: max 20 IP per esecuzione (configurabile)
    Filtri:
        Esclude IP in whitelist (ban/soc)
        Esclude IP multicast/broadcast
        Esclude IP locali critici (127.0.0.1, etc.)

Esempio
# Schedulazione con auto-discovery
/auto_investigate schedule daily 03:00 --auto baseline

# Ogni giorno alle 03:00:
# 1. Query baseline.db per IP attivi (ultime 24h)
# 2. Filtra whitelist e IP critici
# 3. Esegue baseline pipeline su max 20 IP
# 4. Invia notifica Telegram con risultati

Requisiti

    baseline.db aggiornato: cron job ogni ora (cron_baseline.py)
    Eventi recenti: Suricata deve scrivere in eve.json
    Soglie configurate: MIN_EVENT_COUNT e MAX_AUTO_TARGETS

Troubleshooting
Auto-discovery non trova IP:

Verifica baseline aggiornata:
   sqlite3 data/baseline.db "SELECT COUNT(*) FROM ip_stats WHERE last_update > datetime('now', '-24 hours');"

Controlla soglia:
   grep MIN_EVENT_COUNT modules/auto_investigate/auto_discovery.py

Test manuale:
python3 -c "from modules.auto_investigate.auto_discovery import get_active_ips; print(get_active_ips())"

⚙️ Configurazione
File di Configurazione
alert_config.py (soglie trigger)
# === SOGLIE MINIME PER TRIGGER (Alert severity) ===
MIN_ALERT_SEVERITY = "high"

# === SOGLIE BEHAVIORAL (Drift/Stability/Risk) ===
MIN_INSTABILITY_SCORE = 80          # drift.instability_score >= 80
MIN_RISK_SCORE = 70                 # risk.risk_score >= 70
RISK_LEVELS_TRIGGER = ["HIGH", "CRITICAL"]
STABILITY_LEVELS_TRIGGER = ["HIGHLY_UNSTABLE"]
MAX_PSI_SCORE = 20                  # psi.psi <= 20

# === COOLDOWN E RATE LIMITING ===
MAX_AUTO_INVESTIGATIONS_PER_HOUR = 5
ALERT_COOLDOWN_MINUTES = 30
BEHAVIORAL_TRIGGER_COOLDOWN_MINUTES = 60

# === FILTRI IP ===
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

WHITELIST_CATEGORIES = ["ban", "soc"]

auto_discovery.py (auto-discovery)
MAX_AUTO_TARGETS = 20           # Max IP per esecuzione
MIN_EVENT_COUNT = 5             # Soglia minima eventi
LOOKBACK_HOURS = 24             # Finestra temporale

config.py (globale)
MAX_INVESTIGATIONS_PER_HOUR = 5  # Rate limit globale
COOLDOWN_MINUTES = 30            # Cooldown IP
FULL_COOLDOWN_MINUTES = 60       # Cooldown full pipeline

Modificare Soglie
Esempio: aumentare sensibilità behavioral trigger
# alert_config.py
MIN_INSTABILITY_SCORE = 70    # Era 80
MIN_RISK_SCORE = 60           # Era 70
MAX_PSI_SCORE = 30            # Era 20

# Riavvia container per applicare
docker restart nanobot-bot

Attenzione: soglie troppo basse → più falsi positivi

🛡️ Protezioni
Cooldown
Cooldown IP (30 minuti):

    Previene re-investigazioni ravvicinate dello stesso IP
    Persistente in SQLite (auto_investigate_cooldowns)
    Clear manuale: clear_cooldown(target)

Behavioral cooldown (60 minuti):

    Specifico per trigger comportamentali
    Previene spam da drift/stability/risk oscillanti
    Clear automatico dopo scadenza

Rate Limiting
Max 5 investigazioni/ora:

    Contatore globale in trigger.py
    Reset ogni ora
    Log warning se superato

Configurazione:
MAX_AUTO_INVESTIGATIONS_PER_HOUR = 5

Whitelist
Categorie:
    ban: IP bannati (auto-ban CrowdSec)
    soc: IP trusted SOC

Comandi:
/wl_add 192.168.1.1 trusted_server    # Aggiungi IP
/wl_remove 192.168.1.1                # Rimuovi IP
/wl_check 192.168.1.1                 # Verifica presenza

Ignore Domains
11 domini legittimi ignorati:

    windowsupdate.com
    microsoft.com
    cloudflare-dns.com
    google.com
    googleapis.com
    gstatic.com
    akamaiedge.net
    akamai.net
    azure.com
    office.com
    live.com

Configurazione: alert_config.py → IGNORE_DOMAINS
📊 Report e Dashboard
Report Automatici
Posizione: /opt/nanobot/data/investigations/
Formato: <tipo>_<target>_<timestamp>.txt
Esempio:
════════════════════════════════════════
AUTO-INVESTIGAZIONE
════════════════════════════════════════
Target: 192.168.1.54
Data: 2026-08-11 00:15:00
Trigger: telegram_alert
Severity: high

════════════════════════════════════════
1. OSINT IP
════════════════════════════════════════
[AbuseIPDB] Confidence: 25%
[VirusTotal] 0/90 detections
[MaxMind] US, Cloudflare CDN

════════════════════════════════════════
2. THREAT HUNTING
════════════════════════════════════════
[HUNT-ENGINE] 49999 eventi analizzati
[RADAR] 223 alert correlati
[RISK] Score: 68.3 (HIGH)

════════════════════════════════════════
3. AI NARRATIVE
════════════════════════════════════════
Rischio moderato, comportamento anomalo
ma non malevolo. Monitorare.

════════════════════════════════════════
Report generato in 45.2s
════════════════════════════════════════

Dashboard Web
URL: http://localhost:8000/auto-investigate
Sezioni:

    KPI Cards:
        Report totali
        Investigazioni FULL
        Cooldown attivi
        Schedulazioni attive
    Tabella Schedulazioni:
        ID, Target, Frequenza, Pipeline
        Azioni: cancel, run
    Report Recenti:
        Ultimi 20 report
        Filtri per tipo
        Azioni: view, download
    Cooldown Attivi:
        Target, scadenza
        Clear manuale
    Configurazione:
        Read-only
        Soglie attuali

Auto-refresh: ogni 30 secondi
🎛️ Comandi Completi
Gestione Sistema
# Attiva/disattiva
/auto_investigate on
/auto_investigate off

# Stato
/auto_investigate status

# Configurazione
/auto_investigate config

Investigazioni Manuali
# Investigazione base IP
/auto_investigate run 1.2.3.4

# Forza (ignora cooldown)
/auto_investigate run 1.2.3.4 force

# Investigazione completa
/auto_investigate full 1.2.3.4

# Investigazione host
/auto_investigate host web-server-01

# Investigazione utente
/auto_investigate user fabiopow

# Investigazione campagna
/auto_investigate campaign malware-campaign

# Analisi deviazioni
/auto_investigate baseline 1.2.3.4

Threat Tracking ⭐ NUOVO v14.10.144
# Statistiche threat tracking
/auto_investigate track stats

# Lista threat actors (default: ultimi 50)
/auto_investigate track list
/auto_investigate track list 100

# Profilo completo di un threat actor
/auto_investigate track actor TA-2026-001

# Traccia IP manualmente
/auto_investigate track ip 1.2.3.4

# Mappa infrastruttura IP
/auto_investigate track infra 1.2.3.4

# Sessioni di un threat actor
/auto_investigate track sessions TA-2026-001

Schedulazioni
# Giornaliera
/auto_investigate schedule daily 03:00 1.2.3.4

# Settimanale
/auto_investigate schedule weekly 02:00 1.2.3.4 full

# Mensile (1° del mese)
/auto_investigate schedule monthly 01:00 1.2.3.4

# Auto-discovery IP attivi
/auto_investigate schedule daily 03:00 --auto baseline

# Lista schedulazioni
/auto_investigate schedule list

# Cancella schedulazione
/auto_investigate schedule cancel sched_abc123

# Esegui immediatamente
/auto_investigate schedule run sched_abc123

# Stato scheduler worker
/auto_investigate schedule status

Whitelist
# Aggiungi IP a whitelist
/wl_add 192.168.1.1 trusted_server

# Rimuovi IP
/wl_remove 192.168.1.1

# Verifica presenza
/wl_check 192.168.1.1

# Lista whitelist
/wl_list

🔧 Troubleshooting
Investigazione non si avvia
Sintomo: comando eseguito ma nessuna investigazione
Diagnosi:
# 1. Verifica stato
/auto_investigate status

# 2. Controlla cooldown
sqlite3 data/nanobot_soc.db "SELECT * FROM auto_investigate_cooldowns;"

# 3. Verifica whitelist
/wl_check <IP>

# 4. Controlla rate limit
grep "Rate limit" logs/nanobot.log | tail -5

Soluzione:

    Se cooldown attivo: attendi scadenza o usa force
    Se in whitelist: rimuovi con /wl_remove
    Se rate limit: attendi reset (ogni ora)

Scheduler worker non parte
Sintomo: schedulazioni non vengono eseguite
Diagnosi:
# 1. Verifica log
docker logs nanobot-bot | grep SchedulerWorker | tail -20

# 2. Controlla heartbeat
docker logs nanobot-bot | grep "Heartbeat OK" | tail -5

# 3. Verifica schedulazioni
/auto_investigate schedule list

# 4. Controlla thread
ps aux | grep nanobot-bot

Soluzione:

    Se thread morto: riavvia container
  docker restart nanobot-bot

    Se heartbeat assente: verifica log errori
    Se schedulazione assente: ricrea con comando schedule

Baseline non si aggiorna
Sintomo: auto-discovery non trova IP
Diagnosi:
# 1. Verifica cron job
crontab -l | grep baseline

# 2. Test manuale
python3 /opt/nanobot/cron_baseline.py

# 3. Controlla log
tail -f /opt/nanobot/logs/baseline_cron.log

# 4. Verifica DB
sqlite3 data/baseline.db "SELECT COUNT(*) FROM ip_stats WHERE last_update > datetime('now', '-24 hours');"

Soluzione:

    Se cron assente: aggiungi manualmente
  crontab -e
  # Aggiungi: 0 * * * * /usr/bin/python3 /opt/nanobot/cron_baseline.py >> /opt/nanobot/logs/baseline_cron.log 2>&1

    Se errore script: verifica log e fix
    Se DB vuoto: esegui manualmente python3 /opt/nanobot/cron_baseline.py

Pipeline fallisce
Sintomo: report mostra errori nelle pipeline
Diagnosi:
# 1. Verifica log pipeline
docker logs nanobot-bot | grep -i "pipeline.*error" | tail -20

# 2. Test manuale
/auto_investigate run <IP> force

# 3. Verifica dipendenze
python3 -c "from modules.auto_investigate.pipelines.full_pipeline import run_full_pipeline; print('OK')"

Soluzione:

    Se errore specifico: fix modulo problematico
    Se fallback funziona: verifica perché pipeline principale fallisce
    Se timeout: aumenta timeout in pipeline (default 120s)

Report non salvato
Sintomo: investigazione completata ma file mancante
Diagnosi:
# 1. Verifica directory
ls -la /opt/nanobot/data/investigations/

# 2. Controlla permessi
ls -ld /opt/nanobot/data/investigations/

# 3. Verifica spazio disco
df -h /opt/nanobot

# 4. Controlla log
docker logs nanobot-bot | grep -i "report.*error" | tail -10

Soluzione:

    Se permessi: chmod 755 /opt/nanobot/data/investigations/
    Se spazio pieno: pulisci report vecchi
  find /opt/nanobot/data/investigations -name "*.txt" -mtime +30 -delete

Se errore scrittura: verifica log dettagliato

❓ FAQ
D: Quante investigazioni può eseguire il sistema?
R: Max 5 investigazioni/ora (configurabile in alert_config.py). Ogni IP ha cooldown di 30 minuti per evitare re-investigazioni.
D: Posso disattivare completamente il sistema?
R: Sì, usa /auto_investigate off. Le investigazioni manuali (run, full, etc.) funzionano comunque.
D: Come aggiungo un IP alla whitelist?
R: Usa /wl_add <IP> <categoria>. Categorie disponibili: ban, soc, dns, ja3.
D: Cosa succede se tutte le pipeline falliscono?
R: Il sistema usa fallback automatico a run (base). Il report indica "Fallback automatico: full → run".
D: Come funziona l'auto-discovery?
R: Estrae IP attivi da baseline.db (ultime 24h, max 20 IP), filtra whitelist, ed esegue la pipeline specificata su ogni IP.
D: Posso modificare le soglie dei trigger?
R: Sì, edita modules/auto_investigate/alert_config.py e riavvia il container. Attenzione: soglie troppo basse → più falsi positivi.
D: Dove sono salvati i report?
R: In /opt/nanobot/data/investigations/ con formato <tipo>_<target>_<timestamp>.txt.
D: Il sistema invia notifiche Telegram?
R: Sì, per ogni investigazione completata (report + file path). Trigger comportamentali inviano anche notifica di avvio.
D: Come faccio a forzare un'investigazione?
R: Usa flag force: /auto_investigate run <IP> force. Ignora cooldown e rate limit.
D: Posso schedulare investigazioni mensili?
R: Sì, dalla v14.10.141: /auto_investigate schedule monthly HH:MM <target> [pipeline]. Esegue il 1° del mese.
💡 Best Practices
Configurazione Iniziale

    Attiva il sistema:
   /auto_investigate on

Aggiungi IP fidati alla whitelist:
   /wl_add 192.168.1.1 trusted_gateway
   /wl_add 10.0.0.5 internal_server

Verifica baseline aggiornata:
   sqlite3 data/baseline.db "SELECT COUNT(*) FROM ip_stats WHERE last_update > datetime('now', '-24 hours');"
   # Dovrebbe essere > 0

Testa investigazione manuale:
   /auto_investigate run 192.168.1.54

Schedulazioni Consigliate
# Investigazione giornaliera su IP critico
/auto_investigate schedule daily 03:00 192.168.1.54 full

# Auto-discovery settimanale
/auto_investigate schedule weekly 02:00 --auto baseline

# Baseline mensile su IP storico
/auto_investigate schedule monthly 01:00 192.168.1.54 baseline

Monitoraggio
# Stato sistema
/auto_investigate status

# Lista schedulazioni
/auto_investigate schedule list

# Stato scheduler worker
/auto_investigate schedule status

# Dashboard web
http://localhost:8000/auto-investigate

Sicurezza

    Whitelist IP fidati (server, gateway, DNS)
    Rate limiting per evitare flood
    Cooldown per prevenire re-investigazioni
    Monitora log per falsi positivi
    Aggiorna baseline ogni ora (cron job)

Performance (v14.10.149 - 6x Speedup)

    Investigazione FULL: 40 secondi (era 240s)
    Investigazione IP base: 10-20 secondi
    Auto-discovery (20 IP): 2-5 secondi
    Dashboard load: < 1 secondo

Pipeline Parallela (v14.10.149)

    OSINT lookups paralleli (AbuseIPDB, VirusTotal, Shodan)
    Elasticsearch queries concorrenti
    Baseline checks simultanei
    JA3 fingerprinting parallelo
    Configurazione: MAX_PARALLEL_INVESTIGATIONS=10 in .env

Adaptive Timeout (v14.10.149)

    CPU load > 80% → timeout +30%
    Memory usage > 90% → timeout +50%
    Elasticsearch latency → timeout adattivo
    Configurazione: ADAPTIVE_TIMEOUT_ENABLED=true in .env

Smart Skipping (v14.10.149)

    Cache 5 minuti per IP già investigati
    Hash-based caching
    Invalidazione automatica post-remediation
    Configurazione: SMART_SKIPPING_TTL=300 in .env
    Beneficio: 60% riduzione investigazioni duplicate

Troubleshooting Proattivo
# Controlla log ogni giorno
docker logs nanobot-bot --since 24h | grep -i "error\|warning" | tail -20

# Verifica spazio disco
df -h /opt/nanobot

# Pulisci report vecchi (mensile)
find /opt/nanobot/data/investigations -name "*.txt" -mtime +30 -delete

# Backup database
sqlite3 data/nanobot_soc.db ".backup backups/nanobot_soc_$(date +%Y%m%d).db"

📚 Riferimenti

    README.md: panoramica generale
    ARCHITECTURE.md: architettura dettagliata
    COMMANDS.md: lista completa 302 comandi
    Gitea: https://gitea.powerhouse.ddns.net:444/fabiopow/nanobot

Ultimo aggiornamento: Agosto 2026
Versione: v14.10.149
Autore: Fabio Power


# 🏗️ Architettura di Sistema - Nanobot SOC

Questo documento descrive l'architettura tecnica, i flussi di dati e i componenti fondamentali del sistema Nanobot SOC Enterprise.



### RASP Engine (Runtime Application Self-Protection) ⭐ *v14.10.149*

Modulo di protezione runtime con dashboard web completa:

**Flusso**: Alert (Suricata/Wazuh/Falco) → RASP Engine → Severity+MITRE classification → SOAR Playbook → CrowdSec Ban

**Componenti**:
- `modules/rasp_engine.py` - Core engine con dedup e scoring
- `modules/ban_manager.py` - Integrazione CrowdSec REST API
- `web/rasp_routes.py` - API endpoints (stats, history, geo, export)
- `web/templates/rasp_dashboard.html` - Dashboard FastAPI + Chart.js + Leaflet
- `playbooks/rasp_*.yml` - SOAR playbook automatici

**Features v14.10.149**:
- SSE (Server-Sent Events) per real-time updates
- Export CSV/JSON per audit compliance
- Mappa geografica Leaflet con linee correlazione animate
- 3 playbook SOAR (container escape, brute force, critical threat)



## 🧠 AI/ML & Compliance Layer ⭐ *v14.10.150*

### FASE 38: AI/ML Enhancement
**Flusso**: Alert → Context-Aware Scoring → MITRE Prediction → Beaconing Detection → Autopilot Decision

**Componenti**:
- `modules/ai_anomaly_engine.py` - Context-aware anomaly detection
- `modules/mitre_predictor.py` - ML-based technique prediction
- `modules/beaconing_detector.py` - C2 pattern detection
- `modules/adaptive_learning.py` - Continuous learning da feedback

**Features**:
- MITRE ATT&CK Predictor (Random Forest)
- Beaconing Detection con adaptive thresholds
- Context-Aware Scoring multi-source
- AI Feedback Loop per continuous improvement

### FASE 39: Compliance & Reporting
**Flusso**: Data Collection → Compliance Assessment → Evidence Pack → PDF Report → Audit Export

**Componenti**:
- `modules/compliance_engine.py` - GDPR/ISO 27001 controls tracking
- `modules/evidence_collector.py` - Automated evidence collection
- `modules/unified_report_generator.py` - Multi-source report generation
- `modules/sla_tracker.py` - MTTR monitoring per severity

**Features**:
- 13 compliance controls (GDPR Art.32 + ISO 27001)
- Automated evidence collection (7 components)
- Unified PDF report generator (daily/weekly/monthly)
- SLA tracking con targets per severity
- CISO Executive Dashboard con real-time KPIs

### FASE 41: Advanced Analytics/ML
**Flusso**: Raw Data → Feature Extraction → ML Inference → Prediction → Dashboard

**Componenti**:
- `modules/threat_forecaster.py` - ETS forecasting + threat probability (337 righe)
- `modules/ml_registry.py` - Model versioning + drift detection PSI (392 righe)
- `modules/behavioral_analytics.py` - Session analysis + peer groups (321 righe)
- `modules/feature_pipeline.py` - Feature extraction + SQLite store (399 righe)

**Features**:
- Exponential Smoothing (ETS) con seasonal decomposition per forecast 24h/7d
- Drift detection con Population Stability Index (PSI)
- Z-score anomaly detection vs peer group
- Variance-based feature importance ranking
- 12 API endpoints REST (/api/analytics/* + /api/ml/*)
- Widget FASE 41 in ai_overview.html con 4 KPI cards
- pandas 3.0.5 + statsmodels 0.15.0 per time series analysis


## 🎯 Panoramica di Alto Livello

Nanobot SOC è progettato come un'architettura a microservizi loosely coupled, orchestrata da Systemd. Il sistema segue un flusso di dati a 5 stadi: **Ingestion → Fusion → Intelligence → Decision → Remediation**.

### Stack Tecnologico

┌─────────────────────────────────────────────────────────────┐
│                    LAYER PRESENTAZIONE                      │
├─────────────────────────────────────────────────────────────┤
│  Telegram Bot API          Web Dashboard (FastAPI)          │
└─────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────┐
│                    LAYER APPLICAZIONE                       │
├─────────────────────────────────────────────────────────────┤
│  Command Dispatcher       Auto-Investigate Engine           │
│  (nanobot.py)             (trigger + scheduler + pipelines) │
└─────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────┐
│                    LAYER LOGICA BUSINESS                    │
├─────────────────────────────────────────────────────────────┤
│  Persona Engine    Drift Detection    Stability Analysis    │
│  Risk Projection   UBA Engine         Campaign Detection    │
│  Threat Hunting    OSINT Fusion       IOC Engine            │
└─────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────┐
│                    LAYER DATI E INTEGRAZIONI                │
├─────────────────────────────────────────────────────────────┤
│  Suricata IDS     Wazuh         CrowdSec     Elasticsearch  │
│  MaxMind GeoIP    VirusTotal    AbuseIPDB    GreyNoise      │
└─────────────────────────────────────────────────────────────┘


### Principi Architetturali

1. **Modularità**: ogni componente è indipendente e sostituibile
2. **Async-first**: pipeline non bloccanti per performance
3. **Fail-safe**: ogni componente ha fallback e gestione errori
4. **Stateless**: stato persistente in DB, worker restartabili
5. **Rate-limited**: protezioni anti-flood su tutti i trigger

---

## 🔧 Componenti Core

### Entry Point: `nanobot.py`

**Responsabilità**:
- Command dispatcher (302+ comandi Telegram)
- Inizializzazione moduli
- Gestione secrets e configurazione
- Health monitoring

**Performance**:
- Import time: 2.372s
- Command routing: <50ms
- Memory footprint: ~2GB

### Fusion XDR Engine
modules/
├── fusion/
│   ├── fusion_engine.py          # Correlazione multi-sorgente
│   ├── process_identity.py       # Fingerprint processi
│   └── correlation.py            # Link eventi cross-source


**Flusso**:
1. Riceve eventi da Suricata + Wazuh + Sysmon
2. Correla per IP/Processo/Timestamp
3. Calcola risk score euristico
4. Mappa su MITRE ATT&CK
5. Trigger alert se soglia superata

### Persona Engine
modules/
├── persona_engine.py             # Profilazione comportamentale
├── persona_drift_engine.py       # Drift detection
├── persona_stability.py          # PSI calculation
├── persona_risk_projection.py    # Risk multi-signal
└── persona_engine_delta.py       # Behavioral delta


**Pipeline**:
Eventi Suricata (24h window)
    ↓
Calcolo metriche (DNS ratio, TLS entropy, protocol mix)
    ↓
Drift detection (vs baseline storica)
    ↓
Stability analysis (PSI 0-100)
    ↓
Risk projection (multi-signal fusion)
    ↓
Persona status (NORMAL/SUSPICIOUS/CRITICAL)
    ↓
HOOK: check_behavioral_trigger()


---

## 🤖 Modulo Auto-Investigate

### Struttura Completa
modules/auto_investigate/
├── init.py                    # Entry point + scheduler worker
├── dispatcher.py                  # Routing comandi (9 righe)
├── trigger.py                     # Hook alert + behavioral trigger
├── schedule.py                    # CRUD schedulazioni (JSON)
├── scheduler_worker.py            # Thread dedicato (60s check)
├── alert_config.py                # Soglie multi-metrica
├── auto_discovery.py              # Auto-discovery IP attivi
├── store.py                       # Settings DB (SQLite)
├── cooldown.py                    # Cooldown management
├── pipeline.py                    # Pipeline IP base
├── report.py                      # Report generation
│
├── commands_admin.py              # /auto_investigate on/off/status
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
    └── baseline_pipeline.py       # Pipeline baseline (deviazioni)


### Flusso Trigger Multi-Modalità

#### 1. Alert-Driven (Severity)
Suricata alert (severity=HIGH/CRITICAL)
    ↓
telegram_alert.send_alert()
    ↓
_trigger_auto_investigate() hook
    ↓
on_alert() in trigger.py
    ↓
Check:
  ✓ is_enabled() == True
  ✓ IP not in whitelist
  ✓ Not in cooldown
  ✓ Rate limit OK (< 5/hour)
    ↓
Notifica Telegram: "🚨 Alert critico..."
    ↓
run_full_pipeline(target)
    ↓
Salva report + invia Telegram
    ↓
Set cooldown (30 min)


#### 2. Behavioral Multi-Metrica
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


#### 3. Pipeline Fallback
run_full_pipeline(target)
    ↓
Esegui pipeline principale (es. full)
    ↓
Se TUTTE le pipeline falliscono:
    ↓
enable_fallback == True?
    ↓
YES: esegui run base
    ↓
Salva report con nota: "Fallback automatico"


#### 4. Schedulazioni + Auto-Discovery
scheduler_worker (thread, 60s loop)
    ↓
check_due_schedules()
    ↓
Per ogni schedulazione dovuta:
    ↓
auto_discovery == True?
    ↓
YES: get_active_ips() da baseline.db
    ↓
NO: usa target specifico
    ↓
Esegui pipeline su ogni target
    ↓
Aggiorna last_run
    ↓
Calcola next_run (daily/weekly/monthly)


---

## 🔄 Flussi di Dati

### Flusso Investigazione Completa
┌──────────────┐
│   Trigger    │
│ (alert/      │
│  behavioral/ │
│  schedule)   │
└──────┬───────┘
       ↓
┌──────────────────┐
│  Cooldown Check  │──→ NO: skip
└──────┬───────────┘
       ↓ YES
┌──────────────────┐
│ Whitelist Check  │──→ IN WL: skip
└──────┬───────────┘
       ↓ NOT IN WL
┌──────────────────┐
│ Rate Limit Check │──→ OVER: skip
└──────┬───────────┘
       ↓ OK
┌──────────────────┐
│  Notifica TG     │
│  "Avvio..."      │
└──────┬───────────┘
       ↓
┌──────────────────────────────────────┐
│     Pipeline Orchestrator            │
├──────────────────────────────────────┤
│ 1. OSINT IP (AbuseIPDB, VT, OTX)     │
│ 2. Threat Hunting (huntip)           │
│ 3. Incident Timeline                 │
│ 4. Statistical Analysis              │
│ 5. Network Adjacency Map             │
│ 6. Baseline Comparison               │
│ 7. AI Narrative Generation           │
└──────┬───────────────────────────────┘
       ↓
┌──────────────────┐
│  Report Builder  │
└──────┬───────────┘
       ↓
┌──────────────────┐
│  Salva .txt      │
│  /data/investigations/
└──────┬───────────┘
       ↓
┌──────────────────┐
│  Invia Telegram  │
└──────┬───────────┘
       ↓
┌──────────────────┐
│  Set Cooldown    │
│  (30 min)        │
└──────────────────┘


### Flusso Auto-Discovery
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
  ✗ IP locali critici (127.0.0.1, etc.)
    ↓
Per ogni IP trovato:
    ↓
  run_full_pipeline(ip)
    ↓
Notifica: "🔍 Auto-discovery: N IP investigati"


---

## 💾 Database e Storage

### Database SQLite

#### `data/nanobot_soc.db` (Principale)
```sql
-- Tabelle principali
bans                    # IP bannati (auto-ban)
whitelist              # IP trusted
feedback_learnings     # Adaptive learning
settings               # Settings globali
auto_investigate_cooldowns  # Cooldown investigazioni
auto_investigate_settings   # Settings modulo

data/baseline.db (Baseline Comportamentale)

-- Aggiornato ogni ora da cron_baseline.py
ip_stats (
    ip TEXT,
    proto TEXT,
    avg_hourly REAL,
    event_count INTEGER,
    last_update TIMESTAMP,
    PRIMARY KEY (ip, proto)
)

baseline (
    ip TEXT,
    metric TEXT,
    value REAL,
    ts INTEGER
)

File JSON
data/
├── persona_drift.json        # Drift history per IP
├── persona_stability.json    # PSI history
├── persona_risk.json         # Risk projection history
├── campaigns.json            # Campaign detection
└── schedules.json            # Schedulazioni auto-investigate

Report Investigazioni
data/investigations/
├── run_1.2.3.4_20260811_001234.txt
├── full_1.2.3.4_20260811_001500.txt
├── host_web-server_20260811_002000.txt
├── user_fabiopow_20260811_002500.txt
├── campaign_malware_20260811_003000.txt
└── baseline_1.2.3.4_20260811_003500.txt

Formato report:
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
3. INCIDENT TIMELINE
════════════════════════════════════════
[TIMELINE] 15 eventi nelle ultime 24h
[DRIFT] instability_score: 94.0
[STABILITY] PSI: 0.0 (HIGHLY_UNSTABLE)

════════════════════════════════════════
4. AI NARRATIVE
════════════════════════════════════════
Rischio moderato, comportamento anomalo
ma non malevolo. Monitorare.

════════════════════════════════════════
Report generato in 45.2s
════════════════════════════════════════

🌐 Interfacce
Telegram Bot
Comandi: 302 totali
Categorie:

    Intelligence (OSINT, hunting)
    Timeline (ricostruzione eventi)
    Incident (investigazione completa)
    Network (analisi traffico)
    Statistics (metriche e trend)
    Response (remediation)
    Forensics (analisi forense)
    Auto-Investigate (SOAR autonomo)

Dashboard Web (FastAPI)
URL: http://localhost:8000
Route principali:
/                              # Dashboard principale
/auto-investigate              # Dashboard Auto-Investigate
/persona_dashboard             # Persona evolution
/uba_dashboard                 # User Behavior Analytics
/threat-map                    # Threat visualization
/soar_dashboard                # SOAR orchestration
/campaigns                     # Campaign detection
/commands                      # Lista comandi
/query                         # Query builder
/healthcheck                   # System health
/service-manager               # Service management
/ja3                           # JA3 fingerprinting

API Endpoints Auto-Investigate
GET  /auto-investigate/api/stats          # KPI cards
GET  /auto-investigate/api/schedules      # Lista schedulazioni
GET  /auto-investigate/api/reports        # Report recenti
GET  /auto-investigate/api/cooldowns      # Cooldown attivi
GET  /auto-investigate/api/config         # Configurazione
POST /auto-investigate/api/schedule/cancel  # Cancella schedulazione
POST /auto-investigate/api/cooldown/clear   # Clear cooldown
POST /auto-investigate/api/toggle         # ON/OFF auto-investigate

🐳 Deployment
Container Docker
services:
  nanobot-bot:              # Core bot + auto-investigate
    image: nanobot_nanobot-bot
    command: python3 nanobot.py
    volumes:
      - ./data:/opt/nanobot/data
      - ./logs:/opt/nanobot/logs
  
  nanobot-web:              # Dashboard FastAPI
    image: nanobot_nanobot-web
    command: python3 -m uvicorn web.app:app
    ports:
      - "8000:8000"
  
  nanobot-webhook:          # Webhook listener
    image: nanobot_nanobot-webhook
    command: python3 webhook_listener.py
    ports:
      - "9000:9000"

Systemd Services (Alternativa)
# Core services
nanobot.service              # Core XDR Engine
nanobot-soc.service          # Auto-ban Worker
nanobot-dashboard.service    # Web Dashboard
nanobot-webhook.service      # Webhook Listener
nanobot-xdr.service          # Fusion Engine

# Cron jobs
0 * * * * /opt/nanobot/cron_baseline.py  # Baseline update (hourly)

Cron Jobs
# Baseline comportamentale (ogni ora)
0 * * * * /usr/bin/python3 /opt/nanobot/cron_baseline.py >> /opt/nanobot/logs/baseline_cron.log 2>&1

# Pulizia report vecchi (ogni giorno alle 03:00)
0 3 * * * find /opt/nanobot/data/investigations -name "*.txt" -mtime +30 -delete

# Health check (ogni 5 minuti)
*/5 * * * * /opt/nanobot/scripts/health_check.sh

🔐 Sicurezza
Gestione Secrets
config/
├── secrets.env              # API keys (NON committare)
├── secrets.env.example      # Template
└── whitelist_persistent.txt # IP trusted

modules/
└── secret_loader.py         # Caricamento sicuro secrets

Principi:

    ❌ NO hardcoded secrets nel codice
    ✅ Centralizzazione in secrets.env
    ✅ .env in .gitignore
    ✅ secret_loader.py valida presenza secrets all'avvio

Rate Limiting
# Configurazione alert_config.py
MAX_AUTO_INVESTIGATIONS_PER_HOUR = 5
ALERT_COOLDOWN_MINUTES = 30
BEHAVIORAL_TRIGGER_COOLDOWN_MINUTES = 60

Protezioni:

    Cooldown per IP (30 min)
    Cooldown behavioral (60 min)
    Rate limit globale (5/hour)
    Whitelist filter
    Ignore domains (11 domini legittimi)

Dashboard Auth

    LAN locale: no auth richiesta
    Accesso esterno: Basic Auth middleware
    Credenziali: configurate in secrets.env

## 🎣 Anti-Phishing & Threat Tracking (v14.10.144+)

Moduli enterprise introdotti nella v14.10.144, integrati nel layer Intelligence.

### Anti-Phishing Engine

Flusso di analisi multi-livello: Ingestion → Enrichment → Detection → Response

| Modulo | Ruolo |
|--------|-------|
| `anti_phishing.py` | Core detection con scoring rule-based |
| `phishing_enricher.py` | Enrichment WHOIS/DNS/TLS/ASN |
| `phishing_ml.py` | ML classifier (GradientBoosting) con versioning |
| `phishing_screenshot.py` | Screenshot automatico pagine phishing |
| `phishing_report.py` | Generazione PDF report |
| `phishing_monitor.py` | Monitoraggio Telegram real-time |
| `phishing_auto_response.py` | Auto-response e remediation |
| `phishing_trends.py` | Analytics e trend analysis |
| `phishing_ti_correlator.py` | Correlazione con Threat Intelligence |
| `brand_manager.py` | Brand database con 50+ brand monitorati |

Storage dedicato: `data/phishing_history.db` (analisi) e `data/brand_database.db` (brand). Modello ML persistito in `data/phishing_ml_model.pkl` con versioning in tabella `ml_models`.

### Threat Tracking

Tracking threat actors e campagne coordinate con storage dedicato `data/threat_tracking.db`.

| Componente | Ruolo |
|-----------|-------|
| `fingerprinter.py` | Behavioral fingerprinting |
| `infrastructure.py` | Infrastructure mapping |
| `campaign_tracker.py` | Campaign tracking persistente |
| `geo_enricher.py` | GeoIP enrichment |
| `reputation_scorer.py` | Reputation scoring |
| `actor_classifier.py` | Actor classification |
| `ti_feeds.py` | 9 Threat Intel feeds integration |
| `ti_lookup.py` | TI lookup (IP/domain/JA3/ASN) |

### Security Audit v5.0

Audit system con 12 categorie di analisi eseguito via `/audith`. Report salvato in `audit_system/legacy_report.txt`. Stato v14.10.145: 0 issues in tutte le 9 categorie critiche.
## ⚙️ Deployment (v14.10.145)

### Systemd Services (Produzione)

**9 servizi systemd + 3 timer** per gestione nativa:

#### Servizi Persistenti (sempre attivi)
- `nanobot.service` - Telegram Bot + Orchestrator (302 comandi)
- `nanobot-dashboard.service` - Web Dashboard (FastAPI, port 8000)
- `nanobot-soc.service` - Auto-Ban Worker (SOAR)
- `nanobot-xdr.service` - XDR Fusion Engine
- `nanobot-ja3-sniffer.service` - JA3 Micro-Sniffer (NET_RAW, NET_ADMIN)
- `nanobot-ja3-enricher.service` - JA3 Threat Enrichment
- `nanobot-webhook.service` - Webhook Listener

#### Servizi Periodici (oneshot + timer)
- `nanobot-auto-hunter.service` + `.timer` - Auto-hunting ogni 30 min
- `nanobot-uba.service` + `.timer` - UBA Engine ogni 5 min

#### Gestione Servizi
```bash
# Start/stop/restart
sudo systemctl start nanobot-dashboard.service
sudo systemctl restart nanobot-xdr.service
sudo systemctl stop nanobot.service

# Status e logs
sudo systemctl status nanobot.service
sudo journalctl -u nanobot-dashboard.service -f
sudo journalctl -u nanobot.service --since "1 hour ago"

# Enable all services su boot
sudo systemctl enable nanobot*.service nanobot*.timer

Docker Compose (Sviluppo/Testing)
8 container con configurazione completa:

    nanobot-web - Dashboard Web (FastAPI, port 8000)
    nanobot-bot - Telegram Bot Orchestrator
    nanobot-xdr - XDR Fusion Engine
    nanobot-worker - Auto-Ban Worker (SOC)
    nanobot-sniffer - JA3 Micro-Sniffer (NET_RAW, NET_ADMIN capabilities)
    nanobot-ja3-enricher - JA3 Threat Enrichment
    nanobot-cron - Cron Jobs Manager (auto-hunter, UBA, baseline)
    nanobot-webhook - Webhook Listener

Avvio:
# Start tutti i container
docker-compose up -d

# Verifica stato
docker-compose ps

# Logs
docker-compose logs -f nanobot-web
docker-compose logs -f nanobot-bot --since 1h

# Stop
docker-compose down

Configurazione:

    Tutti i container usano network_mode: "host" per accesso diretto a Suricata/Elasticsearch
    Volume mount: .:/opt/nanobot per hot-reload durante sviluppo
    Environment: .env file per secrets e configurazione
    JA3 sniffer richiede capabilities NET_RAW e NET_ADMIN per packet capture


📊 Performance
Benchmark Tipici
Operazione                 Tempo              Note
Import nanobot.py          2.372s             302 comandi caricati
Fusion Engine init         0.039s             Correlazione multi-sorgente
Profile Engine init        0.224s             Persona + UBA
Investigazione FULL           40s             Pipeline completa
Investigazione IP base     10-20s             OSINT + Hunting
Auto-discovery (20 IP)     2-5s               Query baseline.db
Dashboard load             <1s                FastAPI + Jinja2

#### Performance Optimizations (v14.10.145)
**Pipeline Parallela (6x Speedup)**:
- OSINT lookups paralleli (AbuseIPDB, VirusTotal, Shodan)
- Elasticsearch queries concorrenti
- Baseline checks simultanei
- JA3 fingerprinting parallelo
- Configurazione: `MAX_PARALLEL_INVESTIGATIONS=10` in `.env`

**Adaptive Timeout**:
- CPU load > 80% → timeout +30%
- Memory usage > 90% → timeout +50%
- Elasticsearch latency → timeout adattivo
- Configurazione: `ADAPTIVE_TIMEOUT_ENABLED=true` in `.env`

**Smart Skipping**:
- Cache 5 minuti per IP già investigati
- Hash-based caching
- Invalidazione automatica post-remediation
- Configurazione: `SMART_SKIPPING_TTL=300` in `.env`
- Beneficio: 60% riduzione investigazioni duplicate

Resource Usage
Metrica                    Valore             Note
Memory                     2108 MB            Resident set size
CPU idle                   96.7%              Load medio
I/O wait                   0-0.1%             Disk I/O
Network                    <10 MB/h           API calls

'''
🔄 Workflow Sviluppo
Adding New Pipeline

    Crea pipeline in modules/auto_investigate/pipelines/
    Implementa funzione run_<type>_pipeline(target)
    Aggiungi comando in commands_<type>.py
    Registra in dispatcher (auto-routed)
    Aggiorna help in commands_admin.py
    Test: /auto_investigate <type> <target>
    Commit: feat: aggiungi pipeline <type>

Adding New Trigger

    Definisci soglia in alert_config.py
    Crea funzione check in trigger.py
    Aggiungi hook nel modulo sorgente (es. persona_engine.py)
    Test: simula dati critici
    Verifica: notifica Telegram + report
    Commit: feat: aggiungi trigger <type>

📚 Riferimenti

    README.md: panoramica generale
    COMMANDS.md: lista completa 302+ comandi
    snapshot_tecnico.md: snapshot tecnico sistema
    Gitea: https://gitea.powerhouse.ddns.net:444/fabiopow/nanobot

Ultimo aggiornamento: Settembre 2026
Versione: v14.10.150
'''

                   

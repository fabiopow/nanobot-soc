# 🤖 Nanobot SOC - XDR Engine v14.10.157

Sistema di difesa attivo enterprise-grade con integrazione OSINT multipla

## 🆕 What's New in v14.10.155

### 🔍 Auto-Discovery Sicura v1.0 ⭐ *NEW*
Sistema di scoperta automatica asset completamente riprogettato (sostituisce la vecchia auto-discovery che causava loop):

- **Trigger intelligente**: solo alert Suricata critici (severity ≤ 2) + IP interni nuovi
- **Streaming analysis**: legge `eve.json` riga-per-riga senza caricarlo in RAM
- **Filtri aggressivi**: CDN, DNS, servizi noti, IPv6 link-local (`fe80::/10`)
- **Anti-loop**: cooldown 48h per IP + max 3 investigazioni/run
- **Anti rate-limit**: un solo messaggio Telegram consolidato per run
- **Solo segnalazione**: gli IP candidati vengono segnalati, l'utente decide se investigare

**Config**: `config/auto_discovery_filters.json`
**Modulo**: `modules/auto_investigate/auto_discovery_safe.py`
**Schedulazione**: `sched_auto_safe` → daily 02:00

---


### 🔧 Scheduler & Timezone Fixes
- **Anti-loop scheduler**: `update_next_run` chiamato in `finally` (previene loop infinito anche su errore)
- **Guard 60 minuti**: skip automatico se schedulazione eseguita < 60 min fa (anti rate-limit Telegram)
- **Auto-discovery disabilitato**: eliminato loop `sched_auto_baseline` che bombardava Telegram con 20 IP esterni
- **Kill switch**: filtro schedulazioni con "auto" nell'ID in `get_due_schedules()`
- **Fuso orario Europe/Rome**: `TZ=Europe/Rome` su tutti i container (fix esecuzioni posticipate di 2h)
- **No cache .pyc**: `PYTHONDONTWRITEBYTECODE=1` per garantire reload immediato del codice

### 💬 Telegram Formatting Fixes
- **Rimossi backslash visibili**: disabilitato `escape_markdown_v2()` e `escape_md()` in hunt_generic/hunt_filters
- **Parse mode HTML**: conversione automatica Markdown → HTML (`**bold**` → `<b>bold</b>`)
- **Messaggi puliti**: IP, link e punteggiatura renderizzati correttamente

### 🐛 Bug Fixes
- **NameError datetime**: aggiunto import in `purple_team_art_importer.py`
- **Permessi scheduler**: `chown 1000:1000` su `schedules.json` e `auto_investigate.db`

### 📦 Repository
- **`.gitignore` aggiornato**: esclusi file `.bak`, `MARKER_TEST.txt`, backup DB

---



## 🎯 Panoramica

Nanobot SOC è un sistema XDR (Extended Detection and Response) completo che integra:

- **Suricata IDS** per rilevamento minacce di rete
- **Wazuh** per sicurezza host e compliance
- **Elasticsearch** per storage e ricerca eventi
- **CrowdSec** per remediation automatica
- **AI/LLM** per analisi intelligente e narrativa

---

## 🚀 Caratteristiche Principali

### 🔍 Intelligence & OSINT (12 Fonti Integrate)

| Modulo | Funzionalità | API Key |
|--------|--------------|---------|
| AbuseIPDB | Reputation IP, blacklist | ✅ Richiesta |
| VirusTotal | Analisi file, URL, domini | ✅ Richiesta |
| AlienVault OTX | Threat intelligence collaborativa | ✅ Richiesta |
| IPQualityScore | Risk scoring avanzato | ✅ Richiesta |
| GreyNoise | Rumore di internet, scanner | ✅ Richiesta |
| Pulsedive | Risk scoring, threat intel | ✅ Richiesta |
| URLhaus | Database malware URLs | ✅ Auth-Key |
| CRT.sh | Certificate transparency, subdomain discovery | ❌ Gratuita |
| ThreatFox | IOC database | ✅ Richiesta |
| URLscan | Scansione URL sandbox | ✅ Richiesta |
| MaxMind GeoIP | Geolocalizzazione IP | ❌ Gratuita |
| TOR Check | Rilevamento exit node | ❌ Gratuita |

### 🛡️ Fusion XDR Engine

- **Correlazione multi-sorgente**: Suricata + Wazuh + Sysmon + Falco
- **Risk scoring euristico**: Analisi comportamentale host
- **MITRE ATT&CK mapping**: Automatico su alert
- **Campaign detection**: Identificazione attacchi coordinati
- **Persona profiling**: Classificazione comportamento utenti


### 🛡️ RASP Engine Dashboard ⭐ *v14.10.146*

Dashboard web completa per Runtime Application Self-Protection:

- **Stat cards real-time**: Ban attivi, rimossi, 24h, 7 giorni, automatici, manuali
- **Timeline ban**: Grafico Chart.js con distribuzione 30 giorni
- **MITRE ATT&CK coverage**: Matrix interattivo con tecniche rilevate
- **Mappa geografica**: Leaflet con 66+ IP bloccati, marker utente, linee correlazione animate
- **Top offenders**: Classifica IP recidivi con bar chart
- **Export audit**: Download CSV/JSON con 12 campi completi
- **SSE real-time**: Server-Sent Events per notifiche istantanee
- **SOAR integration**: 3 playbook automatici (container escape, brute force, critical)
- **Detection sources**: Suricata, Falco, Wazuh con status live

**URL**: `http://localhost:8000/rasp_dashboard`

**Comandi Telegram**:
- `/rasp_status` - Stato RASP engine
- `/rasp_block <IP> [durata]` - Ban manuale
- `/rasp_unblock <IP>` - Rimozione ban
- `/rasp_list` - Lista ban attivi
- `/rasp_auto <on|off>` - Toggle auto-block

---

### 🌐 Network Analysis

- **Network Adjacency Map**: Visualizzazione relazioni di rete
- **Flow analysis**: DNS, TLS, HTTP, QUIC tracking
- **SNI extraction**: Certificati TLS e domini
- **Beaconing detection**: Pattern C2 identification
- **Data exfiltration detection**: Anomalie volume dati

### 🤖 AI Integration

- **Copilot SOC**: Assistente operativo rapido
- **Tutor SOC**: Formazione e workflow
- **Incident AI**: 10 modalità di analisi (DFIR, Executive, Root Cause, etc.)
- **Narrative generation**: Story-telling automatico incidenti

### 🎣 Anti-Phishing Engine ⭐ *NUOVO v14.10.144*

Sistema anti-phishing completo con Machine Learning e analisi multi-livello:

**10 Moduli Integrati:**

| Modulo | Funzionalità |
|--------|-------------|
| `anti_phishing.py` | Core detection con scoring rule-based |
| `phishing_enricher.py` | WHOIS, DNS, TLS, ASN enrichment |
| `phishing_ml.py` | ML classifier con GradientBoosting |
| `phishing_screenshot.py` | Screenshot automatico pagine phishing |
| `phishing_report.py` | Generazione PDF report |
| `phishing_monitor.py` | Monitoraggio Telegram real-time |
| `phishing_auto_response.py` | Auto-response e remediation |
| `phishing_trends.py` | Analytics e trend analysis |
| `phishing_ti_correlator.py` | Correlazione con Threat Intelligence |
| `brand_manager.py` | Brand database con 50+ brand monitorati |

**ML Dashboard Features:**
- ✅ Versioning modelli (save/list/activate/delete)
- ✅ Upload/Download modelli
- ✅ Explainability SHAP-like (feature contributions)
- ✅ Confusion Matrix heatmap
- ✅ Feature Importance Chart.js
- ✅ Test Live con input manuale
- ✅ Grafico ML vs Rule-Based comparison
- ✅ Alert ML integrato (confidence > 85%)

**4 Dashboard Web:**
- `/phishing` - Dashboard principale con analisi URL/email
- `/phishing/trends` - Analytics e trend ultimi 30 giorni
- `/phishing/ml` - ML Dashboard con versioning e explainability
- `/phishing/brands` - Brand database con 50+ brand monitorati

### 🎯 Threat Tracking ⭐ *NUOVO v14.10.144*

Modulo completo per tracking threat actors e campagne coordinate:

**15+ Sotto-moduli:**
- `fingerprinter.py` - Behavioral fingerprinting
- `infrastructure.py` - Infrastructure mapping
- `campaign.py` - Campaign detection
- `campaign_tracker.py` - Campaign tracking persistente
- `geo_enricher.py` - GeoIP enrichment
- `reputation_scorer.py` - Reputation scoring
- `actor_classifier.py` - Actor classification
- `actor_timeline.py` - Timeline generation
- `story_generator.py` - Narrative generation
- `report_generator.py` - PDF report generation
- `ti_feeds.py` - 9 Threat Intel feeds integration
- `ti_cache.py` - TI caching layer
- `ti_lookup.py` - TI lookup (IP/domain/JA3/ASN)
- `ti_alerting.py` - TI-based alerting

**3 Dashboard Web:**
- `/auto-investigate/threat-tracking` - Threat actors e sessions
- `/auto-investigate/campaign-intelligence` - Campaigns e infrastructure
- `/auto-investigate/threat-intel-fusion` - TI Fusion con 9 feeds

---

### 🔒 DevSecOps Engine ⭐ *NUOVO v14.10.147*

Engine DevSecOps integrato per scansione continua della sicurezza del codice:

**5 Moduli di Scansione:**
| Modulo | Funzionalità |
|--------|-------------|
| `SAST Scanner` | Analisi statica con PyFlakes + check custom |
| `Secrets Detection` | Rilevamento 10+ tipi di secrets (con whitelist FP) |
| `Dependency Scanner` | CVE database + versione installata |
| `Docker Scanner` | Analisi Dockerfile (USER non-root, secrets) |
| `Code Quality` | Metriche complessità e code smells |

**Features Enterprise:**
- 🎯 **Score 0-100** con formula CATEGORY_CAPS
- 📊 **Dashboard web** `/devsecops` con storico scan
- 🔔 **Pre-commit hooks** che bloccano commit con CRITICAL issues
- 📈 **CI/CD Integration** con security gates
- 🗄️ **Database storico** scan in `devsecops.db`

**Dashboard**: `/devsecops`

---

### 🔐 Zero Trust ZTNA Engine ⭐ *NUOVO v14.10.147*

Implementazione Zero Trust Network Access (ZTNA) con device trust e session verification:

**3 Moduli Core:**
| Modulo | Funzionalità |
|--------|-------------|
| `zero_trust_engine.py` | Core engine con device/session/identity management |
| `ztna_policy.py` | Policy engine con 5 livelli di trust |
| `device_attestation.py` | Attestazione dispositivi con fingerprinting |

**Features:**
- 🔐 **Device Fingerprinting**: hash basato su 12+ parametri hardware
- 📜 **Session Verification**: validazione continua sessioni attive
- 🎛️ **Trust Levels**: UNTRUSTED → LOW → MEDIUM → HIGH → VERIFIED
- 📊 **Identity Management**: correlazione user ↔ device ↔ session
- 🚨 **Policy Violations**: detection automatica e alerting
- 🗄️ **Database**: `zero_trust.db` con 5 tabelle

**Dashboard**: `/zero_trust`

---

### 🏪 SOAR Playbook Marketplace ⭐ *NUOVO v14.10.147*

Marketplace enterprise per condivisione e installazione SOAR playbooks:

**Features:**
- 📦 **6 Playbooks** preinstallati (critical, brute_force, phishing, etc.)
- ⭐ **Reviews & Ratings**: sistema rating 1-5 stelle
- 📥 **Download Manager**: tracking installazioni
- 🔍 **Search & Filter**: per categoria, tag, rating
- 🔒 **Security Audit**: scan automatico playbook prima dell'installazione
- 🏷️ **Tags System**: categorizzazione multipla
- 📊 **Statistics**: downloads, reviews, popularity ranking

**Marketplace Stats:**
- 6 playbook disponibili
- Sistema reviews attivo
- Security audit integrato

**Dashboard**: `/marketplace`

---


## 🤖 Autonomous SOC - Auto-Investigation Engine (v14.10.145)

SOAR autonomo enterprise-grade che indaga automaticamente sugli alert con **7 pipeline di investigazione** integrate.

### 🔬 7 Pipeline di Investigazione

| Pipeline | Target | Descrizione |
|----------|--------|-------------|
| `run <IP>` | IP specifico | Investigazione base (OSINT + Hunting + Incident + Stats + Map) |
| `host <target>` | Hostname/IP | Investigazione host (Persona + UBA + Forensics) |
| `user <username>` | Username Unix | Investigazione utente (UBA + Forensics + Persona) |
| `campaign <target>` | Campagna | Investigazione campagna (Detection + Story + Graph) |
| `baseline <IP>` | IP storico | Analisi deviazioni dalla baseline comportamentale |
| `full <target>` | Multi-target | Investigazione completa orchestrata (SOC autonomo) |
| `schedule` | Programmato | Schedulazioni automatiche (daily/weekly/monthly) |

### 🎯 Trigger Multi-Modalità

**1. Alert-Driven (Severity)**
- Hook automatico su ogni `send_alert()` da Suricata/anomaly
- Trigger su severity HIGH/CRITICAL
- Whitelist filter + cooldown persistente

**2. Behavioral Multi-Metrica** ⭐ *NUOVO v14.10.142*
- Hook su `persona_engine.py` dopo calcolo drift/stability/risk
- Trigger se **UNA qualsiasi** soglia superata:
  - `drift.instability_score >= 80`
  - `risk.risk_score >= 70`
  - `risk.risk_level in [HIGH, CRITICAL]`
  - `stability.psi <= 20` (più basso = più instabile)
  - `stability.stability == HIGHLY_UNSTABLE`
- Cooldown specifico 60 minuti per evitare spam

**3. Pipeline Fallback** ⭐ *NUOVO v14.10.142*
- Se `full` fallisce → fallback automatico a `run` (base)
- Se `host` fallisce → fallback automatico a `ip`
- Messaggio chiaro nel report con dettagli fallback
- Migliora affidabilità: investigazioni non falliscono mai completamente

**4. Schedulazioni Avanzate** ⭐ *NUOVO v14.10.142*
- Supporto `daily`, `weekly`, `monthly` (1° del mese)
- **Auto-discovery IP**: flag `--auto` per investigare tutti gli IP attivi nelle ultime 24h
- Worker thread dedicato con heartbeat (60s check interval)
- Max 20 IP per auto-discovery (configurabile)
- Filtro whitelist automatico
- Notifica Telegram con numero IP trovati

---

## 🎨 Dashboard SOC Analyst Console ⭐ *v14.10.145*

Dashboard web completa che trasforma il sistema da gestionale a vera **SOC Analyst Console** con 5 pagine interattive.

**URL Base**: `http://localhost:8000`

### 📊 5 Dashboard Implementate

#### 1. 🤖 Auto-Investigate Dashboard
**URL**: `/auto-investigate`

Gestione completa del sistema SOAR:
- **KPI Cards**: report totali, per tipo, cooldown attivi, schedulazioni
- **Tabella Schedulazioni**: lista con azioni (cancel, run immediato)
- **Report Recenti**: ultimi 20 con filtri per tipo pipeline
- **Cooldown Attivi**: gestione manuale clear
- **Configurazione**: read-only delle soglie
- **Toggle ON/OFF**: attiva/disattiva auto-investigate
- **Auto-refresh**: ogni 30 secondi

#### 2. 📈 Analytics Dashboard
**URL**: `/auto-investigate/analytics`

Analisi avanzata con 3 tabs:

**Tab Trends**:
- 📈 **Investigazioni per Giorno**: grafico line con picchi e pattern
- 🔧 **Distribuzione Pipeline**: breakdown per tipo nel tempo (run/full/host/user/campaign/baseline)
- 🧬 **Behavioral Trend**: drift/stability/risk per IP specifico o tutti

**Tab System Health** (9 metriche dettagliate):
- ⏱️ Uptime container (ore/minuti)
- 🔄 Scheduler Worker: status, schedulazioni attive, prossima esecuzione, heartbeat
- 🧠 Persona Engine: status, cache size, ultimo update
- 📊 DSR Cache: IP count, ultimo update, disponibilità drift/stability/risk
- 🚨 Alert-Driven: processati, triggerati, ignorati
- 🔍 Auto-Discovery: IP attivi 24h, 7d, totale DB
- ⚙️ Pipeline Engine: attive, fallite, in coda
- ⏱️ Rate Limit: current/max
- ⏸️ Cooldown: attivi

**Tab Settings**:
- Form per modificare soglie runtime (alert-driven, behavioral, auto-discovery)
- Validazione automatica
- Note: modifiche runtime-only, restart necessario per persistenza

#### 3. 🎯 Asset Intelligence Dashboard
**URL**: `/auto-investigate/assets`

Intelligence su tutti gli asset investigati con 3 tabs:

**Tab IP** (🌍):
- Lista tutti gli IP investigati
- Metriche comportamentali: drift, stability, risk
- Badge colorati (high/medium/low)
- Filtro di ricerca real-time
- Modal dettaglio con:
  - Metriche complete
  - Baseline protocolli (event_count, avg_hourly)
  - Lista investigazioni con preview

**Tab Hosts** (🖥️):
- Lista tutti gli host investigati
- Numero investigazioni per host
- Ultima investigazione
- Modal dettaglio con investigazioni correlate

**Tab Users** (👤):
- Lista tutti gli utenti investigati
- Timeline investigazioni
- Modal dettaglio con preview report

#### 4. 🚨 Alert Intelligence Dashboard
**URL**: `/auto-investigate/alerts`

Monitoraggio alert e correlazione con investigazioni (3 tabs):

**Tab Alert Recenti**:
- Tabella con tutti gli alert processati
- Colonne: Timestamp, Severity (badge colorato), Trigger, Target, Investigazione
- Filtri interattivi: severity dropdown + search target
- Modal dettaglio con metadata e preview contenuto

**Tab Alert → Investigation Mapping**:
- Correlazione diretta alert → investigazione
- Outcome investigazione (success/error/unknown)
- Tempo di risposta
- Link diretto al report

**Tab Statistiche**:
- **KPI Cards**: totale alert, critical, high
- **Grafico Doughnut**: distribuzione per severity (Chart.js)
- **Top 10 Targets**: tabella IP/host più alertati

#### 5. 📄 Report Explorer Dashboard
**URL**: `/auto-investigate/reports`

Ricerca avanzata e esplorazione report:

**KPI Stats**:
- Totale report
- Dimensione totale (MB)
- Numero pipeline types

**Ricerca Avanzata** (filtri multipli):
- 🔍 Ricerca full-text nel contenuto
- Tipo pipeline (full/baseline/host/user/campaign)
- Target (IP/host/user)
- Range date (da/a)

**Tabella Risultati**:
- Data/Ora, Pipeline, Target, Severity, Trigger, Dimensione
- Badge colorati per severity e pipeline
- Ordinamento per data decrescente

**Modal Preview**:
- Contenuto completo del report
- Metadata (target, trigger, severity, timestamp)
- Download diretto del file .txt

---

### 🎯 Caratteristiche Dashboard

**Tecnologie**:
- **Backend**: FastAPI + Jinja2 templates
- **Frontend**: HTML5 + CSS3 + JavaScript vanilla
- **Charts**: Chart.js per grafici interattivi
- **Auto-refresh**: ogni 30 secondi per dati real-time

**Design**:
- Dark theme professionale (GitHub-style)
- Responsive design
- Badge colorati per severity/metriche
- Modal per dettagli senza lasciare la pagina
- Filtri interattivi real-time

**Performance**:
- API ottimizzate con caching
- Lazy loading per dati pesanti
- Pagination per grandi dataset
- Compressione gzip responses

### 🛡️ Protezioni e Rate Limiting

- **Cooldown persistente**: 30 minuti per IP (evita re-investigazioni)
- **Behavioral cooldown**: 60 minuti per trigger comportamentali
- **Rate limiting**: max 5 investigazioni/ora
- **Whitelist filter**: categorie `ban` e `soc`
- **Ignore domains**: 11 domini legittimi (microsoft, google, cloudflare, etc.)

### 📊 Report Automatici

- Salvati in `/opt/nanobot/data/investigations/`
- Formato: `<tipo>_<target>_<timestamp>.txt`
- Inviati automaticamente via Telegram
- Accessibili da dashboard web

**Esempio report automatico:**
AUTO-INVESTIGAZIONE
Target: 192.168.1.54
Data: 2026-08-09 05:47:44
Trigger: telegram_alert
Severity: high
OSINTIP -> Cloudflare CDN (basso rischio)
HUNTIP -> Nessun evento
INCIDENT -> Timeline con ATTR_CHANGE
AI SUMMARY -> Rischio basso, comportamento nominale

## 🚀 Performance Optimizations (v14.10.145)

### Pipeline Parallela - 6x Speedup
Investigazione IP completata in **40 secondi** invece di 240:
- OSINT lookups paralleli (AbuseIPDB, VirusTotal, Shodan)
- Elasticsearch queries concorrenti
- Baseline checks simultanei
- JA3 fingerprinting parallelo

**Configurazione:** `MAX_PARALLEL_INVESTIGATIONS=10` in `.env`

### Adaptive Timeout
Timeout dinamici basati sul carico del sistema:
- CPU load > 80% → timeout +30%
- Memory usage > 90% → timeout +50%
- Elasticsearch latency → timeout adattivo

**Configurazione:** `ADAPTIVE_TIMEOUT_ENABLED=true` in `.env`

### Smart Skipping
Cache intelligente per evitare investigazioni duplicate:
- TTL 5 minuti per IP già investigati
- Hash-based caching
- Invalidazione automatica post-remediation

**Configurazione:** `SMART_SKIPPING_TTL=300` in `.env`

**Benefici:**
- 6x speedup investigazioni
- 60% riduzione investigazioni duplicate
- +30-50% affidabilità sotto carico

---

## 📊 CISO Dashboard (v14.10.145)

### SOC Overview - Executive Dashboard
Dashboard executive per management con KPI e trend:

**Accesso:** `http://localhost:8000/soc-overview`

**Features:**
- 6 KPI cards (Totale, Critical, High, Medium, Low, Score Medio)
- Trend chart incidenti giornalieri (ultimi 7 giorni)
- Distribuzione severity (barre CSS con percentuali)
- Top 10 minacce (lista rank con IP, count, max score)
- Remediation status (eseguite/in attesa/fallite)
- Layout moderno CSS puro (no Chart.js overlap issues)

### Actionable Intelligence PDF - Report Operativo
Report PDF 5 pagine per analisti SOC:

**Pagina 1-2: Executive Summary (per CISO)**
- KPI aggregati ultimi 7 giorni
- Raccomandazioni strategiche
- Top 10 minacce con tabella

**Pagina 3-5: Actionable Intelligence (per Analisti SOC)**
Per ogni incidente:
- **Alert Principali** - Timestamp + tipo alert
- **Timeline Sintetica** - Storyline eventi
- **Evidenze Tecniche** - JA3, DNS, processi, connessioni
- **Entry Points** - "Da dove iniziare" (6 punti specifici)
- **Comandi Utili** - `/huntip`, `/incident ai`, `/statsanalyst`, `/map`, `/ja3db`
- **Remediation Suggerita** - Azioni consigliate
- **Azioni Immediate** - Suggestions AI

**Export:** Clicca "Export PDF" nella CISO Dashboard

### Timeline Visual - Incident Console
Visualizzazione interattiva eventi con vis-timeline:
- Eventi colorati per severity (Critical/High/Medium/Low)
- Icone per tipo evento (alert, investigation, remediation)
- Zoom/Pan con mouse wheel e bottoni
- Tooltip dettagliati al hover
- Export PNG per report

**Accesso:** Incident Console → Tab Timeline

---

## 🔐 Security Audit v5.0 ⭐ *NUOVO v14.10.144*

Audit system completo con 12 categorie di analisi per verifica continua dello stato del progetto.

Genera report audit completo con il comando Telegram: `/audith`

**12 Categorie Analizzate:**

| # | Categoria | Descrizione |
|---|-----------|-------------|
| 1 | ❌ CRITICAL CODE | Errori bloccanti (undefined names, crash) |
| 2 | 🔴 SECURITY | Hardcoded secrets, permessi file, endpoints senza auth |
| 3 | ⚠️ CODE WARNINGS | Unused imports, redefinitions |
| 4 | 📝 CODE QUALITY | File troppo grandi, funzioni lunghe |
| 5 | 📦 MODULE ISSUES | Errore sintassi moduli |
| 6 | 💀 DEAD CODE | Moduli non importati |
| 7 | 💾 DATABASE ISSUES | Tabelle vuote, errori schema |
| 8 | 🐳 DOCKER ISSUES | Containers unhealthy |
| 9 | ⚙️ SYSTEMD ISSUES | Services/timers stato |
| 10 | 📄 STATE FILES | JSON corrotti, size eccessivo |
| 11 | ⚡ PERFORMANCE | Log/DB troppo grandi |
| 12 | 🏗️ STRUCTURE | Directory mancanti |

**Risultato v14.10.145:** tutte le 9 categorie critiche a **ZERO** ✅

| Categoria | Count |
|-----------|-------|
| ❌ CRITICAL CODE | 0 ✅ |
| 🔴 SECURITY | 0 ✅ |
| 💾 DATABASE | 0 ✅ |
| ⚙️ SYSTEMD | 0 ✅ |
| 🐳 DOCKER | 0 ✅ |
| 📦 MODULES | 0 ✅ |
| 📄 STATE FILES | 0 ✅ |
| ⚡ PERFORMANCE | 0 ✅ |
| 🏗️ STRUCTURE | 0 ✅ |

**Features Audit:**
- Analisi qualità codice con pyflakes + AST
- Security check (hardcoded secrets, permessi file, auth endpoints)
- Analisi moduli (sintassi, dead code)
- API endpoints (verifica auth check)
- Database (tabelle vuote, errori schema)
- Docker (containers unhealthy)
- Systemd (services/timers con stati validi)
- State files (JSON corrotti, size eccessivo)
- Performance (log/DB troppo grandi)

**Report:** salvato in `/opt/nanobot/audit_system/legacy_report.txt`

---
### 🎛️ Comandi Telegram Auto-Investigate

```bash
# Gestione
/auto_investigate on                           # Attiva investigazioni automatiche
/auto_investigate off                          # Disattiva investigazioni automatiche
/auto_investigate status                       # Mostra stato sistema
/auto_investigate config                       # Mostra configurazione

# Investigazioni manuali
/auto_investigate run <IP>                     # Investigazione base
/auto_investigate run <IP> force               # Forza (ignora cooldown)
/auto_investigate full <target>                # Investigazione completa
/auto_investigate host <hostname|IP>           # Investigazione host
/auto_investigate user <username>              # Investigazione utente
/auto_investigate campaign <target>            # Investigazione campagna
/auto_investigate baseline <IP>                # Analisi deviazioni

# Schedulazioni
/auto_investigate schedule daily HH:MM <target> [pipeline]     # Giornaliera
/auto_investigate schedule weekly HH:MM <target> [pipeline]    # Settimanale
/auto_investigate schedule monthly HH:MM <target> [pipeline]   # Mensile (1° del mese)
/auto_investigate schedule daily HH:MM --auto [pipeline]       # Auto-discovery IP attivi
/auto_investigate schedule list                                # Lista schedulazioni
/auto_investigate schedule cancel <id>                         # Cancella schedulazione
/auto_investigate schedule run <id>                            # Esegui immediatamente
/auto_investigate schedule status                              # Stato scheduler worker

```

🎨 Dashboard Web Auto-Investigate
URL: http://localhost:8000/auto-investigate

    KPI Cards: report totali, per tipo, cooldown, schedulazioni
    Tabella Schedulazioni: lista con azioni (cancel, run)
    Report Recenti: ultimi 20 con filtri per tipo
    Visualizzazione Report: modal con contenuto completo
    Download Report: scarica file .txt
    Gestione Cooldown: clear manuale
    Configurazione: read-only delle soglie
    Toggle ON/OFF: attiva/disattiva auto-investigate
    Auto-refresh: ogni 30 secondi

🧠 Analisi Comportamentale (Persona Engine)

    Drift Detection: rilevamento cambiamenti comportamentali (24h window)
    Stability Analysis: calcolo PSI (Population Stability Index)
    Risk Projection: proiezione rischio con multipli segnali
    Persona Evolution: tracking stato comportamentale nel tempo
    Behavioral Delta: differenza stato precedente vs attuale

🔥 Active Response Engine (ARE)

    Auto-ban: CrowdSec integration
    Process kill: Terminazione processi malevoli
    Host isolation: Quarantena automatica
    Firewall rules: Blocco perimetrale dinamico

📊 Comandi Telegram (308 Totali)
Categorie Principali
Categoria
	
Comandi
	
Descrizione
🔍 Intelligence
	
/intel, /osintip, /analizza
	
OSINT completo su IP/domini
🕒 Timeline
	
/timeline, /timelinew, /story
	
Ricostruzione eventi
🎯 Hunting
	
/hunt, /huntip, /huntdomain
	
Threat hunting avanzato
🛡️ Incident
	
/incident, /incident ai, /incident dfir
	
Investigazione completa
🌐 Network
	
/map, /network_top, /topflows
	
Analisi traffico rete
📈 Statistics
	
/stats, /heatmap, /topip
	
Metriche e trend
🔥 Response
	
/ban, /isolate, /kill
	
Remediation automatica
🧬 Forensics
	
/pcapfull, /host_last, /os_query
	
Analisi forense
🤖 Auto-Investigate
	
/auto_investigate
	
SOAR autonomo
🎣 Anti-Phishing

/checkmail

Analisi phishing URL/email ⭐ NUOVO
🎯 Threat Tracking

/auto_investigate track

Threat tracking actors/campagne ⭐ NUOVO
Comandi Network Fixati (v14.10)

    ✅ /map - Ora vede DNS/TLS/HTTP (non solo alert)
    ✅ /network_top - Flussi reali con ASN/GeoIP
    ✅ /suricatastats - Protocolli corretti (TLS/DNS/HTTP)
    ✅ /incident - Timeline ottimizzata con narrativa analista
    ✅ /timeline - Eventi completi da Suricata

🔐 Sicurezza
Gestione Secrets
Tutte le API key sono centralizzate in config/secrets.env:

    ❌ NO hardcoded secrets nel codice
    ✅ secret_loader.py per caricamento sicuro
    ✅ secrets.env.example come template

📈 Servizi Systemd
Servizio
	
Descrizione
nanobot.service
	
Core XDR Engine
nanobot-soc.service
	
Auto-ban Worker
nanobot-dashboard.service
	
Web Dashboard
nanobot-webhook.service
	
Webhook Listener
nanobot-xdr.service
	
Fusion Engine
📝 Changelog
v14.10.145 (2026-08-18) - Anti-Phishing ML + Threat Tracking + Audit Perfect
✅ Anti-Phishing completo: 10 moduli integrati con ML Dashboard enterprise
✅ ML Dashboard: Versioning, Upload/Download, Explainability SHAP-like, Alert ML
✅ Threat Tracking: 15+ sotto-moduli, 3 dashboard web, 9 TI feeds
✅ Nuove dashboard: /phishing, /phishing/trends, /phishing/ml, /phishing/brands
✅ Nuove dashboard: /auto-investigate/threat-tracking, /campaign-intelligence, /threat-intel-fusion
✅ Comando /checkmail: analisi phishing URL/email
✅ Comando /auto_investigate track: threat tracking (stats, list, actor, ip, infra, sessions)
✅ Audit v5.0: 12 categorie di analisi, 0 issues critiche
✅ Security: auth X-Admin-Token su endpoints sensibili
✅ Whitelist: nuova categoria threat_tracking per IP trusted
✅ Server Location API: rileva posizione server da IP pubblico
✅ Database: rimossa tabella legacy brand_database, popolata baseline

v14.10.144 (2026-08-18) - Threat Tracking Module
✅ 15+ sotto-moduli threat tracking
✅ Campaign Intelligence dashboard
✅ Geo Enricher con GeoIP2
✅ TI Feeds integration (9 feeds)
✅ Reputation Scorer e Actor Classifier
✅ PDF Report generation
✅ Whitelist threat_tracking categoria
v14.10.142 (2026-08-11) - Micro-Migliorie Auto-Investigate
✅ Supporto schedulazioni monthly: daily, weekly, monthly (1° del mese)
✅ Auto-discovery IP: flag --auto per investigare IP attivi (24h window)
✅ Pipeline fallback: full → run se pipeline principale fallisce
✅ Alert-driven multi-metrica: trigger su drift, stability, risk
✅ Watchdog messaggi accurati: verifica reale successo azioni
✅ Dashboard Auto-Investigate: pagina web completa con KPI
✅ Cron baseline fix: script funzionante ora eseguito ogni ora  
v14.10.140 (2026-08-09) - Auto-Investigate Engine
✅ 7 pipeline investigazione: run, host, user, campaign, baseline, full, schedule
✅ Alert-driven: trigger automatico su alert HIGH/CRITICAL
✅ Schedulazioni: daily/weekly con worker thread dedicato
✅ Cooldown persistente: 30 minuti per IP
✅ Rate limiting: max 5 investigazioni/ora  
v14.10.98 (2026-07-22) - Roadmap Completion & Security
✅ Roadmap Steps 3-6: Hunting Dashboard, Auto-Hunting, Campaign Engine, SOAR
✅ Security: ZERO hardcoded secrets, centralizzazione in config/secrets.env
✅ Audit v4.0: 0 bug critici, codice pulito e stabile
Nuove Funzionalità:

    ✅ Integrazione Pulsedive (risk scoring)
    ✅ Integrazione URLhaus (malware URLs)
    ✅ Integrazione CRT.sh (certificate transparency)
    ✅ Fix /map - ora vede DNS/TLS/HTTP
    ✅ Fix /network_top - flussi reali
    ✅ Fix /suricatastats - protocolli corretti
    ✅ Fix /incident - timeline ottimizzata con narrativa
    ✅ Fix /timeline - eventi completi

Sicurezza:

    ✅ Rimossi tutti gli hardcoded secrets
    ✅ Centralizzazione in config/secrets.env
    ✅ secret_loader.py per caricamento sicuro

### v14.10.147 (2026-08-31) - FASE 28-30: DevSecOps + Zero Trust + Marketplace
✅ FASE 28: DevSecOps Engine con scansione SAST, secrets, dependencies, Docker
✅ FASE 29: Zero Trust ZTNA Engine con device attestation e session verification
✅ FASE 30: SOAR Playbook Marketplace con 6 playbook, reviews, security audit
✅ DevSecOps Score: 80/100 (formula migliorata con CATEGORY_CAPS)
✅ Secrets Detection: whitelist 11 filtri per ridurre falsi positivi
✅ Dependencies: CVE fixati (urllib3 2.7.0, requests 2.34.2)
✅ Docker: USER nanobot non-root
✅ Audit Legacy: SECURITY ISSUES 8→0 (Basic Auth globale rilevato)
✅ Audit Legacy: DATABASE ISSUES 8→0 (whitelist tabelle vuote)
✅ 3 nuove dashboard web: `/devsecops`, `/zero_trust`, `/marketplace`
✅ 3 nuovi moduli: devsecops_engine.py, zero_trust_engine.py, marketplace_engine.py

### v14.10.146 (2026-08-21) - RASP Engine Dashboard
✅ Dashboard web completa RASP con MITRE ATT&CK coverage
✅ Mappa geografica Leaflet con 66+ IP bloccati
✅ Export audit CSV/JSON con 12 campi
✅ SSE real-time per notifiche istantanee
✅ SOAR integration con 3 playbook automatici


💻 Requisiti Hardware

CPU: Minimo 4 core (x86_64), Raccomandato AMD Ryzen 7 / Intel i7
RAM: Minimo 8 GB, Raccomandato 16 GB
Disco: Minimo 50 GB SSD, Raccomandato 150 GB SSD
OS: Ubuntu 22.04 / Debian 12, Ubuntu Server 22.04 LTS

⚡ Performance

Metrica              Valore
Import time          2.372s (308 comandi)
Fusion Engine init   0.039s
Profile Engine init  0.224s
Response time        <200ms
Memory usage         2108MB
CPU idle             96.7%
I/O wait             0-0.1%

🏗️ Architettura Sintetica

┌─────────────────────────────────────────────────────────────┐
│                    NANOBOT SOC ENGINE                       │
├─────────────────────────────────────────────────────────────┤
│  📡 Network Intelligence (Suricata 7)                       │
│     ├─ Beaconing Detection (varianza temporale)             │
│     ├─ DGA Detection (entropia Shannon)                     │
│     └─ ASN/CDN-aware filtering                              │
├─────────────────────────────────────────────────────────────┤
│  🔧 Kernel Runtime (Falco + Sysmon/eBPF)                    │ 
│     ├─ Process monitoring                                   │
│     └─ MITRE ATT&CK mapping                                 │
├─────────────────────────────────────────────────────────────┤
│  💾 Host Forensics (Osquery + Atop + Accounting)            │
│     ├─ SQL forensics queries                                │
│     └─ Historical timeline                                  │
├─────────────────────────────────────────────────────────────┤
│  🧠 Oracle Engine v8.0 (Unified Scoring 0-100)              │
│     ├─ DNS Ultra-Intelligence                               │
│     └─ Behavioral analysis + Baseline dinamica              │
├─────────────────────────────────────────────────────────────┤
│  🎯 Cluster & Campaign Engine (Multi-Modal)                 │
│     ├─ Temporal / Wide / Detail clustering                  │
│     └─ Story Mode SOC-grade                                 │
├─────────────────────────────────────────────────────────────┤
│  🤖 Auto-Investigate Engine (v14.10.145) ⭐                │
│     ├─ 7 pipeline (run, host, user, campaign, baseline,     │
│     │   full, schedule)                                     │
│     ├─ Alert-driven (severity + multi-metrica)              │
│     ├─ Pipeline fallback (full → run)                       │
│     ├─ Auto-discovery IP (flag --auto)                      │
│     ├─ Schedulazioni (daily/weekly/monthly)                 │
│     └─ Dashboard web dedicata                               │
├─────────────────────────────────────────────────────────────┤
│  🛡️ Defense & Deception (CrowdSec + Honeyports)             │
│     └─ Active Response Engine (ARE) con conferma umana      │
└─────────────────────────────────────────────────────────────┘

Struttura Moduli Auto-Investigate

modules/auto_investigate/
├── __init__.py                    # Entry point + scheduler worker
├── trigger.py                     # Hook su alert + check_behavioral_trigger
├── schedule.py                    # CRUD schedulazioni (JSON storage)
├── scheduler_worker.py            # Thread dedicato (60s check)
├── alert_config.py                # Soglie trigger multi-metrica
├── auto_discovery.py              # Auto-discovery IP attivi (baseline.db)
├── commands_*.py                  # Comandi Telegram per ogni pipeline
├── dispatcher.py                  # Routing comandi (9 righe)
└── pipelines/
    ├── full_pipeline.py           # Orchestratore con fallback
    ├── ip_pipeline.py             # Pipeline IP base
    ├── host_pipeline.py           # Pipeline host (Persona + UBA)
    ├── user_pipeline.py           # Pipeline user (UBA + Forensics)
    ├── campaign_pipeline.py       # Pipeline campaign (Detection + Story)
    └── baseline_pipeline.py       # Pipeline baseline (deviazioni storiche)

🐳 Deploy via Docker (Consigliato)
Il sistema supporta nativamente la containerizzazione per un deployment rapido, isolato e privo di conflitti di dipendenze.
Prerequisiti

    Docker Engine (v20.10+)
    Docker Compose (v2.0+)

Avvio Rapido

# 1. Clona la repository
git clone https://gitea.powerhouse.ddns.net:444/fabiopow/nanobot.git nanobot
cd nanobot

# 2. Configura le variabili d'ambiente e i secrets
cp config/secrets.env.example config/secrets.env
nano config/secrets.env  # Inserisci le tue API key

# 3. Avvia tutti i servizi in background
docker compose up -d

# 4. Verifica lo stato dei container
docker compose ps

# 5. Visualizza i log in tempo reale
docker compose logs -f nanobot

Gestione Container

    Riavvio: docker compose restart
    Aggiornamento: docker compose pull && docker compose up -d
    Stop completo: docker compose down


🚀 Quick Start
# 1. Clone repository
cd /opt
sudo git clone http://192.168.1.195:3000/fabiopow/nanobot.git nanobot
cd nanobot

# 2. Install dependencies
sudo pip3 install -r requirements.txt

# 3. Configure secrets
sudo cp config/secrets.env.example config/secrets.env
sudo nano config/secrets.env

# 4. Start services
sudo systemctl start nanobot.service
sudo systemctl start nanobot-soc.service
sudo systemctl start nanobot-dashboard.service

# 5. Verify
curl http://localhost:8000/


🧪 Testing
# Test suite completa
pytest tests/

# Test con coverage
pytest --cov=modules tests/

# Test import singolo
python3 -c "import sys; sys.path.insert(0, '/opt/nanobot'); import nanobot; print('OK')"


📚 Documentazione
ARCHITECTURE.md
: architettura dettagliata del sistema
COMMANDS.md
: lista completa 308+ comandi
snapshot_tecnico.md
: snapshot tecnico del sistema

🔧 Troubleshooting
Investigazione non si avvia

    Verifica stato: /auto_investigate status
    Controlla cooldown: sqlite3 data/nanobot_soc.db "SELECT * FROM auto_investigate_cooldowns;"
    Verifica whitelist: /wl_check <IP>
    Controlla rate limit: max 5 investigazioni/ora

Scheduler worker non parte

    Verifica log: docker logs nanobot-bot | grep SchedulerWorker
    Controlla heartbeat: docker logs nanobot-bot | grep "Heartbeat OK"
    Verifica schedulazioni: /auto_investigate schedule list

Baseline non si aggiorna

    Verifica cron job: crontab -l | grep baseline
    Test manuale: python3 /opt/nanobot/cron_baseline.py
    Controlla log: tail -f /opt/nanobot/logs/baseline_cron.log

Auto-discovery non trova IP

    Verifica baseline aggiornata: sqlite3 data/baseline.db "SELECT COUNT(*) FROM ip_stats WHERE last_update > datetime('now', '-24 hours');"
    Controlla soglia: MIN_EVENT_COUNT = 5 in auto_discovery.py
    Test manuale: python3 -c "from modules.auto_investigate.auto_discovery import get_active_ips; print(get_active_ips())"

👤 Autore
Fabio Power

Telegram: @fabiopow

📄 Licenza
MIT License

🚀 Nanobot SOC v14.10.147 - Enterprise XDR con Zero Trust, DevSecOps e SOAR Marketplace



## 🔮 FASE 41: Advanced Analytics/ML (v14.10.150)

**Data:** 2026-09-12  
**Status:** ✅ Completata

### Componenti Implementati

**1. Predictive Threat Intelligence** (`threat_forecaster.py`, 337 righe)
- Exponential Smoothing (ETS) per forecast 24h/7d
- Trend analysis con confidence intervals
- Threat probability score 0-100 per IP

**2. ML Model Registry** (`ml_registry.py`, 392 righe)
- Model versioning JSON
- Drift detection con PSI (Population Stability Index)
- A/B testing framework
- Performance tracking storico

**3. Behavioral Analytics** (`behavioral_analytics.py`, 321 righe)
- Session analysis (gap > 30min = nuova sessione)
- Peer group computation
- Z-score anomaly detection vs peer

**4. Feature Engineering Pipeline** (`feature_pipeline.py`, 399 righe)
- 15+ features automatiche per IP
- SQLite feature store con TTL
- Variance-based feature importance

### API Endpoints (12 totali)

**Forecasting:**
- `GET /api/analytics/forecast` - ETS forecasting
- `GET /api/analytics/threat-probability/{ip}` - Threat score
- `GET /api/analytics/overview` - Overview completo

**ML Registry:**
- `GET /api/ml/models` - Model registry
- `POST /api/ml/models/register` - Registra modello
- `POST /api/ml/drift/check/{model_id}` - PSI check

**Behavioral:**
- `GET /api/analytics/sessions/{ip}` - Session analysis
- `GET /api/analytics/peer-groups` - Peer groups
- `GET /api/analytics/peer-anomaly/{ip}` - Anomaly score

**Features:**
- `GET /api/ml/features/{type}/{id}` - Get features
- `POST /api/ml/features/extract/{ip}` - Extract features
- `GET /api/ml/feature-store/stats` - Store stats

### Integrazioni

- Widget FASE 41 in `ai_overview.html`
- pandas 3.0.5 + statsmodels 0.15.0 installati
- Adattamento a tabella `ti_alerts` esistente

### Risultato

✅ Advanced Analytics completo  
✅ ML Pipeline production-ready  
✅ 100% zero duplicazioni


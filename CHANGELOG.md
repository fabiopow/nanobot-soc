# Changelog

## [14.10.157] - 2026-12-11

### Commits
- b3fb58b chore(art): Auto-update weekly threat report
- 5744f59 fix(deception): Ignore loopback traffic (127.0.0.1/::1) in honeyport listeners
- 329d151 chore(soc): Final stabilization of Bot/Falco/Webhook & Link Fixes
- e3832c9 fix(ti/art): resolve Abuse.ch 410 errors and fix ART report crash
- 90be593 feat(art): enrich weekly report with Suricata 5-tuples network footprint
- 20f52b2 fix(ti): update Abuse.ch API endpoints for MB and ThreatFox (post-Oct 2026 migration)
- 4e722bc feat(soc): comprehensive stability, visibility and noise reduction update
- 817206d feat(soc): enhance stability, visual alerting and reduce noise
- 6860772 fix(soc): stabilize dashboard rendering and refine threat alerting logic
- 08d34a5 fix(ui): replace broken Leaflet.heat CDN with local stable version

## [14.10.155] - 2026-09-24

### Added
- **Auto-Discovery Sicura v1.0**: nuovo modulo `auto_discovery_safe.py` che sostituisce la vecchia auto-discovery (causa loop investigazioni)
  - Trigger doppio: alert Suricata critici (severity ≤ 2) + IP interni nuovi
  - Streaming analysis di `eve.json` senza carico RAM
  - Filtri CDN/DNS/servizi/IPv6 link-local configurabili
  - Cooldown 48h per IP + max 3 investigazioni per run
  - Messaggio Telegram consolidato (anti rate-limit)
- **Config filtri**: `config/auto_discovery_filters.json` (rumore, limiti, subnet protette)
- **Schedulazione**: `sched_auto_safe` giornaliera alle 02:00
- **Dispatch speciale**: `scheduler_worker.py` riconosce `pipeline=auto_safe`

### Changed
- `auto_discovery_safe`: segnalazione IP candidati senza schedulazione automatica (l'utente decide con `/baseline <IP>`)

### Fixed
- Filtrati IPv6 link-local (`fe80::/10`) dai candidati auto-discovery
- `events_in_window` ora riportato correttamente nel report Telegram

---


## [14.10.151] - 2026-09-23

### Fixed
- **Scheduler anti-loop**: `update_next_run` in blocco `finally` per garantire aggiornamento `next_run` anche su eccezione
- **Scheduler guard**: skip schedulazioni eseguite < 60 minuti prima (previene rate-limit Telegram)
- **Auto-discovery loop**: disabilitato `_expand_auto_discovery()` che generava `sched_auto_baseline` con 20 IP esterni
- **Kill switch schedulazioni**: filtro ID contenenti "auto" in `get_due_schedules()`
- **Timezone container**: `TZ=Europe/Rome` in `docker-compose.yml` (fix esecuzioni posticipate di 2 ore)
- **Cache bytecode**: `PYTHONDONTWRITEBYTECODE=1` per reload immediato modifiche
- **Telegram backslash**: disabilitato `escape_markdown_v2()` in `nanobot.py`
- **Telegram escape hunt**: disabilitato `escape_md()` in `hunt_generic.py` e `hunt_filters.py`
- **Telegram parse mode**: conversione automatica Markdown → HTML per rendering pulito
- **NameError datetime**: import aggiunto in `purple_team_art_importer.py`
- **Permessi scheduler**: `chown 1000:1000` su `schedules.json` e `auto_investigate.db`

### Changed
- `send_message()` usa sempre `parse_mode=HTML` con conversione regex Markdown→HTML
- `docker-compose.yml`: aggiunte variabili ambiente `TZ` e `PYTHONDONTWRITEBYTECODE` a tutti i servizi

### Security
- `.gitignore`: esclusi file backup, marker test, dump DB temporanei

---


Tutte le modifiche importanti a Nanobot SOC Engine saranno documentate in questo file.

Il formato è basato su [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
e questo progetto aderisce a [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [14.10.143] - 2026-08-13

### 🚀 Performance Optimizations
- **Pipeline Parallela** - 6x speedup (240s → 40s) investigazione IP
  - OSINT lookups paralleli (AbuseIPDB, VirusTotal, Shodan)
  - Elasticsearch queries concorrenti
  - Baseline checks simultanei
  - JA3 fingerprinting parallelo
- **Adaptive Timeout** - Timeout load-aware (+30-50%)
  - Monitoraggio CPU load
  - Tracking memory usage
  - Adattamento latenza Elasticsearch
- **Smart Skipping** - Cache 5min per evitare duplicati
  - Hash-based caching
  - Invalidazione automatica post-remediation
  - TTL configurabile

### 📊 CISO Dashboard
- **SOC Overview** - Dashboard executive per management
  - 6 KPI cards (Totale, Critical, High, Medium, Low, Score)
  - Trend chart incidenti giornalieri (7 giorni)
  - Distribuzione severity (barre CSS)
  - Top 10 minacce (lista rank)
  - Remediation status (eseguite/in attesa/fallite)
- **Actionable Intelligence PDF** - Report operativo 5 pagine
  - Executive Summary (KPI, raccomandazioni, top threats)
  - Alert Principali (timestamp, tipo alert)
  - Timeline Sintetica (storyline eventi)
  - Evidenze Tecniche (JA3, DNS, processi, connessioni)
  - Entry Points (6 punti investigazione)
  - Comandi Utili (`/huntip`, `/incident ai`, `/statsanalyst`, `/map`, `/ja3db`)
  - Remediation Suggerita e Azioni Immediate

### 🕐 Incident Console
- **Timeline Visual** - vis-timeline interattiva
  - Eventi colorati per severity
  - Icone per tipo evento
  - Zoom/Pan con mouse wheel
  - Tooltip dettagliati
  - Export PNG
- **UI Moderna** - Bottoni con gradienti
  - Refresh (viola), PDF (rosa), Execute (verde), Skip (blu)

### ⚙️ Infrastructure
- **Systemd Services** - 9 servizi + 3 timer
  - 7 servizi persistenti
  - 2 servizi periodici (oneshot)
  - Avvio automatico su boot
- **Docker Compose** - 8 container configurati
  - nanobot-web, nanobot-bot, nanobot-xdr
  - nanobot-worker, nanobot-sniffer, nanobot-ja3-enricher
  - nanobot-cron, nanobot-webhook

### 🔧 Changed
- Migrazione da Docker a systemd per produzione
- Aggiornato PDF generation con fpdf2
- Migliorata gestione errori

### 🐛 Fixed
- Chart.js overlap issues in SOC Overview
- PDF Unicode encoding errors
- Menu sidebar alignment issues

---

## [14.10.142] - 2026-08-11

### Commits
- b8435e5 docs: aggiorna README.md a v14.10.142 con Dashboard SOC Console
- ed53722 docs: aggiorna snapshot_tecnico.md a v14.10.142
- 40ba389 feat: implementa Report Explorer (Fase 10.2c)
- 0d5f412 feat: implementa Alert Intelligence (Fase 10.2b)
- b530648 feat: implementa Asset Intelligence (Fase 10.2a)
- e41651b fix: Alert-Driven con variabile report_content corretta
- 2e8b8b9 fix: Alert-Driven riconosce formato markdown **Trigger**:
- 7ae4d06 fix: Alert-Driven pattern matching flessibile
- 93dd6fb fix: correggi 3 metriche System Health
- 57664e1 feat: espandi System Health con 6 metriche avanzate

## [14.10.140] - 2026-08-10

### Commits
- dc89be8 fix: dashboard auto-investigate adatta a struttura reale tabella cooldowns
- 9468952 feat: implementa Dashboard Auto-Investigate (Fase 9)
- e61199a feat: implementa Alert-Driven Auto-Investigate (Fase 7)
- 8b1e05d ux: arricchisce messaggio status con dettagli
- f43d47e fix: schedulazioni rispettano stato on/off
- 68ebf63 docs: allinea help con comandi schedule (302 totali)
- 7e70322 feat: implementa schedulazione investigazioni automatiche (Fase 6)
- fe941a5 docs: allinea help con comando full (299 comandi totali)
- 614f0d1 feat: implementa /auto_investigate full (Fase 5 - Multi-Target)
- 85a86fb docs: allinea help con comando baseline (298 comandi totali)

## [14.10.139] - 2026-08-09

### Added
- **🤖 Autonomous SOC - Auto-Investigation Engine**: sistema SOAR autonomo che indaga automaticamente sugli alert
  - Pipeline completa: `/osintip` → `/huntip` → `/incident` → `/statsanalyst` → `/map` → `/incident ai`
  - Hook automatico su `telegram_alert.py` per trigger investigazioni
  - Cooldown persistente su SQLite (30 minuti, configurabile)
  - Rate limiting: max 5 investigazioni/ora
  - Severity filter: solo alert HIGH/CRITICAL
  - Comando `/auto_investigate` con azioni: `on`, `off`, `status`, `config`, `run <IP>`, `run <IP> force`
  - Report salvati in `/opt/nanobot/data/investigations/`
  - Nuova sezione "🤖 Autonomous SOC" nell'help (294 comandi totali)

### Security
- Tutti i comandi auto-investigation ereditano le protezioni esistenti (whitelist, blacklist, timeout)
- Cooldown e rate limit prevengono abuso e loop infiniti

### Testing
- Aggiunto `tests/test_auto_investigate.py` per verifica hook automatico

- 4f4a903 feat: retention report 365gg + paginazione archivio (20/pagina)
- 6e46565 docs: update documentation and remove personal references for public release
- 20be6f4 security: definitively remove hardcoded 'Power_000' password
- 5e514a7 security: remove hardcoded credentials from Python modules
- 0331be6 fix: configure automatic Git credentials in nanobot-release script
- e2c7a99 fix: align SOAR dashboard KPI, cleanup test data, and bump version to v14.10.134
- 7f14372 fix: align SOAR dashboard KPI and cleanup all test data
- c5eac71 fix: align SOAR dashboard KPI and cleanup all test data
- fe64f0b fix: align SOAR dashboard KPI and cleanup test data
- 680e2a8 refactor: unified is_internal_ip/is_private_ip into net_utils.py

## [14.10.137] - 2026-08-06

### Commits
- 20be6f4 security: definitively remove hardcoded 'Power_000' password
- 5e514a7 security: remove hardcoded credentials from Python modules
- 0331be6 fix: configure automatic Git credentials in nanobot-release script
- e2c7a99 fix: align SOAR dashboard KPI, cleanup test data, and bump version to v14.10.134
- 7f14372 fix: align SOAR dashboard KPI and cleanup all test data
- c5eac71 fix: align SOAR dashboard KPI and cleanup all test data
- fe64f0b fix: align SOAR dashboard KPI and cleanup test data
- 680e2a8 refactor: unified is_internal_ip/is_private_ip into net_utils.py
- 45c7367 fix: correct sys.path order in ja3_enricher.py to prevent ModuleNotFoundError on direct execution
- b6f57b9 refactor: extracted shared JA3 utility functions to ja3_utils.py

## [14.10.130] - 2026-08-04

### Commits
- 9263b47 Dashboard Threat Hunting: Route mancante aggiunta, template rigenerato, grafici funzionanti
- 70403df chore: rimuovere osint_cache.json dal versionamento
- 56994c8 chore: aggiungere file generati automaticamente a .gitignore
- 4848f5e fix(service_manager): rendere il gestore servizi Docker-aware e case-insensitive
- 3cfb391 fix: added git and safe.directory config for Release Manager
- aaa13c3 fix: docker-aware healthcheck and added git to dockerfile
- 72f5570 feat: completed Docker containerization with pinned dependencies
- 46bd56f fix: updated TemplateResponse syntax for modern Starlette/FastAPI compatibility
- 0378441 fix: esteso cutoff storico UBA a 7 giorni e aggiunta containerizzazione Docker
- 017b2f0 fix: added httpx and pinned elasticsearch<9.0.0 for Docker compatibility

## [14.10.125] - 2026-08-01

### Commits
- 1bb1489 chore: pulizia generale e ottimizzazione false positive
- b17cbd6 chore: added ip-api.com signatures to noise_signatures to suppress legitimate GeoIP lookup false positives
- 1a5b91b chore: aggiunto dominio telemetria amazon a falso positivo nella whitelist DNS
- fe5fa44 feat: implementata paginazione nella pagina JA3 Active Alerts
- 5ab1d40 feat: miglioramenti UI e UX per dashboard SOC
- 7ab407d fix: corretto template report_detail con bottone Chiudi e route raw separata
- 24d1e4f feat: aggiunto tasto Chiudi nei report giornalieri
- a5a1167 fix: cancel_autoban implementation, dashboard/anomaly/health fixes, unban sync DB+JSON
- ff06e8e fix: dashboard errori/anomalie, host info JSON, ja3 parsing, unban sync DB+JSON, listban filter active
- 27d7239 fix: dashboard, health, anomaly, watchdog decimali + campaigns restore

## [14.10.95] - 2026-07-20

### Commits
- dc09033 feat: MITRE ATT&CK Dashboard Dinamica e Interattiva + Fix Reporting Fase 5.5
- f834920 feat: Fase 5.5 completata - Daily Report avanzato con API status e host details
- 9865d26 feat: Fase 5.5 - Reporting e Notifiche Avanzate completate
- 88f53c4 chore: pulizia working tree e finalizzazione fix Persona Dashboard
- 07f5793 🚀 FASE 5.4: Dashboard Playbook Avanzata (Pagina Unificata)
- 5c17a12 🔧 BUGFIX: Rimossa duplicazione blocco Threat Intel in risk_score.py
- d72d8bc 🔧 ENHANCEMENT: secret_loader.py ora legge anche da api_keys.json
- 1c57778 🧪 TEST E2E FASE 5.3 COMPLETATO: Threat Intelligence Integration
- f133221 🔒 SICUREZZA: Implementazione politica backup automatica
- 1786277 🔄 REBUILD: Ricostruzione completa playbook_engine.py (Fase 5.2 + 5.3)

## [14.10.73] - 2026-07-14

### Commits
- d8e0d32 🧹 Cleanup: rimosso alert di debug dalla dashboard JA3 alerts
- 12635fd 🔧 Fix typo: corretto 'contaner' in 'container' (alerts-container) per far renderizzare gli allarmi
- 98d85b0 🔬 Diagnosi infallibile: aggiunto alert() e log dettagliati per tracciare l'esecuzione JS
- 3c56455 💥 Fix nucleare cache: rinominato ja3_alerts.js in ja3_alerts_v3.js + debug console
- e9a69f1 🔧 Fix cache browser: aggiunto cache-buster (?v=2) a ja3_alerts.js
- dc8ce3f 🔧 Fix dashboard JA3: riscrittura completa ja3_alerts.js con variabile mitre correttamente dichiarata
- de267f8 🔧 Fix definitivo: riscrittura completa e pulita di ja3_enricher.py con MITRE mapping corretto
- 8419f5f 🔧 Fix definitivo MITRE Mapping: funzione get_mitre_techniques applicata correttamente al dizionario doc
- 20808bb ✨ MITRE ATT&CK Mapping: integrazione tattica negli alert JA3
- 4d5b0a9 ✨ JA3 Sniffer v2: Parsing TLS completo, reassembly base e filtro GREASE (RFC 8701) per hash matematicamente accurati

## [14.10.71] - 2026-07-14

### Commits
- a1534ae 🔧 Fix critico Elastic URL: rimosso '/_search' dal path base per consentire l'indicizzazione corretta dei documenti
- bfdd0cb 🔧 Fix critico Elastic: usato requests.post invece del client Python per bypassare UnsupportedProductError
- 9230169 🔧 Fix ID Elastic: generato ID univoco ibrido (flow_id o timestamp+IP) per compatibilità Micro-Sniffer
- 1ce60b8 🔧 Fix compatibilità: ja3_enricher ora supporta sia formato Suricata che Micro-Sniffer
- 659d111 ✨ JA3 Micro-Sniffer: cattura TLS indipendente da Suricata
- bc6d8be 🔧 Fix: restart_service si bloccava riavviando il proprio processo (dashboard)
- 838240b 🔧 Fix critico: ServiceManager non istanziata in web/app.py
- a23971e 📚 Auto-update docs v2.0: v14.10.70, 268 commands, 258 anomalies
- b27be29 🔧 Fix critico Service Manager: ripristinata sintassi JS valida per rendering card
- 48d0a88 🔧 Fix Service Manager: card colorate ora usano stato reale servizio (non healthcheck)

## [14.10.70] - 2026-07-14

### Commits
- b27be29 🔧 Fix critico Service Manager: ripristinata sintassi JS valida per rendering card
- 48d0a88 🔧 Fix Service Manager: card colorate ora usano stato reale servizio (non healthcheck)
- 33547bb 📚 Docs: aggiornamento automatico pre-release v14.10.71
- 672c9c5 🔧 Fix Anti-Spam: aggiunto cooldown di 15 minuti per hash JA3 negli alert Telegram
- cb8bbeb 🔧 Fix definitivo JA3: auth Elastic corretta (Base64 header) e alert Telegram disaccoppiato da Elastic
- 2c54898 🔧 Fix Python path: aggiunto sys.path.insert per esecuzione standalone dei worker
- 0cc03db 🔧 Fix JA3 Alert: corretto import modulo telegram_alert e formattazione HTML messaggio
- 7e64ebb 🔧 Fix sintassi app.py: usato splitlines() per lettura sicura log allarmi JA3
- 0591e9c ✨ JA3 Alert Engine: Allarmi attivi Telegram + Dashboard
- eec5468 🔧 Fix: soppresso warning SSL urllib3 nei log del worker JA3

## [14.10.70] - 2026-07-14

### Commits
- 672c9c5 🔧 Fix Anti-Spam: aggiunto cooldown di 15 minuti per hash JA3 negli alert Telegram
- cb8bbeb 🔧 Fix definitivo JA3: auth Elastic corretta (Base64 header) e alert Telegram disaccoppiato da Elastic
- 2c54898 🔧 Fix Python path: aggiunto sys.path.insert per esecuzione standalone dei worker
- 0cc03db 🔧 Fix JA3 Alert: corretto import modulo telegram_alert e formattazione HTML messaggio
- 7e64ebb 🔧 Fix sintassi app.py: usato splitlines() per lettura sicura log allarmi JA3
- 0591e9c ✨ JA3 Alert Engine: Allarmi attivi Telegram + Dashboard
- eec5468 🔧 Fix: soppresso warning SSL urllib3 nei log del worker JA3
- 339f36c ✨ JA3 Elastic Enrichment: Worker dedicato per SIEM
- 8d7c557 ✨ JA3 API Enrichment: risoluzione automatica hash sconosciuti via ja3er.com
- a7e712a ✨ JA3 Threat Intelligence: matching in tempo reale con database minacce

## [14.10.69] - 2026-07-14

### Commits
- efc1e85 🔧 Fix critico: ServiceManager mancante rompeva import di nanobot.py e la pagina commands
- 8a40067 🔧 Fix: request finto ({}) nelle route behavioral_intel
- e3fa6e7 🔧 Fix Service Manager: aggiunta funzione service_restart mancante
- cb08a74 ✨ Service Manager V2: Uptime, Logs, CPU/RAM, Restart Pipeline, Health Badges
- 0829369 🔧 Fix Service Manager: corretto import in app.py
- d3ada30 ✨ Service Manager: gestione e monitoraggio servizi core
- 8a113f3 🔧 Fix healthcheck Elastic: normalizza stato GREEN in OK per compatibilità CSS
- ba83cd1 🔧 Fix healthcheck Wazuh: usa JWT Token (get_wazuh_token) invece di BasicAuth
- 3302bb8 🔧 Fix healthcheck Wazuh: usa secret_loader per credenziali corrette
- cc4ef40 🔧 Fix healthcheck: aggiunta BasicAuth per Wazuh e Elastic

## [14.10.69] - 2026-07-13

### Commits
- ae06e4f 🔧 Fix anomalie: lettura diretta da audit_system/legacy_report.txt
- 622eba5 🔧 Fix regex anomalie: legge da audit_system/legacy_report.txt
- 4048b1c 📚 Documentazione aggiornata v14.10.67
- a472213 🔧 Fix route /api/docs/update: regex aggiornate per formato v2.0
- ec0bb7b ✨ update_docs.py v2.0: performance reali, audit automatico, snapshot tecnico
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale

## [14.10.69] - 2026-07-13

### Commits
- 622eba5 🔧 Fix regex anomalie: legge da audit_system/legacy_report.txt
- 4048b1c 📚 Documentazione aggiornata v14.10.67
- a472213 🔧 Fix route /api/docs/update: regex aggiornate per formato v2.0
- ec0bb7b ✨ update_docs.py v2.0: performance reali, audit automatico, snapshot tecnico
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale
- 8e12e38 🔧 Fix OS: rimosso select=os che causava errore 400 da Wazuh API

## [14.10.69] - 2026-07-13

### Commits
- 622eba5 🔧 Fix regex anomalie: legge da audit_system/legacy_report.txt
- 4048b1c 📚 Documentazione aggiornata v14.10.67
- a472213 🔧 Fix route /api/docs/update: regex aggiornate per formato v2.0
- ec0bb7b ✨ update_docs.py v2.0: performance reali, audit automatico, snapshot tecnico
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale
- 8e12e38 🔧 Fix OS: rimosso select=os che causava errore 400 da Wazuh API

## [14.10.69] - 2026-07-13

### Commits
- 622eba5 🔧 Fix regex anomalie: legge da audit_system/legacy_report.txt
- 4048b1c 📚 Documentazione aggiornata v14.10.67
- a472213 🔧 Fix route /api/docs/update: regex aggiornate per formato v2.0
- ec0bb7b ✨ update_docs.py v2.0: performance reali, audit automatico, snapshot tecnico
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale
- 8e12e38 🔧 Fix OS: rimosso select=os che causava errore 400 da Wazuh API

## [14.10.69] - 2026-07-13

### Commits
- 4048b1c 📚 Documentazione aggiornata v14.10.67
- a472213 🔧 Fix route /api/docs/update: regex aggiornate per formato v2.0
- ec0bb7b ✨ update_docs.py v2.0: performance reali, audit automatico, snapshot tecnico
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale
- 8e12e38 🔧 Fix OS: rimosso select=os che causava errore 400 da Wazuh API
- 5dd2a6e ✨ Host Identity: aggiunto MAC da ARP table + OS da Wazuh API

## [14.10.69] - 2026-07-13

### Commits
- 4048b1c 📚 Documentazione aggiornata v14.10.67
- a472213 🔧 Fix route /api/docs/update: regex aggiornate per formato v2.0
- ec0bb7b ✨ update_docs.py v2.0: performance reali, audit automatico, snapshot tecnico
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale
- 8e12e38 🔧 Fix OS: rimosso select=os che causava errore 400 da Wazuh API
- 5dd2a6e ✨ Host Identity: aggiunto MAC da ARP table + OS da Wazuh API

## [14.10.69] - 2026-07-13

### Commits
- 4048b1c 📚 Documentazione aggiornata v14.10.67
- a472213 🔧 Fix route /api/docs/update: regex aggiornate per formato v2.0
- ec0bb7b ✨ update_docs.py v2.0: performance reali, audit automatico, snapshot tecnico
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale
- 8e12e38 🔧 Fix OS: rimosso select=os che causava errore 400 da Wazuh API
- 5dd2a6e ✨ Host Identity: aggiunto MAC da ARP table + OS da Wazuh API

## [14.10.67] - 2026-07-13

### Commits
- a472213 🔧 Fix route /api/docs/update: regex aggiornate per formato v2.0
- ec0bb7b ✨ update_docs.py v2.0: performance reali, audit automatico, snapshot tecnico
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale
- 8e12e38 🔧 Fix OS: rimosso select=os che causava errore 400 da Wazuh API
- 5dd2a6e ✨ Host Identity: aggiunto MAC da ARP table + OS da Wazuh API
- 452d59e 🔧 Fix: rimosso blocco duplicato che sovrascriveva Host Identity con valori vuoti

## [14.10.67] - 2026-07-13

### Commits
- a472213 🔧 Fix route /api/docs/update: regex aggiornate per formato v2.0
- ec0bb7b ✨ update_docs.py v2.0: performance reali, audit automatico, snapshot tecnico
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale
- 8e12e38 🔧 Fix OS: rimosso select=os che causava errore 400 da Wazuh API
- 5dd2a6e ✨ Host Identity: aggiunto MAC da ARP table + OS da Wazuh API
- 452d59e 🔧 Fix: rimosso blocco duplicato che sovrascriveva Host Identity con valori vuoti

## [14.10.67] - 2026-07-13

### Commits
- ec0bb7b ✨ update_docs.py v2.0: performance reali, audit automatico, snapshot tecnico
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale
- 8e12e38 🔧 Fix OS: rimosso select=os che causava errore 400 da Wazuh API
- 5dd2a6e ✨ Host Identity: aggiunto MAC da ARP table + OS da Wazuh API
- 452d59e 🔧 Fix: rimosso blocco duplicato che sovrascriveva Host Identity con valori vuoti
- f8f2c58 ✨ Host Identity: JavaScript ora carica dati da /api/persona/host_identity

## [14.10.67] - 2026-07-13

### Commits
- ec0bb7b ✨ update_docs.py v2.0: performance reali, audit automatico, snapshot tecnico
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale
- 8e12e38 🔧 Fix OS: rimosso select=os che causava errore 400 da Wazuh API
- 5dd2a6e ✨ Host Identity: aggiunto MAC da ARP table + OS da Wazuh API
- 452d59e 🔧 Fix: rimosso blocco duplicato che sovrascriveva Host Identity con valori vuoti
- f8f2c58 ✨ Host Identity: JavaScript ora carica dati da /api/persona/host_identity

## [14.10.67] - 2026-07-13

### Commits
- ec0bb7b ✨ update_docs.py v2.0: performance reali, audit automatico, snapshot tecnico
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale
- 8e12e38 🔧 Fix OS: rimosso select=os che causava errore 400 da Wazuh API
- 5dd2a6e ✨ Host Identity: aggiunto MAC da ARP table + OS da Wazuh API
- 452d59e 🔧 Fix: rimosso blocco duplicato che sovrascriveva Host Identity con valori vuoti
- f8f2c58 ✨ Host Identity: JavaScript ora carica dati da /api/persona/host_identity

## [14.10.67] - 2026-07-13

### Commits
- ec0bb7b ✨ update_docs.py v2.0: performance reali, audit automatico, snapshot tecnico
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale
- 8e12e38 🔧 Fix OS: rimosso select=os che causava errore 400 da Wazuh API
- 5dd2a6e ✨ Host Identity: aggiunto MAC da ARP table + OS da Wazuh API
- 452d59e 🔧 Fix: rimosso blocco duplicato che sovrascriveva Host Identity con valori vuoti
- f8f2c58 ✨ Host Identity: JavaScript ora carica dati da /api/persona/host_identity

## [14.10.67] - 2026-07-13

### Commits
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale
- 8e12e38 🔧 Fix OS: rimosso select=os che causava errore 400 da Wazuh API
- 5dd2a6e ✨ Host Identity: aggiunto MAC da ARP table + OS da Wazuh API
- 452d59e 🔧 Fix: rimosso blocco duplicato che sovrascriveva Host Identity con valori vuoti
- f8f2c58 ✨ Host Identity: JavaScript ora carica dati da /api/persona/host_identity
- 96f7927 ✨ Host Identity: usa naming_engine per hostname e persona_type

## [14.10.67] - 2026-07-13

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [3.3] - 2026-07-13

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [3.3] - 2026-07-13

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [3.3] - 2026-07-13

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [3.3] - 2026-07-12

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [3.3] - 2026-07-11

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [3.3] - 2026-07-10

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [3.3] - 2026-07-09

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [3.3] - 2026-07-09

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [3.3] - 2026-07-09

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [14.10] - 2026-07-09

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [14.10] - 2026-07-09

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [14.10] - 2026-07-09

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [14.10] - 2026-07-09

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [14.10] - 2026-07-09

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [14.10] - 2026-07-09

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [14.10] - 2026-07-09

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [14.10] - 2026-07-09

### Added
- Aggiornamento automatico documentazione
- Script update_docs.py

### Changed
- Migliorato workflow release

### Fixed
- Fix conteggio comandi

## [14.10.30] - 2026-07-08

### Added
- Release Manager con dashboard web dedicata
- Sistema di notifica Telegram migliorato con parser Python esterno
- Script di automazione release (nanobot-release)
- Documentazione professionale (README, ARCHITECTURE)

### Changed
- Rimossi 245 unused imports (-98%)
- Rimossi 31 redefinitions (-84%)
- Anomalie totali ridotte da 431 a 75 (-83%)
- Codice rimosso: ~600 righe di codice morto
- Aggiornato README.md con sezioni Hardware, Performance, Architettura

### Fixed
- Fix critici in web/app.py per route duplicate
- Fix in modules/hunt/hunt_generic.py per funzioni duplicate
- Fix in modules/soc_notifier.py per loop duplicato
- Fix in modules/threat_hunting.py per import duplicato

## [14.10] - 2026-07-07

### Added
- Integrazione **Pulsedive** (risk scoring)
- Integrazione **URLhaus** (malware URLs)
- Integrazione **CRT.sh** (certificate transparency)
- Fix `/map` - ora vede DNS/TLS/HTTP
- Fix `/network_top` - flussi reali
- Fix `/suricatastats` - protocolli corretti
- Fix `/incident` - timeline ottimizzata con narrativa
- Fix `/timeline` - eventi completi

### Security
- Rimossi tutti gli hardcoded secrets
- Centralizzazione in `config/secrets.env`
- `secret_loader.py` per caricamento sicuro

## [14.9] - 2026-06-25

### Added
- Completamento AI Pentad (5 ruoli specializzati)
- AI Triage (summary) per velocità estrema
- AI Threat Intel (aimitre) con MITRE mapping
- Executive Summary (exec) per management
- Help Fast v14.9 con "Quadrante del Potere"

### Changed
- Prompt engineering specialistico (5 prompt distinti)
- Ottimizzazione token per Gemini 2.0 Flash
- Bugfix resilience nel parsing eventi

## [14.7] - 2026-06-20

### Added
- Incident Engine con AI Dispatcher
- Dualità di analisi: AI Narrative + AI Forensic (DFIR)
- Zero-Crash Resilience per log incompleti
- Nuovi entry-point: `/incident ai`, `/incident dfir`

### Changed
- Refactoring ai_dispatcher.py con wrapper generico
- Sincronizzazione moduli per evitare circular import
- Help system portato a 236 comandi

## [14.5] - 2026-06-15

### Added
- Fallback "Anti-Crash" (Modalità RAW) per Telegram
- Ottimizzazione gestione messaggi lunghi (Chunking)
- Allineamento Oracle Engine con dispatcher

### Fixed
- Risoluzione conflitti di scope (UnboundLocalError)
- Correzione flusso logico oracle_engine
- Stabilizzazione raccolta destinazioni top

## [14.3] - 2026-05-18

### Added
- Threat Attribution Engine (Fase 6)
- Confidence Scoring (0-99%)
- Active Response Engine (ARE) con conferma umana
- Framework di Audit Forense (Fase 10)
- Help system a 224 comandi

### Changed
- Implementato modulo persona_attribution
- Generazione automatica comandi cliccabili
- Logging centralizzato in logs/xdr_audit.log

## [14.1] - 2026-05-10

### Added
- XDR Fusion Engine Hardening
- Performance Monitoring (/xdr_perf)
- Database Sync (/xdr_intel_local)
- Refactoring /xdr_ids_status

### Changed
- Ottimizzazione benchmark real-time
- Riconfigurazione mappatura intelligence
- Miglioramento diagnostica Suricata

## [14.0] - 2026-05-05

### Added
- Incident Engine con AI Pentad
- AI Dispatcher con 5 ruoli specializzati
- Active Response Engine (ARE) con conferma umana
- Framework di audit forense
- Threat Attribution Engine

### Changed
- Help system portato a 238 comandi
- UI ridisegnata con "Quadrante del Potere"
- Prompt engineering specialistico

## [13.0] - 2026-05-01

### Added
- XDR Deep-Flow & Oracle Intelligence
- Behavioral Synchronization
- Live Z-Score Monitoring
- Context-Aware DNS Intelligence

### Changed
- Oracle Engine Refactoring (Zero-Crash)
- Sincronizzazione metriche profile.py e oracle_engine.py
- Introduzione d_ratio normalizzato (0.0-1.0)

## [12.5] - 2026-04-25

### Added
- Fusion Engine & Process Correlation
- PID-to-Socket Correlation
- TLS SNI Fusion
- Self-Traffic Filtering

### Changed
- Hardening & Resilient Profiling v3.1
- Dynamic DNS Intelligence
- Unified Alerting Engine

## [12.0] - 2026-04-10

### Added
- Falco Kernel Runtime Security
- Live Network Hunting con Suricata v7
- Tactical Help v6.0
- Enterprise Help a 202 comandi

### Changed
- Protocol-Aware Profiling
- Network Top Ultra con ranking dinamico
- Correlation Brain migliorato

## [11.0] - 2026-03-20

### Added
- Osquery integration
- Sentinel Engine (Autonomous XDR)
- Forensics SQL-Engine
- Dual-layer detection

### Changed
- Dispatcher v11.0
- Help system a 184 comandi
- Zero-footprint strategy

## [10.0] - 2026-03-05

### Added
- Sysmon XDR con eBPF
- Kernel telemetry
- MITRE ATT&CK mapping
- Risk scoring & correlation

### Changed
- Hardening del motore IDS
- Thresholding strategico
- Zero-crash resilience

## [9.5] - 2026-02-20

### Added
- Behavioral & Multi-Host Aware
- Protocol-aware profiling
- Shared C2 discovery
- Multi-host cluster analysis

### Changed
- Narrative fallback system
- Dispatcher transparency
- Asset-data integration

## [8.0] - 2026-02-05

### Added
- SOC Brain Narrative Engine
- Contextual intelligence
- Risk multiplier system
- Asset self-recognition

### Changed
- Zero-crash architecture
- Noise cancellation
- LAN map reconstruction

## [7.0] - 2026-01-20

### Added
- Oracle Engine v8.0
- DNS Intelligence Ultra
- Visualizzazione forense
- MITRE ATT&CK mapping

### Changed
- Hardening motore IDS
- Calibrazione baseline
- Unified risk scoring

## [6.0] - 2026-01-05

### Added
- Centralizzazione Asset Intelligence
- Disaccoppiamento identità/servizio
- Noise suppression engine
- Sincronizzazione XDR

### Changed
- ASSET_MAP centralizzata
- Dynamic asset recognition
- Behavioral scoring

## [5.0] - 2025-12-15

### Added
- Cluster Engine multi-modale
- Temporal & Wide clustering
- Threat Persona
- Story Mode

### Changed
- Narrative SOC-grade
- MITRE mapping resiliente
- Multi-modal analysis

## [4.0] - 2025-12-01

### Added
- DNS Intelligence v4.0
- Baseline dinamica
- TLD histogram
- Sorgente unificata

### Changed
- Keyword-based whitelisting
- Technical noise suppression
- Safe-learning algorithm

## [3.0] - 2025-11-15

### Added
- Hardening & Protocol-Aware
- Zero-crash engine
- Deception engine
- ASN grouping

### Changed
- Executive summary v3
- Tactical help v5.2
- Oracle command integration

## [2.0] - 2025-11-01

### Added
- Behavioral runtime fusion
- Unified scoring
- DNS ultra-intelligence
- Resilienza anti-NoneType

### Changed
- Deduplicazione logica
- Context-aware DNS
- Resilient profiling

## [1.0.0] - 2025-10-15

### Added
- Initial release
- Basic SOC functionality
- Telegram bot integration
- Suricata integration

---

## Legenda

- **Added**: Nuove funzionalità
- **Changed**: Modifiche a funzionalità esistenti
- **Deprecated**: Funzionalità che saranno rimosse
- **Removed**: Funzionalità rimosse
- **Fixed**: Correzioni di bug
- **Security**: Vulnerabilità risolte

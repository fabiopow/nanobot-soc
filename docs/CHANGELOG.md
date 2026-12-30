# 📝 Changelog - Nanobot SOC

Storico delle release archiviato da `README.md`.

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

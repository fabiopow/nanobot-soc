# 🏗️ Architettura di Sistema - Nanobot SOC v14.10.137

Questo documento descrive l'architettura tecnica, i flussi di dati e i componenti fondamentali del sistema Nanobot SOC Enterprise.

## 🎯 Panoramica di Alto Livello

Nanobot SOC è progettato come un'architettura a microservizi loosely coupled, orchestrata da Systemd. Il sistema segue un flusso di dati a 5 stadi: **Ingestion → Fusion → Intelligence → Decision → Remediation**.

```text 
┌─────────────────────────────────────────────────────────────────────────────┐ 
│ NANOBOT SOC ENTERPRISE │ 
├─────────────────────────────────────────────────────────────────────────────┤ 
│ 1. 📡 DATA INGESTION (Real-time & Batch) │ │ ├─ Suricata 7.x 
(eve.json, flows, TLS/DNS/HTTP) │ │ ├─ Wazuh Manager (Alerts, FIM, 
Syscheck) │ │ ├─ Kernel Telemetry (Sysmon / Falco eBPF) │ │ └─ External 
Webhooks (Threat Intel Feeds, OSINT APIs) │ 
├─────────────────────────────────────────────────────────────────────────────┤ 
│ 2. 🧠 FUSION XDR ENGINE (Correlazione & Context) │ │ ├─ Multi-source 
correlation (Network ↔ Host ↔ Identity) │ │ ├─ Dynamic Risk Scoring 
(0-100) con baseline euristica │ │ ├─ MITRE ATT&CK Auto-Mapping │ │ └─ 
Campaign & Cluster Detection Engine │ 
├─────────────────────────────────────────────────────────────────────────────┤ 
│ 3. 🔍 INTELLIGENCE & HUNTING (Deep Analysis) │ │ ├─ JA3 Micro-Sniffer 
(Live) + Enricher (Storico con I/O sicuro) │ │ ├─ Persona Intelligence 
Suite (UBA, PSI v2, Behavioral Shift) │ │ ├─ PCAP Forensics Engine (DNS, 
HTTP, TLS, Graph extraction) │ │ └─ OSINT Orchestrator (12+ fonti: VT, 
AbuseIPDB, GreyNoise, ecc.)  │ 
├─────────────────────────────────────────────────────────────────────────────┤ 
│ 4. 🤖 AI & SOAR LAYER (Decision Support & Automation) │ │ ├─ Octagon 
AI (DFIR, Executive, Root Cause, Predictive) │ │ ├─ SOAR Playbooks 
(Escalation, Quarantine, Isolation) │ │ └─ Human-in-the-Loop Approval 
(`/confirm` token) │ 
├─────────────────────────────────────────────────────────────────────────────┤ 
│ 5. 🛡️ ACTIVE RESPONSE & ENFORCEMENT (Remediation) │ │ ├─ CrowdSec 
Integration (Dynamic Bouncer decisions) │ │ ├─ Local Firewall Rules 
(iptables/nftables) │ │ ├─ Process Termination (`/kill`) & Host 
Isolation (`/isolate`) │ │ └─ Deception Engine (Honeyports, Fake 
DNS/HTTP) │ 
└─────────────────────────────────────────────────────────────────────────────┘
🔐 Sicurezza e Gestione dei Secrets
Il sistema aderisce al principio Zero Hardcoded Secrets:

    Tutte le API key, i token e le credenziali sono centralizzati in config/secrets.env.
    Il caricamento avviene esclusivamente tramite il modulo secret_loader.py, che valida la presenza e il formato dei dati prima dell'inizializzazione.
    I file .env, i database (*.db), i log e le chiavi private sono rigorosamente esclusi dal versionamento Git tramite .gitignore.

⚙️ Servizi Systemd (Daemon Architecture)
Tutti i servizi a lunga esecuzione sono configurati con Type=simple per garantire che systemd li gestisca come demoni persistenti, prevenendo kill accidentali da parte del watchdog (fix critico applicato in v14.10.130).
Servizio
	
Ruolo
	
Note Architetturali
nanobot.service:
Core Engine & Telegram Dispatcher	
Gestisce il polling dei comandi e il routing.

nanobot-xdr.service	
Fusion Engine	
Correlazione in-memory e calcolo risk score.

nanobot-soc.service	
ARE & Auto-ban Worker	
Esegue le azioni di remediation (CrowdSec/FW).

nanobot-dashboard.service	
Web UI (FastAPI)
Interfaccia Threat Hunting e grafici Chart.js.

nanobot-webhook.service	
External Listener	
Riceve alert da Wazuh/Suricata via HTTP.

nanobot-ja3-sniffer.service	
Live TLS Fingerprinting
Ascolto passivo in tempo reale (basso overhead).

nanobot-ja3-enricher.service	
Historical JA3 Enrichment	
Architettura I/O Sicura: Usa tail + filtro Python con timeout=15s invece di grep su file attivi, prevenendo blocchi del disco.

🔄 Flusso di un Alert (Esempio: C2 Beaconing)

1 Rilevamento: Suricata genera un alert ET INFO Possible C2 Beaconing.
2 Ingestion: nanobot-webhook.service o il watcher di eve.json cattura l'evento.
3 Fusion: L'XDR Engine correla l'IP di destinazione con il database JA3 locale e la cronologia UBA dell'host sorgente.
4 Intelligence: Il modulo OSINT arricchisce l'IP con dati di reputazione (AbuseIPDB, GreyNoise).
5 Decisione: Il Risk Score supera la soglia. L'AI Octagon genera una narrativa DFIR.
6 Remediation: Il sistema propone un ban via /totalban o SOAR. L'operatore conferma con /yesban → /confirm.
7 Enforcement: CrowdSec riceve la decisione e aggiorna le regole del firewall in <100ms.

Documento mantenuto in sincronia con il repository principale. Ultimo aggiornamento: 2026-08-04.

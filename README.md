# 🤖 Nanobot SOC - XDR Engine v14.10.138

**Sistema di difesa attivo enterprise-grade con integrazione OSINT multipla**

## 🎯 Panoramica

Nanobot SOC è un sistema XDR (Extended Detection and Response) completo che integra:
- **Suricata IDS** per rilevamento minacce di rete
- **Wazuh** per sicurezza host e compliance
- **Elasticsearch** per storage e ricerca eventi
- **CrowdSec** per remediation automatica
- **AI/LLM** per analisi intelligente e narrativa

## 🚀 Caratteristiche Principali

### 🔍 Intelligence & OSINT (12 Fonti Integrate)

| Modulo | Funzionalità | API Key |
|--------|--------------|---------|
| **AbuseIPDB** | Reputation IP, blacklist | ✅ Richiesta |
| **VirusTotal** | Analisi file, URL, domini | ✅ Richiesta |
| **AlienVault OTX** | Threat intelligence collaborativa | ✅ Richiesta |
| **IPQualityScore** | Risk scoring avanzato | ✅ Richiesta |
| **GreyNoise** | Rumore di internet, scanner | ✅ Richiesta |
| **Pulsedive** | Risk scoring, threat intel | ✅ Richiesta |
| **URLhaus** | Database malware URLs | ✅ Auth-Key |
| **CRT.sh** | Certificate transparency, subdomain discovery | ❌ Gratuita |
| **ThreatFox** | IOC database | ✅ Richiesta |
| **URLscan** | Scansione URL sandbox | ✅ Richiesta |
| **MaxMind GeoIP** | Geolocalizzazione IP | ❌ Gratuita |
| **TOR Check** | Rilevamento exit node | ❌ Gratuita |

### 🛡️ Fusion XDR Engine

- **Correlazione multi-sorgente**: Suricata + Wazuh + Sysmon + Falco
- **Risk scoring euristico**: Analisi comportamentale host
- **MITRE ATT&CK mapping**: Automatico su alert
- **Campaign detection**: Identificazione attacchi coordinati
- **Persona profiling**: Classificazione comportamento utenti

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


### 🤖 Autonomous SOC - Auto-Investigation Engine (v14.10.139)

**SOAR autonomo** che indaga automaticamente sugli alert con severity HIGH/CRITICAL:

- **Pipeline completa**: OSINT → Hunting → Incident → Stats → Map → AI Summary
- **Hook automatico**: trigger su ogni send_alert() da Suricata/anomaly
- **Cooldown persistente**: 30 minuti per IP (evita re-investigazioni)
- **Rate limiting**: max 5 investigazioni/ora
- **Report salvati**: /opt/nanobot/data/investigations/
- **Comando Telegram**: /auto_investigate (on/off/status/config/run)

**Esempio report automatico:**

    AUTO-INVESTIGAZIONE
    Target: 1.2.3.4
    Data: 2026-08-09 05:47:44
    Trigger: telegram_alert
    Severity: high

    OSINTIP -> Cloudflare CDN (basso rischio)
    HUNTIP -> Nessun evento
    INCIDENT -> Timeline con ATTR_CHANGE
    AI SUMMARY -> Rischio basso, comportamento nominale

### 🔥 Active Response Engine (ARE)

- **Auto-ban**: CrowdSec integration
- **Process kill**: Terminazione processi malevoli
- **Host isolation**: Quarantena automatica
- **Firewall rules**: Blocco perimetrale dinamico

## 📊 Comandi Telegram (288 Totali)

### Categorie Principali

| Categoria | Comandi | Descrizione |
|-----------|---------|-------------|
| **🔍 Intelligence** | `/intel`, `/osintip`, `/analizza` | OSINT completo su IP/domini |
| **🕒 Timeline** | `/timeline`, `/timelinew`, `/story` | Ricostruzione eventi |
| **🎯 Hunting** | `/hunt`, `/huntip`, `/huntdomain` | Threat hunting avanzato |
| **🛡️ Incident** | `/incident`, `/incident ai`, `/incident dfir` | Investigazione completa |
| **🌐 Network** | `/map`, `/network_top`, `/topflows` | Analisi traffico rete |
| **📈 Statistics** | `/stats`, `/heatmap`, `/topip` | Metriche e trend |
| **🔥 Response** | `/ban`, `/isolate`, `/kill` | Remediation automatica |
| **🧬 Forensics** | `/pcapfull`, `/host_last`, `/os_query` | Analisi forense |

### Comandi Network Fixati (v14.10)

- ✅ `/map` - Ora vede DNS/TLS/HTTP (non solo alert)
- ✅ `/network_top` - Flussi reali con ASN/GeoIP
- ✅ `/suricatastats` - Protocolli corretti (TLS/DNS/HTTP)
- ✅ `/incident` - Timeline ottimizzata con narrativa analista
- ✅ `/timeline` - Eventi completi da Suricata

## 🔐 Sicurezza

### Gestione Secrets

Tutte le API key sono centralizzate in `config/secrets.env`:
- ❌ **NO hardcoded secrets** nel codice
- ✅ **secret_loader.py** per caricamento sicuro
- ✅ **secrets.env.example** come template

## 📈 Servizi Systemd

| Servizio | Descrizione |
|----------|-------------|
| `nanobot.service` | Core XDR Engine |
| `nanobot-soc.service` | Auto-ban Worker |
| `nanobot-dashboard.service` | Web Dashboard |
| `nanobot-webhook.service` | Webhook Listener |
| `nanobot-xdr.service` | Fusion Engine |

## 📝 Changelog

### v14.10.98 (2026-07-22) - Roadmap Completion & Security
✅ Roadmap Steps 3-6: Hunting Dashboard, Auto-Hunting, Campaign Engine, SOAR
✅ Security: ZERO hardcoded secrets, centralizzazione in config/secrets.env
✅ Audit v4.0: 0 bug critici, codice pulito e stabile

**Nuove Funzionalità:**
- ✅ Integrazione **Pulsedive** (risk scoring)
- ✅ Integrazione **URLhaus** (malware URLs)
- ✅ Integrazione **CRT.sh** (certificate transparency)
- ✅ Fix `/map` - ora vede DNS/TLS/HTTP
- ✅ Fix `/network_top` - flussi reali
- ✅ Fix `/suricatastats` - protocolli corretti
- ✅ Fix `/incident` - timeline ottimizzata con narrativa
- ✅ Fix `/timeline` - eventi completi

**Sicurezza:**
- ✅ Rimossi tutti gli hardcoded secrets
- ✅ Centralizzazione in `config/secrets.env`
- ✅ `secret_loader.py` per caricamento sicuro


## 💻 Requisiti Hardware

| Componente | Minimo | Raccomandato |
|------------|--------|--------------|
| **CPU** | 4 core (x86_64) | AMD Ryzen 7 / Intel i7 |
| **RAM** | 8 GB | 16 GB |
| **Disco** | 50 GB SSD | 150 GB SSD |
| **OS** | Ubuntu 22.04 / Debian 12 | Ubuntu Server 22.04 LTS |
| **Python** | 3.10+ | 3.12+ |

## ⚡ Performance

| Metrica | Valore |
|---------|--------|
| **Import time** | 2.936s (288 comandi) |
| **Fusion Engine init** | 0.039s |
| **Profile Engine init** | 0.224s |
| **Response time** | <200ms |
| **Memory usage** | 2108MB |
| **CPU idle** | 96.7% |
| **I/O wait** | 0-0.1% |

## 🏗️ Architettura Sintetica

    ┌─────────────────────────────────────────────────────────────┐
    │                    NANOBOT SOC ENGINE                        │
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
    │  🛡️ Defense & Deception (CrowdSec + Honeyports)             │
    │     └─ Active Response Engine (ARE) con conferma umana      │
    └─────────────────────────────────────────────────────────────┘

## 🐳 Deploy via Docker (Consigliato)

Il sistema supporta nativamente la containerizzazione per un deployment rapido, isolato e privo di conflitti di dipendenze.

### Prerequisiti
- Docker Engine (v20.10+)
- Docker Compose (v2.0+)

### Avvio Rapido
```bash
# 1. Clona la repository
git clone https://gitea.powerhouse.ddns.net:444/fabiopow/nanobot.git nanobot
cd nanobot

# 2. Configura le variabili d ambiente e i secrets
cp config/secrets.env.example config/secrets.env
nano config/secrets.env  # Inserisci le tue API key

# 3. Avvia tutti i servizi in background
docker compose up -d

# 4. Verifica lo stato dei container
docker compose ps

# 5. Visualizza i log in tempo reale
docker compose logs -f nanobot
```

### Gestione Container
- **Riavvio**: `docker compose restart`
- **Aggiornamento**: `docker compose pull && docker compose up -d`
- **Stop completo**: `docker compose down`

---

## 🚀 Quick Start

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

## 🧪 Testing

    # Test suite completa
    pytest tests/

    # Test con coverage
    pytest --cov=modules tests/

    # Test import singolo
    python3 -c "import sys; sys.path.insert(0, '/opt/nanobot'); import nanobot; print('OK')"

## 👤 Autore

**Fabio Power**  
Telegram: @fabiopow

---

**🚀 Nanobot SOC v14.10.138 - Enterprise XDR con AI**

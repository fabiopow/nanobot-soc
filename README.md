# 🤖 Nanobot SOC - XDR Engine v14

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

### 🔥 Active Response Engine (ARE)

- **Auto-ban**: CrowdSec integration
- **Process kill**: Terminazione processi malevoli
- **Host isolation**: Quarantena automatica
- **Firewall rules**: Blocco perimetrale dinamico

## 📊 Comandi Telegram (247 Totali)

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

### v14.10 (2026-07-07)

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

## 👤 Autore

**Fabio Power**  
Telegram: @fabiopow

---

**🚀 Nanobot SOC v14 - Enterprise XDR con AI**

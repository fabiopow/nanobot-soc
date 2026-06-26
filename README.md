# 🛡️ Nanobot SOC

Sistema XDR/SOC autonomo con analisi AI, threat intelligence e risposta automatica.

## 🏗️ Architettura

- **XDR Engine** - Analisi eventi Suricata, Wazuh e TLS con correlation engine
- **Threat Intelligence** - Integrazione con AbuseIPDB, VirusTotal, OTX, URLScan, ThreatFox
- **AI Dispatcher** - Analisi con modelli LLM via OpenRouter/Gemini
- **Auto-Ban System** - Risposta automatica basata su policy configurabili
- **Deception Engine** - Honey-ports e trappole per rilevamento avanzato
- **Campaign Analysis** - Correlazione attacchi e identificazione threat actor
- **Web Dashboard** - Interfaccia FastAPI con menu help sincronizzato (263 comandi)

## 🔧 Prerequisiti

### Software
- Python 3.12+
- Elasticsearch 8.x (per log e analisi)
- Suricata 7.x (IDS/IPS)
- Wazuh 4.x (SIEM + HIDS) - Manager + Indexer + Dashboard
- Redis (cache e code)
- Apache2/Nginx (reverse proxy opzionale)

### Librerie Python Principali
- **Web Framework**: FastAPI 0.101+, Uvicorn 0.27+
- **Database**: Elasticsearch 7.17+ (client), Redis
- **AI/LLM**: OpenAI, OpenRouter, Gemini (via REST)
- **Network**: Requests 2.31+, HTTPX 0.28+, AIOHTTP 3.13+
- **Security**: Cryptography 41+, PyJWT, Bcrypt
- **Data Analysis**: Pandas, NumPy 1.26+, GeoIP2 5.2+
- **Monitoring**: Psutil 5.9+, Matplotlib
- **Utils**: PyYAML, python-dotenv, Pydantic

Installazione librerie:
```bash
pip3 install fastapi uvicorn elasticsearch requests httpx aiohttp geoip2
pip3 install cryptography bcrypt psutil numpy pandas python-dotenv pyyaml pydantic matplotlib
```

## 🏃 Servizi

Il sistema è composto da 4 servizi systemd:

| Servizio | File | Funzione |
|----------|------|----------|
| `nanobot.service` | `nanobot.py` | Bot Telegram principale - dispatcher comandi, alerting |
| `nanobot-dashboard.service` | `web/app.py` | Dashboard web FastAPI - 263 comandi via menu help |
| `nanobot-xdr.service` | `main_xdr.py` | XDR Engine v14 - fusion engine, correlation |
| `nanobot-soc.service` | `soc_worker.py` | SOC Auto-Ban Worker - elaborazione eventi |

## 📥 Installazione

### Setup Rapido

1. Clona il repository:
```bash
git clone http://192.168.1.195:3000/fabiopow/nanobot.git /opt/nanobot
cd /opt/nanobot
```

2. Copia i template credenziali:
```bash
cp config/secrets.env.example config/secrets.env
cp config/api_keys.json.example config/api_keys.json
cp nanobot_config.yaml.example nanobot_config.yaml
```

3. Inserisci le tue credenziali:
```bash
nano config/secrets.env  # Telegram, Elastic, OpenRouter, Wazuh, API keys
nano config/api_keys.json  # Threat intelligence APIs
nano nanobot_config.yaml  # Path e configurazioni
```

4. Avvia tutti i 4 servizi:
```bash
sudo systemctl start nanobot.service
sudo systemctl start nanobot-dashboard.service
sudo systemctl start nanobot-xdr.service
sudo systemctl start nanobot-soc.service
```

## 🔐 Sicurezza

Tutte le credenziali sono gestite tramite `modules/secret_loader.py` che legge da `config/secrets.env`.
**Nessun segreto è hardcoded nel codice.**

File sensibili esclusi dal repository:
- `config/secrets.env` - Credenziali reali
- `config/api_keys.json` - API keys
- `nanobot_config.yaml` - Configurazione locale
- `*.db`, `*.log`, `__pycache__/`

## 🌐 Dashboard Web

Accessibile su `http://<server>:8000` con:

### Menu Help Sincronizzato
Tutti i **263 comandi** del bot sono automaticamente disponibili nella dashboard tramite:
- Endpoint `/api/commands/list` che chiama `cmd_help()` da nanobot.py
- Parsing automatico delle categorie e comandi
- **Sincronizzazione in tempo reale**: nuovi comandi aggiunti al bot appaiono automaticamente

### Funzionalità Dashboard
- **Query Builder** con filtri avanzati su Elasticsearch
- **Copilot AI** per analisi automatica con modelli LLM
- **Esecuzione comandi** via `/api/commands/execute`
- **Export CSV** risultati query
- **Report giornalieri** automatici
- **Monitoraggio servizi** in tempo reale

## 💬 Comandi Telegram (263 totali)

Il bot è controllato da un dispatcher centrale (`handle_command`) che instrada a handler specializzati:

### 🔍 Threat Hunting & Analysis
- `/hunt <ip>` - Analisi approfondita IP
- `/profile <ip>` - Profilo comportamentale
- `/campaign <id>` - Analisi campagna
- `/timeline <ip>` - Timeline eventi
- `/pcap <session>` - Estrazione PCAP

### 🛡️ Gestione Ban & Sicurezza
- `/ban <ip>` - Ban manuale IP
- `/unban <ip>` - Rimuovi ban
- `/whitelist <ip>` - Aggiungi a whitelist
- `/autoban` - Stato auto-ban system
- `/policy` - Policy di risposta

### 📊 Statistiche & Report
- `/stats` - Statistiche sistema
- `/daily` - Report giornaliero
- `/weekly` - Report settimanale
- `/top` - Top IP/Eventi
- `/health` - Salute servizi

### 🤖 AI & Intelligence
- `/copilot <query>` - Assistente AI
- `/analyze <file>` - Analisi file sospetto
- `/enrich <ip>` - Arricchimento IOC
- `/threat <ip>` - Threat intelligence
- `/osint <domain>` - OSINT gathering

### 🔧 Sistema & Configurazione
- `/status` - Stato servizi
- `/config` - Configurazione
- `/logs` - Visualizza log
- `/restart` - Riavvia servizi
- `/backup` - Backup sistema

### 🎯 Advanced Features
- `/fusion` - Fusion engine status
- `/ja3` - Analisi TLS/JA3
- `/dns` - Analisi DNS tunneling
- `/network` - Mappa rete
- `/deception` - Stato honeypots
- `/osquery <query>` - Query OSQuery
- `/forensics` - Analisi forense

**Nota**: Usa `/help` nella chat con il bot per la lista completa e aggiornata di tutti i 263 comandi disponibili.

## 📦 Deployment & Releases

### Creazione Pacchetto
```bash
/opt/nanobot/scripts/build_package.sh
```

### Upload su Gitea
```bash
/opt/nanobot/scripts/upload_release.sh
```

### Push Manuale con Webhook Auto-Deploy
```bash
nanobot-push  # alias globale
```

Download releases: http://192.168.1.195:3000/fabiopow/nanobot/releases

## 📝 Licenza

Proprietario - FabioPow

---

**Repository**: http://192.168.1.195:3000/fabiopow/nanobot
**Dashboard**: http://192.168.1.155:8000
**Ultimo aggiornamento**: Giugno 2026

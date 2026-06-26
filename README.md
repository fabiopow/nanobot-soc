# 🛡️ Nanobot SOC

Sistema XDR/SOC autonomo con analisi AI, threat intelligence e risposta automatica.

## 🏗️ Architettura

- **XDR Engine** - Analisi eventi Suricata, Wazuh e TLS con correlation engine
- **Threat Intelligence** - Integrazione con AbuseIPDB, VirusTotal, OTX, URLScan, ThreatFox
- **AI Dispatcher** - Analisi con modelli LLM via OpenRouter/Gemini
- **Auto-Ban System** - Risposta automatica basata su policy configurabili
- **Deception Engine** - Honey-ports e trappole per rilevamento avanzato
- **Campaign Analysis** - Correlazione attacchi e identificazione threat actor
- **Web Dashboard** - Interfaccia FastAPI con menu help sincronizzato (247 comandi)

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
| `nanobot-dashboard.service` | `web/app.py` | Dashboard web FastAPI - 247 comandi via menu help |
| `nanobot-xdr.service` | `main_xdr.py` | XDR Engine v14 - fusion engine, correlation |
| `nanobot-soc.service` | `soc_worker.py` | SOC Auto-Ban Worker - elaborazione eventi |

## 📥 Installazione

### 🖥️ Supporto Sistemi Operativi

| OS | Supporto | Note |
|----|----------|------|
| **Ubuntu 22.04/24.04** | ✅ Ufficiale | Testato in produzione |
| **Debian 11/12** | ✅ Ufficiale | Testato in produzione |
| **CentOS/RHEL 8/9** | ✅ Supportato | Usa dnf |
| **Rocky/AlmaLinux** | ✅ Supportato | Usa dnf |
| **Fedora** | ✅ Supportato | Usa dnf |
| **Windows** | ❌ Non supportato | Usa WSL2 o VM Linux |
| **macOS** | ⚠️ Parziale | Solo per sviluppo |

### 📦 Setup Rapido

**1. Clona il repository:**

```bash
git clone http://192.168.1.195:3000/fabiopow/nanobot.git /opt/nanobot
cd /opt/nanobot
```

**2. Installa dipendenze di sistema (scegli il tuo OS):**

**🟦 Ubuntu / Debian:**

```bash
# Aggiorna il sistema
sudo apt update && sudo apt upgrade -y

# Dipendenze base
sudo apt install -y python3 python3-pip python3-venv python3-dev \
                    git curl wget jq net-tools

# Librerie Python disponibili nei repo
sudo apt install -y python3-requests python3-numpy python3-pandas \
                    python3-matplotlib python3-yaml python3-cryptography \
                    python3-bcrypt python3-psutil python3-pydantic \
                    python3-aiohttp python3-dotenv

# Servizi richiesti
sudo apt install -y redis-server

# Suricata IDS
sudo apt install -y suricata

# Wazuh Manager (seguire guida ufficiale https://documentation.wazuh.com)
# curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && chmod 644 /usr/share/keyrings/wazuh.gpg
# echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | tee /etc/apt/sources.list.d/wazuh.list
# apt update && apt install -y wazuh-manager
```

**🟥 CentOS / RHEL / Rocky / AlmaLinux:**

```bash
# Abilita EPEL
sudo dnf install -y epel-release
sudo dnf update -y

# Dipendenze base
sudo dnf install -y python3 python3-pip python3-devel \
                    git curl wget jq net-tools

# Librerie Python (alcune richiedono pip dentro venv)
sudo dnf install -y python3-requests python3-numpy python3-pandas \
                    python3-matplotlib python3-pyyaml python3-cryptography \
                    python3-psutil

# Servizi richiesti
sudo dnf install -y redis

# Suricata IDS
sudo dnf install -y suricata

# Wazuh Manager
# sudo curl -Lo /etc/yum.repos.d/wazuh.repo https://packages.wazuh.com/4.x/yum/wazuh.repo
# sudo dnf install -y wazuh-manager
```

**🟩 Fedora:**

```bash
sudo dnf update -y
sudo dnf install -y python3 python3-pip python3-devel \
                    git curl wget jq redis suricata
```

**3. Crea virtual environment Python (raccomandato):**

```bash
cd /opt/nanobot
python3 -m venv venv
source venv/bin/activate
```

**4. Installa librerie Python mancanti (solo dentro il venv):**

```bash
pip install --upgrade pip
pip install fastapi uvicorn elasticsearch httpx geoip2 openai
```

**5. Copia i template credenziali:**

```bash
cp config/secrets.env.example config/secrets.env
cp config/api_keys.json.example config/api_keys.json
cp nanobot_config.yaml.example nanobot_config.yaml
```

**6. Inserisci le tue credenziali:**

```bash
nano config/secrets.env          # Telegram, Elastic, OpenRouter, Wazuh, API keys
nano config/api_keys.json        # Threat intelligence APIs
nano nanobot_config.yaml         # Path e configurazioni
```

**7. Avvia tutti i 4 servizi:**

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
Tutti i **247 comandi** del bot sono automaticamente disponibili nella dashboard tramite:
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

## 💬 Comandi Telegram (247 totali)

Il bot è controllato da un dispatcher centrale (`handle_command`) che instrada a handler specializzati.

### 🧠 AI Support & Training
- `/copilot <domanda>` - Assistente SOC: supporto operativo rapido
- `/tutor <domanda>` - SOC Instructor: approfondimento didattico

### 📡 Active Recon & Hunter Suite
- `/hunter IP` - Hunter Core: analisi pivot & intelligence
- `/netmap IP` - Mappatura relazioni di rete
- `/dns IP` - Reverse DNS & storico domini correlati
- `/audit IP` - Audit di sicurezza & vulnerabilità note
- `/quickscan` - Scansione rapida anomalie ultime 24h

### 🛡️ Fusion XDR Engine (v14.10)
- `/xdr_summary` - Dashboard riassuntiva stato XDR
- `/xdr_process PID` - Analisi profonda processo
- `/xdr_mem PID` - Deep Memory Forensics
- `/xdr_hunt_mem PATT` - Scansione globale RAM
- `/xdr_hunt PATT` - Threat Hunting cross-layer
- `/xdr_risks` - Top 10 Host con Risk Score
- `/xdr_engine` - Stato motore di correlazione
- `/xdr_perf` - Performance e carico risorse
- `/xdr_diag` - Diagnostica moduli Fusion
- `/xdr_intel_local` - Stato database locale
- `/xdr_ids_status` - Stato Suricata

### 🔥 Active Response Engine (ARE)
- `/kill IP PID` - Terminazione forzata processo
- `/isolate IP` - Quarantena Host
- `/block_ip IP TARGET` - Inibisce connessione specifica
- `/rollback IP` - Ripristino connettività
- `/confirm TOKEN` - Conferma azione ARE pendente
- `/ban IP` - Blocco perimetrale
- `/unban IP` - Sblocco perimetrale

### 🛡️ XDR & Kernel Telemetry
- `/sysmon_last N` - Ultimi N eventi kernel
- `/sysmon_risk` - Eventi ad alto rischio
- `/host_tree` - Lineage processi
- `/os_query SQL` - Query SQL forensics (Osquery)
- `/os_check_shell` - Rileva shell attive
- `/os_listening` - Porte aperte & processi
- `/sentinel_check` - Scansione XDR manuale
- `/sentinel_status` - Stato Sentinel XDR
- `/sentinel_forensics` - Mini-forensics Host
- `/sentinel_correlate IP` - Correlazione Host ↔ Rete

### 🦅 Falco XDR - Kernel Runtime Security
- `/falco_alerts` - Ultimi alert kernel
- `/falco_critical` - Minacce CRITICAL
- `/falco_rules` - Regole attive
- `/falco_stats` - Statistiche violazioni
- `/falco_watch KW` - Ricerca per keyword
- `/falco_correlate` - Correlazione incidenti

### 🌐 Live Network Hunting (Suricata)
- `/network_flows` - Flussi real-time
- `/network_top N` - IP più attivi
- `/network_watch KW` - Watchdog su IP/Porte
- `/network_correlate IP` - Deep Analysis

### 🧪 DNS Intelligence (v4.0)
- `/suspiciousdomains` - Analisi euristica domini
- `/learn_dns` - Addestramento baseline
- `/dns_stats` - Statistiche baseline
- `/dns_show` - Ispezione domini sicuri
- `/dns_resetbaseline` - Reset memoria DNS

### 🚨 Incident Engine
- `/incident IP` - Timeline investigativa
- `/incident story IP` - Ricostruzione narrativa
- `/incident mitre IP` - Mapping MITRE ATT&CK
- `/incident correlate IP` - Analisi peer correlati
- `/incident pivot IP` - Threat Hunting pivot
- `/incident ascii IP` - Timeline grafica
- `/incident full IP` - Dossier finale completo

### 🤖 Incident Engine AI (v14.10)
- `/incident ai IP` - AI Narrative debriefing
- `/incident dfir IP` - AI Forensic report
- `/incident chain IP` - AI Kill-Chain
- `/incident rootcause IP` - AI Root Cause Analysis
- `/incident predict IP` - AI Predictive analysis
- `/incident exec IP` - AI Executive summary
- `/incident summary IP` - AI Triage lampo
- `/incident aimitre IP` - AI MITRE intelligence
- `/incident ai_fullstack IP` - AI Fullstack report
- `/incident autopilot IP` - AI Autopilot decisioni
- `/incident compare IP1 IP2` - AI Compare differenziale

### 🔍 Intelligence & Deep Analysis
- `/narrative IP` - Report CTI profondo (AI)
- `/explain SIG` - Spiegazione signature
- `/analyze SIG` - Analisi tecnica signature
- `/update_intel` - Aggiorna DB Firme ET
- `/intel_update` - Sincronizzazione feed
- `/trust IP` - Inserisce IP in whitelist
- `/untrust IP` - Rimuove IP da whitelist
- `/whitelist` - Lista IP fidati
- `/analizza IP` - Analisi completa (GeoIP, ASN, WHOIS)
- `/osintip IP` - Query OSINT grezza
- `/summary IP` - Analisi CTI & Kill Chain
- `/intel IP` - Report intelligence
- `/intel_extended` - Analisi CTI estesa
- `/suricata` - Ultimi 20 alert IDS
- `/suricataflow IP` - Analisi flussi di rete
- `/suricatastats` - Executive Summary
- `/riskscore IP` - Risk Score SOC-grade
- `/mitre IP` - Analisi MITRE & narrativa
- `/asn IP` - Informazioni ASN
- `/whois TARGET` - WHOIS esteso
- `/ioc VALORE` - Rileva indicatori
- `/check VALORE` - Validazione rapida IOC
- `/ipinfo IP` - Report IPINFO completo
- `/ipstats IP` - Statistiche traffico
- `/advisor IP` - Suggerimenti IA
- `/add_kb SIG DESC` - Aggiungi firma a KB
- `/remove_kb SIG` - Rimuovi firma da KB
- `/list_kb` - Elenco Knowledge Base

### 🛡️ Whitelist & Policy Manager
- `/wl_add <entry> <cat>` - Aggiunge a whitelist
- `/wl_remove <entry> <cat>` - Rimuove da whitelist
- `/wl_list` - Riepilogo whitelist
- `/wl_check <entry>` - Verifica presenza

### 🍯 Deception & Honeyports Engine
- `/honey_status` - Stato motore e porte trappola
- `/honey_stats` - Statistiche hit 24h
- `/honey_add PORTA` - Aggiunge porta trappola
- `/honey_remove PORTA` - Rimuove porta trappola

### 📊 Statistiche & Trend Analysis
- `/daily` - Report giornaliero
- `/stats` - Statistiche generali
- `/statscompact` - View ridotta
- `/statsanalyst` - Dettagli per analista
- `/statsexec` - Executive Stats
- `/top_recidivi` - IP con attacchi ricorrenti
- `/topthreats_hosts` - Top Hosts per alert
- `/topthreats_details` - Dettaglio critico
- `/heatmap` - Distribuzione temporale
- `/heatmapw` - Campaign Heatmap
- `/topip` - IP più attivi
- `/topasn` - ASN più presenti
- `/topcountry` - Paesi più presenti
- `/topsig` - Signature più rilevate
- `/topsigip IP` - Signature per IP
- `/topflows` - Flussi principali
- `/topports` - Porte più utilizzate
- `/topproto` - Protocolli più utilizzati

### 🛡️ Active Response & Enforcement
- `/crowdstatus` - Stato Bouncer & Decisioni
- `/cs_list` - Stato CrowdSec
- `/listban` - Lista IP bannati
- `/report_ban` - Storico e Geo dei Ban
- `/ultimoban` - Ultimo IP bannato
- `/ultimi10ban` - Ultimi 10 ban
- `/banoggi` - Ban eseguiti oggi
- `/banora` - Ban ultima ora
- `/totalban` - Ban di massa
- `/pending_ban` - Ban in coda

### 🕵️ Forensics & Host Audit (v3.2)
- `/host_last N` - Ultimi N comandi
- `/host_incident M` - Analisi finestra temporale
- `/host_search P` - Ricerca nello storico
- `/host_live` - Snapshot processi (ATOP)
- `/host_users` - Attività utenti

### 🏹 Threat Hunting & Profiling
- `/map` - Network Adjacency Map
- `/pivot IP` - Identifica Peer simili
- `/hunt PATTERN` - Ricerca avanzata
- `/huntseverity <1-3>` - Filtro criticità
- `/huntip IP` - Profiling mirato
- `/huntdst IP` - Filtro destinazione
- `/huntsig PATTERN` - Ricerca per signature
- `/huntclass PATTERN` - Ricerca per categoria
- `/huntport PORTA` - Analisi su porta
- `/huntproto PROTO` - Filtro protocollo
- `/huntasn ASN` - Ricerca per ASN
- `/huntdomain DOM` - Ricerca domini
- `/huntcountry CC` - Ricerca per Country
- `/huntja3 HASH` - Impronte TLS
- `/hunttime RANGE` - Filtro temporale
- `/huntcombo QUERY` - Ricerca combinata
- `/huntall PATTERN` - Ricerca globale
- `/huntthreat PATT` - Ricerca IOC
- `/hunt_radar` - Scansione radar-view
- `/huntignore` - Gestione ignore-list
- `/wazuh IP` - Security View & Agente

### 🧬 Persona & L7 Deep Mapping
- `/persona_l7 IP` - Mappatura Processo ↔ Socket
- `/persona_attr IP` - Threat Attribution
- `/persona_status IP` - Stato classificazione
- `/persona_dns IP` - Analisi ratio DNS/Traffic
- `/persona_reset IP` - Reset profili

### 🔬 Forensics & PCAP Analysis
- `/pcaplist` - Elenco PCAP
- `/pcapget ID` - Download PCAP
- `/pcapmini ID` - Report rapido
- `/pcapfull ID` - Forense completa
- `/pcapexport ID` - Export metadati
- `/pcapdns ID` - Query DNS estratte
- `/pcaphttp ID` - Flussi HTTP
- `/pcaptls ID` - Certificati TLS
- `/pcapja3 ID` - Fingerprinting JA3
- `/pcapfiles ID` - File estratti
- `/pcapflows ID` - Statistiche flussi
- `/pcapgraph ID` - Grafo connessioni
- `/pcaphosts ID` - Host identificati
- `/pcapstats ID` - Analisi quantitativa
- `/pcapmitre ID` - Mapping MITRE
- `/pcapcompare ID1 ID2` - Comparazione PCAP
- `/pcapstory ID` - Narrativa pacchetti
- `/pcapgeo ID` - Mappatura geografica
- `/huntsession IP` - Sessioni attive
- `/huntflow IP` - Analisi flussi
- `/hunttrace IP` - Tracciamento percorsi
- `/huntdeep IP` - Ispezione payload
- `/hunttunnel IP` - Rilevamento tunneling
- `/huntcorrelate IP` - Correlazione incrociata
- `/huntstory IP` - Narrativa incidente
- `/huntgraph IP` - Network Map grafica
- `/wiresharkfilter IP` - Filtro Wireshark

### 🕒 Timeline & Story Mode
- `/timeline IP` - Timeline semplice
- `/timelinew IP` - Timeline ASCII avanzata
- `/correlate IP` - SOC Brain (Suricata + Wazuh)
- `/behavior IP` - Analisi comportamentale
- `/profile IP` - Profilo completo
- `/anomalyexp IP` - Spiegazione narrativa AI
- `/story IP` - Report SOC-grade
- `/storyw IP` - Campaign Story Mode
- `/actor IP` - Identificazione Threat Actor

### 🧩 Cluster & Campaigns
- `/cluster IP` - Cluster temporale
- `/campaigns` - Rilevamento campagne
- `/campaigns-adv` - Campagne avanzate
- `/campaignmap` - Heatmap campagne
- `/campaignstory IP` - Story Mode campagne
- `/campaignstory_v2` - Narrativa multimodale
- `/campaigndraw IP` - Graph ASCII
- `/campaigngraph IP` - Graph FULL-SOC v2
- `/campaignheatmap` - Distribuzione target
- `/campaigncompare` - Confronto campagne
- `/campaignmulticomp` - Multi-host compare

### 🧪 Advanced SOC Tools
- `/oracle IP` - Oracolo SOC: analisi predittiva
- `/anomaly` - Trigger manuale anomalie
- `/huntreport` - Final Summary Report

### ⚙️ Sistema & Navigazione
- `/status` - Stato del sistema
- `/status_watchdog` - Stato Supervisore & Uptime
- `/soc_monitor` - Monitoraggio carico
- `/health` - Diagnostica profonda
- `/dashboard` - Riepilogo generale SOC
- `/checkerrors` - Analisi log errori
- `/audith` - Report audit sistema
- `/help` - Menu completo
- `/help_fast` - Menu rapido compresso
- `/mute` - Silenzia notifiche
- `/unmute` - Riattiva notifiche
- `/mute_alert` - Silenzia alert specifico
- `/unmute_alert` - Riattiva alert specifico
- `/debug on|off` - Gestione debug
- `/next` - Pagina successiva
- `/Indietro` - Pagina precedente
- `/annulla` - Interrompe operazione

**Nota**: Usa `/help` nella chat con il bot per la lista completa e aggiornata di tutti i 247 comandi disponibili.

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

# 🛡️ Nanobot SOC

Sistema XDR/SOC autonomo con analisi AI, threat intelligence e risposta automatica.

## Architettura

- **XDR Engine** - Analisi eventi Suricata, Wazuh e TLS con correlation engine
- **Threat Intelligence** - Integrazione con AbuseIPDB, VirusTotal, OTX, URLScan, ThreatFox
- **AI Dispatcher** - Analisi con modelli LLM via OpenRouter/Gemini
- **Auto-Ban System** - Risposta automatica basata su policy configurabili
- **Deception Engine** - Honey-ports e trappole per rilevamento avanzato
- **Campaign Analysis** - Correlazione attacchi e identificazione threat actor
- **Web Dashboard** - Interfaccia FastAPI per monitoraggio e query builder

## Servizi

Il sistema è composto da 4 servizi systemd:

| Servizio | File | Funzione |
|----------|------|----------|
| `nanobot.service` | `nanobot.py` | Bot Telegram principale - comandi SOC, alerting, threat hunting |
| `nanobot-dashboard.service` | `web/app.py` | Dashboard web FastAPI - query builder, copilot AI, statistiche |
| `nanobot-xdr.service` | `main_xdr.py` | XDR Engine v14 - fusion engine, correlation, threat detection |
| `nanobot-soc.service` | `soc_worker.py` | SOC Auto-Ban Worker - elaborazione eventi e ban automatici |

## Installazione

### Prerequisiti
- Python 3.12+
- Elasticsearch 8.x
- Suricata 7.x
- Redis

### Setup

1. Clona il repository
2. Copia i template credenziali:

```bash
cp config/secrets.env.example config/secrets.env
cp config/api_keys.json.example config/api_keys.json
cp nanobot_config.yaml.example nanobot_config.yaml
```

3. Inserisci le tue credenziali nei file copiati
4. Avvia tutti i 4 servizi:

```bash
sudo systemctl start nanobot.service
sudo systemctl start nanobot-dashboard.service
sudo systemctl start nanobot-xdr.service
sudo systemctl start nanobot-soc.service
```

## Sicurezza

Tutte le credenziali sono gestite tramite `modules/secret_loader.py` che legge da `config/secrets.env`. **Nessun segreto è hardcoded nel codice.**

## Dashboard

Accessibile su `http://<server>:8000` con:
- Query Builder con filtri avanzati
- Copilot AI per analisi automatica
- Export CSV risultati
- Report giornalieri automatici

## Comandi Telegram

Il bot risponde a comandi come:
- `/hunt <ip>` - Analisi approfondita IP
- `/profile <ip>` - Profilo comportamentale
- `/daily` - Report giornaliero
- `/ban <ip>` - Ban manuale
- `/stats` - Statistiche sistema

## Licenza

Proprietario - FabioPow

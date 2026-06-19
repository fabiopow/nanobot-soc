# 🛡️ Nanobot SOC

Sistema XDR/SOC autonomo con analisi AI, threat intelligence e risposta automatica.

## Architettura

- XDR Engine - Analisi eventi Suricata, Wazuh e TLS
- Threat Intelligence - AbuseIPDB, VirusTotal, OTX, URLScan, ThreatFox
- AI Dispatcher - Analisi con modelli LLM via OpenRouter
- Auto-Ban System - Risposta automatica basata su policy
- Deception Engine - Honey-ports e trappole
- Web Dashboard - Interfaccia FastAPI per monitoraggio

## Installazione

1. Clona il repository
2. Copia i template credenziali:
   cp config/secrets.env.example config/secrets.env
   cp config/api_keys.json.example config/api_keys.json
   cp nanobot_config.yaml.example nanobot_config.yaml
3. Inserisci le tue credenziali
4. Avvia i servizi:
   sudo systemctl start nanobot.service
   sudo systemctl start nanobot-dashboard.service

## Sicurezza

Tutte le credenziali sono gestite tramite modules/secret_loader.py.
Nessun segreto è hardcoded nel codice.

## Licenza

Proprietario - FabioPow

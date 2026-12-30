# Guida Setup Stack — Nanobot SOC

Prerequisiti esterni (non inclusi nello stack Docker del bot): Suricata IDS (/var/log/suricata/eve.json) e Wazuh (API/Indexer, default nel repo https://192.168.1.52:55000).
Integrazioni native: CrowdSec (sync periodica in nanobot.crontab). Opzionale: Elasticsearch/Indexer (scripts/elastic_health_check.sh, scripts/elastic_fix.sh, scripts/check_suricata.py).

## Flusso log
1. Suricata scrive eve.json; Wazuh/Filebeat centralizza se configurato.
2. docker-compose.yml monta /var/log/suricata:/var/log/suricata:ro e il bot scrive cache/eventi in /var/log/nanobot/events.json.

## Config e segreti
Usa config.json, wazuh_config.json (${WAZUH_PASSWORD}) e nanobot_config.yaml.example. Non lasciare credenziali in chiaro in config/secrets.env.

## Smoke test
test -r /var/log/suricata/eve.json && bash scripts/update_detection_status.sh

## Filebeat filestream (Suricata eve.json)
Su questo host l'inoltro di `eve.json` è gestito da Filebeat (`/etc/filebeat/filebeat.yml`) con input `filestream`:
- `id: suricata-eve` su `/var/log/suricata/eve.json`
- parser `ndjson` (`target: ""`, `add_error_key: true`)
- `fields.event.module: suricata`

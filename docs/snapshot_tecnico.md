# 🛰️ NANOBOT SOC — SNAPSHOT TECNICO v14.10.69
Aggiornato al: 2026-07-14 02:02

## 📊 Performance Reali (Misurate)
| Componente | Valore |
|------------|--------|
| Import Time | 1.037s |
| Comandi Totali | 268 |
| Memory Totale | 2081MB |
| CPU Idle | 98.2% |
| Anomalie Totali | 258 |
| Unused Imports | 124 |
| Redefinitions | 70 |

## 📝 Ultimi Commit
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

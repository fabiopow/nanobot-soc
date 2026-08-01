# 🛰️ NANOBOT SOC — SNAPSHOT TECNICO v14.10.125
Aggiornato al: 2026-08-01 05:21

## 📊 Performance Reali (Misurate)
| Componente | Valore |
|------------|--------|
| Import Time | 1.220s |
| Comandi Totali | 288 |
| Memory Totale | 3248MB |
| CPU Idle | 96.1% |
| Anomalie Totali | 0 |
| Unused Imports | 177 |
| Redefinitions | 82 |

## 📝 Ultimi Commit
- 1bb1489 chore: pulizia generale e ottimizzazione false positive
- b17cbd6 chore: added ip-api.com signatures to noise_signatures to suppress legitimate GeoIP lookup false positives
- 1a5b91b chore: aggiunto dominio telemetria amazon a falso positivo nella whitelist DNS
- fe5fa44 feat: implementata paginazione nella pagina JA3 Active Alerts
- 5ab1d40 feat: miglioramenti UI e UX per dashboard SOC
- 7ab407d fix: corretto template report_detail con bottone Chiudi e route raw separata
- 24d1e4f feat: aggiunto tasto Chiudi nei report giornalieri
- a5a1167 fix: cancel_autoban implementation, dashboard/anomaly/health fixes, unban sync DB+JSON
- ff06e8e fix: dashboard errori/anomalie, host info JSON, ja3 parsing, unban sync DB+JSON, listban filter active
- 27d7239 fix: dashboard, health, anomaly, watchdog decimali + campaigns restore

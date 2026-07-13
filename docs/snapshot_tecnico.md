# 🛰️ NANOBOT SOC — SNAPSHOT TECNICO v14.10.67
Aggiornato al: 2026-07-13 05:40

## 📊 Performance Reali (Misurate)
| Componente | Valore |
|------------|--------|
| Import Time | 0.969s |
| Comandi Totali | 265 |
| Memory Totale | 2108MB |
| CPU Idle | 96.7% |
| Anomalie Totali | 258 |
| Unused Imports | 124 |
| Redefinitions | 70 |

## 📝 Ultimi Commit
- 8eadaa4 🔧 Fix update_docs.py: legge versione da git tag invece di nanobot.py
- 47546b0 📦 v14.10.66: Behavioral Intelligence Dashboard + Host Identity + Cache Wazuh Token
- a9ed00c ⚡ Performance: cache Wazuh token (TTL 5min) - Oracle Engine 3.2s → <1s
- 1a94d78 ✨ Behavioral Intelligence Dashboard completa + Host Identity con MAC/OS
- 29bf77e ✨ Fix MAC: rileva localhost e legge MAC da interfaccia locale
- 8e12e38 🔧 Fix OS: rimosso select=os che causava errore 400 da Wazuh API
- 5dd2a6e ✨ Host Identity: aggiunto MAC da ARP table + OS da Wazuh API
- 452d59e 🔧 Fix: rimosso blocco duplicato che sovrascriveva Host Identity con valori vuoti
- f8f2c58 ✨ Host Identity: JavaScript ora carica dati da /api/persona/host_identity
- 96f7927 ✨ Host Identity: usa naming_engine per hostname e persona_type

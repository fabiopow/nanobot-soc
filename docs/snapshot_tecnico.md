# 🛰️ NANOBOT SOC — SNAPSHOT TECNICO v14.10.71
Aggiornato al: 2026-07-14 05:35

## 📊 Performance Reali (Misurate)
| Componente | Valore |
|------------|--------|
| Import Time | 0.959s |
| Comandi Totali | 268 |
| Memory Totale | 2411MB |
| CPU Idle | 69.2% |
| Anomalie Totali | 258 |
| Unused Imports | 124 |
| Redefinitions | 70 |

## 📝 Ultimi Commit
- a1534ae 🔧 Fix critico Elastic URL: rimosso '/_search' dal path base per consentire l'indicizzazione corretta dei documenti
- bfdd0cb 🔧 Fix critico Elastic: usato requests.post invece del client Python per bypassare UnsupportedProductError
- 9230169 🔧 Fix ID Elastic: generato ID univoco ibrido (flow_id o timestamp+IP) per compatibilità Micro-Sniffer
- 1ce60b8 🔧 Fix compatibilità: ja3_enricher ora supporta sia formato Suricata che Micro-Sniffer
- 659d111 ✨ JA3 Micro-Sniffer: cattura TLS indipendente da Suricata
- bc6d8be 🔧 Fix: restart_service si bloccava riavviando il proprio processo (dashboard)
- 838240b 🔧 Fix critico: ServiceManager non istanziata in web/app.py
- a23971e 📚 Auto-update docs v2.0: v14.10.70, 268 commands, 258 anomalies
- b27be29 🔧 Fix critico Service Manager: ripristinata sintassi JS valida per rendering card
- 48d0a88 🔧 Fix Service Manager: card colorate ora usano stato reale servizio (non healthcheck)

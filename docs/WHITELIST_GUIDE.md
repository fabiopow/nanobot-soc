# 🛡️ Guida Whitelist Nanobot SOC

## Panoramica

Il sistema utilizza **8 categorie di whitelist** gestibili dalla dashboard
principale nella sezione "Whitelist Command Center".

## 📁 File Whitelist

| File | Categoria | Scopo |
|------|-----------|-------|
| data/whitelist.json | ban, infrastructure | IP critici mai bannabili |
| config/domains_whitelist.json | dns | Domini sicuri |
| config/soc_whitelist.json | soc | IP trusted + noise signatures |
| data/ja3_blacklist.json | ja3 | Fingerprint TLS noti |
| config/detection_whitelist.json | detection | IP/subnet/domini detection |
| data/soar_whitelist.json | soar | Whitelist SOAR |

## 🎯 Categorie

1. 🚫 Ban - IP protetti (data/whitelist.json -> ips)
2. 🏗️ Infrastructure - IP critici con metadata (data/whitelist.json -> critical_infrastructure)
3. 🌐 DNS - Domini sicuri (config/domains_whitelist.json -> safe_domains)
4. 🛡️ SOC - IP trusted + noise signatures (config/soc_whitelist.json)
5. 🔐 JA3 - Fingerprint TLS (data/ja3_blacklist.json)
6. 🔍 Detection - IP/subnet/domini (config/detection_whitelist.json)
7. 🎯 Threat Tracking - Whitelist threat (data/threat_tracking.db)
8. ⚡ SOAR - Whitelist SOAR (data/soar_whitelist.json)

## 🔧 API Unificate

    curl http://localhost:8000/api/whitelist/unified | jq .
    curl -X POST http://localhost:8000/api/whitelist/unified/add -d '{"category":"dns","value":"example.com"}'
    curl -X POST http://localhost:8000/api/whitelist/unified/remove -d '{"category":"dns","value":"example.com"}'

## 🧪 Validazione

    python3 tools/validate_whitelists.py

## ⚠️ Note Importanti

### IP Protetti (MAI bannabili)
- 192.168.1.1 - Gateway Router
- 192.168.1.254 - Gateway ISP
- 192.168.1.155 - Nanobot SOC Core
- 192.168.1.54 - Windows Hypervisor

### VM Bannabili (se compromesse)
- 192.168.1.195 - Debian Docker (può fare pivoting)
- 192.168.1.52 - Wazuh SIEM (può fare pivoting)

### Protezione Hypervisor
192.168.1.54 è protetto perché ospita tutte le VM.
Bannarlo = perdita controllo del SOC stesso.

## 📖 Moduli Python

    from modules.whitelist_manager import get_all_whitelists
    wl = get_all_whitelists()
    
    from modules.ban_manager import is_whitelisted
    if is_whitelisted(ip):
        return  # Non bannare

## 🐛 Troubleshooting

    # Verifica file
    ls -la data/whitelist.json config/domains_whitelist.json
    
    # Verifica sintassi JSON
    python3 -m json.tool data/whitelist.json
    
    # IP critico bannato?
    sudo iptables -D INPUT -s 192.168.1.254 -j DROP
    sqlite3 data/nanobot_soc.db "DELETE FROM bans WHERE ip='192.168.1.254';"

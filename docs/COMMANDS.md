# 📘 Nanobot SOC - Reference Comandi Telegram (v14.10.150)

Questo documento elenca tutti i **308 comandi** disponibili nel bot Telegram di Nanobot SOC, organizzati per categoria funzionale.

> 💡 **Tip**: Usa `/help_fast` nel bot per un menu rapido, o chiedi a `/copilot` se non ricordi la sintassi di un comando.

---


## ⚖️ Compliance & Reporting ⭐ *v14.10.149*

Comandi per gestione compliance e report automatici.

### Report Management
| Comando | Descrizione |
| :--- | :--- |
| `/report daily` | Genera report giornaliero (ultime 24h) |
| `/report weekly` | Genera report settimanale (ultimi 7 giorni) |
| `/report monthly` | Genera report mensile (ultimi 30 giorni) |
| `/report schedule <daily\|weekly\|monthly> on` | Attiva schedulazione automatica |
| `/report schedule <daily\|weekly\|monthly> off` | Disattiva schedulazione |
| `/report status` | Mostra stato schedulazioni attive |

### Compliance Management
| Comando | Descrizione |
| :--- | :--- |
| `/compliance status` | Mostra compliance score + controls breakdown |
| `/compliance assess` | Esegui assessment compliance immediato |
| `/compliance violations` | Lista violazioni policy aperte |
| `/compliance evidence collect` | Raccogli evidence pack manuale |
| `/compliance evidence list` | Lista evidence packs disponibili |
| `/compliance export pdf` | Esporta compliance report PDF |
| `/compliance export json` | Esporta compliance data JSON |

### SLA Tracking
| Comando | Descrizione |
| :--- | :--- |
| `/sla status` | Mostra SLA metrics per severity |
| `/sla history <days>` | Storico MTTR ultimi N giorni |
| `/sla breaches` | Lista SLA breaches (target mancato) |

---


## 🔮 Advanced Analytics/ML ⭐ *v14.10.150*

API endpoints FASE 41 per forecasting, ML registry e behavioral analytics.

### Forecasting & Prediction
| Endpoint | Descrizione |
| :--- | :--- |
| `GET /api/analytics/forecast` | ETS forecasting (param: days, hours) |
| `GET /api/analytics/threat-probability/{ip}` | Threat score 0-100 per IP |
| `GET /api/analytics/overview` | Overview completo analytics |

### ML Model Management
| Endpoint | Descrizione |
| :--- | :--- |
| `GET /api/ml/models` | Lista modelli ML registrati |
| `POST /api/ml/models/register` | Registra nuovo modello |
| `POST /api/ml/drift/check/{model_id}` | Drift detection (PSI) |

### Behavioral Analytics
| Endpoint | Descrizione |
| :--- | :--- |
| `GET /api/analytics/sessions/{ip}` | Session analysis |
| `GET /api/analytics/peer-groups` | Peer group computation |
| `GET /api/analytics/peer-anomaly/{ip}` | Z-score anomaly vs peer |

### Feature Store
| Endpoint | Descrizione |
| :--- | :--- |
| `GET /api/ml/features/{type}/{id}` | Get features |
| `POST /api/ml/features/extract/{ip}` | Extract features |
| `GET /api/ml/feature-store/stats` | Store statistics |

## 🤖 Autonomous SOC - Auto-Investigate ⭐ *v14.10.149*

SOAR autonomo enterprise-grade con **8 pipeline di investigazione** integrate.

### Gestione Sistema
| Comando | Descrizione |
| :--- | :--- |
| `/auto_investigate on` | Attiva investigazioni automatiche su alert critici |
| `/auto_investigate off` | Disattiva investigazioni automatiche |
| `/auto_investigate status` | Mostra stato sistema (ON/OFF + dettagli) |
| `/auto_investigate config` | Mostra configurazione soglie e parametri |

### Investigazioni Manuali
| Comando | Descrizione |
| :--- | :--- |
| `/auto_investigate run <IP>` | Investigazione base (OSINT + Hunting + Incident + Stats + Map) |
| `/auto_investigate run <IP> force` | Forza investigazione (ignora cooldown 30 min) |
| `/auto_investigate full <target>` | Investigazione completa orchestrata (multi-pipeline) |
| `/auto_investigate host <hostname\|IP>` | Investigazione host (Persona + UBA + Forensics) |
| `/auto_investigate user <username>` | Investigazione utente (UBA + Forensics + Persona) |
| `/auto_investigate campaign <target>` | Investigazione campagna (Detection + Story + Graph) |
| `/auto_investigate baseline <IP>` | Analisi deviazioni dalla baseline comportamentale |

### Schedulazioni Automatiche
| Comando | Descrizione |
| :--- | :--- |
| `/auto_investigate schedule daily HH:MM <target> [pipeline]` | Schedulazione giornaliera |
| `/auto_investigate schedule weekly HH:MM <target> [pipeline]` | Schedulazione settimanale |
| `/auto_investigate schedule monthly HH:MM <target> [pipeline]` | Schedulazione mensile (1° del mese) |
| `/auto_investigate schedule daily HH:MM --auto [pipeline]` | Auto-discovery IP attivi (ultime 24h, max 20) |
| `/auto_investigate schedule list` | Lista tutte le schedulazioni attive |
| `/auto_investigate schedule cancel <id>` | Cancella schedulazione per ID |
| `/auto_investigate schedule run <id>` | Esegui schedulazione immediatamente |
| `/auto_investigate schedule status` | Stato scheduler worker (heartbeat, next check) |

**Pipeline disponibili**: `run`, `full`, `host`, `user`, `campaign`, `baseline`, `track`

**Trigger automatici**:
- **Alert-Driven**: severity HIGH/CRITICAL da Suricata/anomaly
- **Behavioral Multi-Metrica**: drift ≥80, risk ≥70, PSI ≤20, stability HIGHLY_UNSTABLE
- **Pipeline Fallback**: full → run se pipeline principale fallisce
- **Auto-Discovery**: flag `--auto` per investigare tutti gli IP attivi

**Protezioni**:
- Cooldown persistente: 30 minuti per IP
- Behavioral cooldown: 60 minuti per trigger comportamentali
- Rate limiting: max 5 investigazioni/ora
- Whitelist filter: categorie `ban` e `soc`

**Report**: salvati in `/opt/nanobot/data/investigations/` e inviati via Telegram

### Threat Tracking ⭐ *NUOVO v14.10.144*
| Comando | Descrizione |
| :--- | :--- |
| `/auto_investigate track stats` | Statistiche threat tracking (actors, sessions, campaigns) |
| `/auto_investigate track list [limit]` | Lista threat actors tracciati |
| `/auto_investigate track actor <id>` | Profilo completo threat actor |
| `/auto_investigate track ip <ip>` | Traccia IP manualmente |
| `/auto_investigate track infra <ip>` | Mappa infrastruttura IP |
| `/auto_investigate track sessions <id>` | Sessioni di un threat actor |

---

## 🛡️ RASP Engine ⭐ *v14.10.149*

Runtime Application Self-Protection con integrazione CrowdSec e dashboard web.

### Gestione RASP
| Comando | Descrizione |
| :--- | :--- |
| `/rasp_status` | Mostra stato RASP engine (ban attivi, auto-block, detection sources) |
| `/rasp_auto <on|off>` | Attiva/disattiva auto-block automatico su alert critici |

### Ban Manuali
| Comando | Descrizione |
| :--- | :--- |
| `/rasp_block <IP> [durata]` | Blocca IP manualmente (durata opzionale: 1h, 24h, 72h, 168h) |
| `/rasp_unblock <IP>` | Rimuove ban per IP specificato |
| `/rasp_list` | Lista tutti i ban attivi con dettagli |

### Dashboard Web
| URL | Descrizione |
| :--- | :--- |
| `/rasp_dashboard` | Dashboard completa con stats, MITRE, mappa geografica, export |
| `/api/rasp/export?format=csv` | Export CSV per audit (12 campi completi) |
| `/api/rasp/export?format=json` | Export JSON per integration BI |

### SOAR Integration
I playbook SOAR automatici triggerano ban in base a:
- **MITRE T1610** (Container Escape) → ban 24h
- **MITRE T1110** (Brute Force) → ban 1h
- **Severity critical** → ban 72h

**Playbook**: `playbooks/rasp_container_escape.yml`, `rasp_brute_force.yml`, `rasp_critical_threat.yml`

---


## 🎣 Anti-Phishing ⭐ *NUOVO v14.10.144*
| Comando | Descrizione |
| :--- | :--- |
| `/checkmail <URL>` | Analisi phishing di un URL sospetto |
| `/checkmail <email>` | Analisi phishing di un indirizzo email |
| `/checkmail <target> <testo>` | Analisi con testo email per contesto aggiuntivo |

**Features**: scoring rule-based + ML prediction, brand detection, enrichment WHOIS/DNS/TLS/ASN, screenshot automatico, PDF report.

---

## 🧠 AI Support & Training
| Comando | Descrizione |
| :--- | :--- |
| `/copilot <domanda>` | Assistente SOC: Supporto operativo rapido e decisionale. |
| `/tutor <domanda>` | SOC Instructor: Approfondimento didattico e workflow. |

## 📡 Active Recon & Hunter Suite
| Comando | Descrizione |
| :--- | :--- |
| `/hunter IP` | Hunter Core: Analisi pivot & Intelligence. |
| `/netmap IP` | Mappatura relazioni di rete (Visual-SOC). |
| `/dns IP` | Reverse DNS & Storico domini correlati. |
| `/audit IP` | Audit di sicurezza & Vulnerabilità note. |
| `/quickscan` | Discovery rete locale: mapping host, MAC, produttori. |

## 🛡️ Fusion XDR Engine — NextGen
| Comando | Descrizione |
| :--- | :--- |
| `/xdr_summary` | Dashboard riassuntiva stato XDR e minacce. |
| `/xdr_process PID` | Analisi profonda (CPU, Mem, Rete, Risk). |
| `/xdr_mem PID` | Deep Memory Forensics e anomalie RAM (High Entropy). |
| `/xdr_hunt_mem PATT` | Forensics RAM: cerca anomalie (deleted, rwx, hollow). |
| `/xdr_hunt PATT` | Threat Hunting cross-layer (Processi/Rete/DB). |
| `/xdr_risks` | Top 10 Host con Risk Score più elevato. |
| `/xdr_engine` | Stato e controllo del motore di correlazione. |
| `/xdr_perf` | Performance, latenza e carico risorse real-time. |
| `/xdr_diag` | Diagnostica moduli Fusion & Integrità database. |
| `/xdr_intel_local` | Stato database locale (JA3, IP, Domini). |
| `/xdr_ids_status` | Stato Suricata (Modalità, Regole, Systemd). |

## 🔥 Active Response Engine (ARE)
| Comando | Descrizione |
| :--- | :--- |
| `/kill IP PID` | Terminazione forzata processo (Richiede conferma). |
| `/isolate IP` | Quarantena Host: Blocca tutto tranne SOC. |
| `/block_ip IP TARGET` | Inibisce connessione verso IP specifico. |
| `/rollback IP` | Ripristino totale connettività e regole firewall. |
| `/confirm TOKEN` | Sblocca ed esegue l'azione ARE pendente. |
| `/ban IP` | Blocco perimetrale (CrowdSec/FW). |
| `/unban IP` | Sblocco perimetrale (CrowdSec/FW). |

## 🛡️ XDR & Kernel Telemetry
| Comando | Descrizione |
| :--- | :--- |
| `/sysmon_last N` | Telemetria Kernel: ultimi N eventi (eBPF). |
| `/sysmon_risk` | Eventi ad alto rischio rilevati da Sysmon. |
| `/host_tree` | Visualizza lineage processi (Parent/Child). |
| `/os_query SQL` | Esegue query SQL Forensics (Osquery). |
| `/os_check_shell` | Rileva shell attive e utenti sospetti. |
| `/os_listening` | Verifica porte aperte & processi correlati. |
| `/os_help` | Guida alle tabelle SQL di Osquery. |
| `/sentinel_check` | Scansione XDR manuale (Cross-Correlation). |
| `/sentinel_status` | Stato di Sentinel XDR. |
| `/sentinel_forensics` | Mini-forensics Host (Processi + Sysmon). |
| `/sentinel_correlate IP` | Correlazione Host ↔ Rete (XDR + Suricata). |

## 🦅 Falco XDR — Kernel Runtime Security
| Comando | Descrizione |
| :--- | :--- |
| `/falco_alerts` | Ultimi alert di sicurezza kernel. |
| `/falco_critical` | Focus esclusivo su minacce CRITICAL. |
| `/falco_rules` | Elenco regole attive nel motore Falco. |
| `/falco_stats` | Statistiche violazioni e regole triggerate. |
| `/falco_watch KW` | Ricerca eventi per keyword. |
| `/falco_correlate` | Correlazione incidenti Kernel/Rete. |
| `/falco_help` | Guida alla sintassi Falco. |

## 🌐 Live Network Hunting (Suricata v7.0)
| Comando | Descrizione |
| :--- | :--- |
| `/network_flows` | Flussi real-time (UTC Sync). |
| `/network_top N` | Classifica IP più attivi (ultimi N min). |
| `/network_watch KW` | Watchdog su IP, Porte o Protocolli. |
| `/network_correlate IP` | Deep Analysis: Geo, ASN & SNI. |

## 🧪 DNS Intelligence & Discovery
| Comando | Descrizione |
| :--- | :--- |
| `/suspiciousdomains` | Analisi euristica, Risk Score & OSINT. |
| `/learn_dns` | Addestramento Baseline (Filtri Zero-Trust). |
| `/dns_stats` | Statistiche salute Baseline & TLD dominanti. |
| `/dns_show` | Ispezione campionata domini sicuri. |
| `/dns_resetbaseline` | Reset totale memoria DNS. |

## 🚨 Incident Engine — Investigazione Integrata
| Comando | Descrizione |
| :--- | :--- |
| `/incident IP` | Timeline investigativa unificata (Base). |
| `/incident story IP` | Ricostruzione narrativa SOC-grade. |
| `/incident mitre IP` | Mapping MITRE ATT&CK su timeline. |
| `/incident correlate IP` | Analisi dei peer e timeline correlate. |
| `/incident pivot IP` | Threat Hunting: Host con pattern SNI simili. |
| `/incident ascii IP` | Visual Timeline grafica (Barre temporali). |
| `/incident full IP` | Dossier Finale: XDR + MITRE + Deep Audit. |

## 🤖 Incident Engine — AI Octagon
| Comando | Descrizione |
| :--- | :--- |
| `/incident ai IP` | AI Narrative: Debriefing umano per analisti. |
| `/incident dfir IP` | AI Forensic: Report tecnico, Kill-Chain & IoC. |
| `/incident chain IP` | AI Kill-Chain: Ricostruzione temporale fasi. |
| `/incident rootcause IP` | AI RCA: Identificazione causa radice primaria. |
| `/incident predict IP` | AI Predict: Analisi predittiva prossima mossa. |
| `/incident exec IP` | AI Executive: Sintesi rischio & business per CISO. |
| `/incident summary IP` | AI Triage: Analisi lampo per emergenze. |
| `/incident aimitre IP` | AI MITRE: Intelligence e mappatura TTP. |
| `/incident ai_fullstack IP` | AI Fullstack: Report combinato totale. |
| `/incident autopilot IP` | AI Autopilot: Decisioni operative autonome. |
| `/incident compare IP1 IP2` | AI Compare: Analisi differenziale tra host. |

## 🔍 Intelligence & Deep Analysis
| Comando | Descrizione |
| :--- | :--- |
| `/add_kb SIG DESC` | Aggiunge una firma alla Knowledge Base locale. |
| `/remove_kb SIG` | Rimuove una firma dalla Knowledge Base. |
| `/list_kb` | Elenco completo della Knowledge Base SOC. |
| `/narrative IP` | Report CTI profondo con scenari di rischio (AI). |
| `/explain SIG` | Spiegazione Signature & Intelligence (ET). |
| `/analyze SIG` | Analisi tecnica della signature. |
| `/update_intel` | Aggiorna DB Firme Emerging Threats. |
| `/bl_status` | Stato blacklist locale (entry, ultimo update). |
| `/checkbl <IP>` | Verifica se IP è nella blacklist locale. |
| `/trust IP` | Inserisce IP in Whitelist (Silenzia Alert). |
| `/untrust IP` | Rimuove IP dalla Whitelist. |
| `/whitelist` | Visualizza la lista completa degli IP fidati. |
| `/analizza IP` | Analisi completa (GeoIP, ASN, WHOIS). |
| `/osintip IP` | Query OSINT grezza (Bypass filtri). |
| `/summary IP` | Analisi CTI profonda & Kill Chain. |
| `/intel IP` | Report intelligence (OSINT + correlazioni). |
| `/intel_extended` | Analisi CTI estesa con pivot. |
| `/suricata` | Ultimi 20 alert IDS (Real-time). |
| `/suricataflow IP` | Analisi narrativa flussi di rete. |
| `/suricatastats` | Executive Summary & Statistiche. |
| `/riskscore IP` | Calcolo Risk Score SOC-grade. |
| `/mitre IP` | Analisi MITRE & Narrativa SOC. |
| `/asn IP` | Informazioni ASN. |
| `/whois TARGET` | WHOIS esteso. |
| `/ioc VALORE` | Rileva indicatori (IP, dom, hash, JA3). |
| `/check VALORE` | Validazione rapida IOC/Hash. |
| `/ipinfo IP` | Report IPINFO completo. |
| `/ipinfo IP correlate` | Analisi Correlata Live (Peers & Graph). |
| `/ipstats IP` | Statistiche traffico massive. |
| `/advisor IP` | Suggerimenti IA su minacce. |

## 🛡️ Whitelist & Policy Manager
| Comando | Descrizione |
| :--- | :--- |
| `/wl_add <entry> <cat>` | Aggiunge IP/Dom/Firma a una whitelist. |
| `/wl_remove <entry> <cat>` | Rimuove un elemento dalla whitelist. |
| `/wl_list` | Visualizza il riepilogo di tutte le whitelist. |
| `/wl_check <entry>` | Verifica in quale whitelist è presente un valore. |
| `/wl_help` | Guida rapida al sistema di policy. |

## 🍯 Deception & Honeyports Engine
| Comando | Descrizione |
| :--- | :--- |
| `/honey_status` | Stato motore, porte trappola e whitelist. |
| `/honey_stats` | Statistiche hit e IP che hanno abboccato (24h). |
| `/honey_add PORTA` | Aggiunge una porta alla trappola dinamica. |
| `/honey_remove PORTA` | Rimuove una porta dalla trappola. |
| `/fakehttp_status` | Ultimi hit sul Fake HTTP Server. |
| `/fakedns_status` | Ultimi hit sui domini esca DNS (Suricata). |

## 📊 Statistiche & Trend Analysis
| Comando | Descrizione |
| :--- | :--- |
| `/daily` | Report riassuntivo giornaliero (Handover). |
| `/top_recidivi` | IP con attacchi ricorrenti. |
| `/stats` | Statistiche generali. |
| `/statscompact` | View ridotta. |
| `/statsanalyst` | Dettagli per analista. |
| `/statsexec` | Executive Stats & Exfiltration. |
| `/topthreats_hosts` | Classifica Top Hosts per alert. |
| `/topthreats_details` | Dettaglio critico ultimi 10 alert. |
| `/heatmap` | Distribuzione temporale eventi (Global). |
| `/heatmap IP` | Focus temporale su singolo Host. |
| `/heatmapw` | Campaign Heatmap (Signature → Ora). |
| `/topip` | IP più attivi (FULL-SOC). |
| `/topasn` | ASN più presenti. |
| `/topcountry` | Paesi più presenti. |
| `/topsig` | Signature più rilevate. |
| `/topsigip IP` | Signature principali per IP. |
| `/topsigip IP exec` | Executive Mode per IP. |
| `/topflows` | Flussi principali (SRC → DST). |
| `/topports` | Porte più utilizzate. |
| `/topproto` | Protocolli più utilizzate. |

## 🛡️ Active Response & Enforcement
| Comando | Descrizione |
| :--- | :--- |
| `/crowdstatus` | Stato Bouncer, Decisioni Live & DB Bot. |
| `/cs_list` | Stato salute CrowdSec. |
| `/listban` | Lista IP bannati (Database SQL). |
| `/report_ban` | Storico e distribuzione Geo dei Ban. |
| `/ultimoban` | Ultimo IP bannato. |
| `/ultimi10ban` | Ultimi 10 ban. |
| `/banoggi` | Ban eseguiti oggi. |
| `/banora` | Ban dell'ultima ora. |
| `/totalban` | Avvia ban di massa. |
| `/yesban` | Conferma ban di massa. |
| `/noban` | Annulla ban di massa. |
| `/pending_ban` | Ban in coda di approvazione. |

## 🕵️ Forensics & Host Audit
| Comando | Descrizione |
| :--- | :--- |
| `/host_last N` | Ultimi N comandi (Passato - Kernel Sync). |
| `/host_incident M` | Analisi finestra temporale (ultimi M minuti). |
| `/host_search P` | Ricerca specifica nello storico comandi. |
| `/host_live` | Snapshot processi in tempo reale (ATOP). |
| `/host_users` | Riepilogo attività utenti & Resource usage. |

## 🏹 Threat Hunting & Profiling
| Comando | Descrizione |
| :--- | :--- |
| `/map` | Network Adjacency Map (Global). |
| `/pivot IP` | Identifica Peer con comportamenti simili. |
| `/hunt PATTERN` | Ricerca avanzata generica. |
| `/huntseverity <1-3>` | Filtra hunting per livello criticità. |
| `/huntip IP` | Profiling mirato su IP. |
| `/huntdst IP` | Filtro su IP destinazione. |
| `/huntsig PATTERN` | Ricerca per Signature. |
| `/huntclass PATTERN` | Ricerca per categoria. |
| `/huntport PORTA` | Analisi traffico su porta. |
| `/huntproto PROTO` | Filtro protocollo (tcp/udp). |
| `/huntasn ASN` | Ricerca per ASN. |
| `/huntdomain DOM` | Ricerca domini (DNS/TLS). |
| `/huntcountry CC` | Ricerca per Country Code. |
| `/huntja3 HASH` | Impronte TLS (JA3/JA3S). |
| `/hunttime RANGE` | Filtro temporale (es. 1h, 24h). |
| `/huntcombo QUERY` | Ricerca combinata. |
| `/huntall PATTERN` | Ricerca globale dataset. |
| `/huntthreat PATT` | Ricerca IOC & minacce. |
| `/hunt_radar` | Scansione anomalie radar-view. |
| `/huntignore` | Gestione firme da ignorare. |
| `/huntignore_remove` | Rimuove pattern dalla ignore-list. |
| `/wazuh IP` | Security View & Stato Agente. |

## 🧬 Persona Intelligence Suite
| Comando | Descrizione |
| :--- | :--- |
| `/persona IP` | Profilo comportamentale sintetico. |
| `/persona_all` | Lista completa profili comportamentali. |
| `/persona_top` | Top host per score comportamentale. |
| `/persona_compare IP1 IP2` | Confronto comportamentale tra due host. |
| `/persona_matrix` | Matrice comportamentale completa. |
| `/persona_map` | Mappa comportamentale globale. |
| `/persona_l7 IP` | Mappatura XDR Processo ↔ Socket. |
| `/persona_attr IP` | Threat Attribution: Identifica il processo sospetto. |
| `/persona_attribution IP` | Analisi avanzata attribuzione minaccia. |
| `/persona_status IP` | Stato classificazione comportamentale. |
| `/persona_ratio IP` | Analisi ratio DNS/Traffic specifica. |
| `/persona_history IP` | Timeline storica stati comportamentali. |
| `/persona_trend IP` | Trend evolutivo (miglioramento/peggioramento). |
| `/persona_evolution IP` | Report completo: timeline + shift + trend. |
| `/persona_trend_v2 IP` | Trend comportamentale avanzato (PSI v2). |
| `/persona_stability_v2 IP` | Dettagli componenti PSI v2. |
| `/persona_evolution_v2 IP` | Behavioral Shift Engine: shift + escalation. |
| `/persona_reset IP` | Reset profili comportamentali host. |
| `/persona_watch IP` | Monitoraggio real-time host. |
| `/persona_fullstack IP` | Vista completa: Persona + Delta + Drift + PSI + Rischio. |

## 🔬 Forensics & PCAP Analysis
| Comando | Descrizione |
| :--- | :--- |
| `/pcaplist` | Elenco PCAP disponibili. |
| `/pcapget ID` | Download file PCAP. |
| `/pcapmini ID` | Report rapido pacchetti. |
| `/pcapfull ID` | Forense PCAP completa. |
| `/pcapexport ID` | Export metadati PCAP. |
| `/pcapdns ID` | Estrazione query DNS. |
| `/pcaphttp ID` | Analisi flussi HTTP. |
| `/pcaptls ID` | Ispezione certificati TLS. |
| `/pcapja3 ID` | Fingerprinting JA3 da PCAP. |
| `/pcapfiles ID` | Elenco file estratti. |
| `/pcapflows ID` | Statistiche flussi TCP/UDP. |
| `/pcapgraph ID` | Grafo connessioni. |
| `/pcaphosts ID` | Host identificati nel traffico. |
| `/pcapstats ID` | Analisi quantitativa traffico. |
| `/pcapmitre ID` | Mapping MITRE su PCAP. |
| `/pcapcompare ID1 ID2` | Comparazione PCAP. |
| `/pcapstory ID` | Narrativa basata su pacchetti. |
| `/pcapgeo ID` | Mappatura geografica pacchetti. |
| `/huntsession+ Q` | Sessioni unificate (Enterprise). |
| `/huntsession IP` | Analisi sessioni attive. |
| `/huntflow IP` | Analisi flussi di rete. |
| `/hunttrace IP` | Tracciamento percorsi. |
| `/huntdeep IP` | Ispezione payload. |
| `/hunttunnel IP` | Rilevamento Tunneling. |
| `/huntcorrelate IP` | Correlazione incrociata. |
| `/huntstory IP` | Narrativa incidente. |
| `/huntgraph IP` | Network Map Grafica. |
| `/wiresharkfilter IP` | Genera stringa filtro Wireshark. |

## 🕒 Timeline & Story Mode
| Comando | Descrizione |
| :--- | :--- |
| `/timeline IP` | Timeline semplice. |
| `/timelinew IP` | Timeline ASCII avanzata. |
| `/timelinew IP story` | Story Mode SOC. |
| `/timelinew IP correlate` | Correlazioni multi-IP. |
| `/timelinew IP pivot` | Pivoting operativo. |
| `/timelinew IP compact` | Timeline compatta. |
| `/timelinew IP mitre` | Timeline + MITRE. |
| `/correlate IP` | SOC Brain (Suricata + Wazuh). |
| `/behavior IP` | Analisi comportamentale. |
| `/profile IP` | Profilo completo (Resiliente v3.0). |
| `/anomalyexp IP` | Spiegazione narrativa (AI). |
| `/story IP` | Report SOC-grade. |
| `/storyw IP` | Campaign Story Mode. |
| `/actor IP` | Identificazione Threat Actor (TTPs). |

## 🧩 Cluster & Campaigns
| Comando | Descrizione |
| :--- | :--- |
| `/cluster IP` | Cluster temporale. |
| `/cluster IP detail` | Cluster + MITRE + Story. |
| `/cluster IP wide` | Co-occorrenze ampie. |
| `/campaigns` | Rilevamento campagne. |
| `/campaigns-adv` | Campagne avanzate. |
| `/campaignmap` | Heatmap campagne. |
| `/campaignstory IP` | Story Mode campagne. |
| `/campaignstory_v2` | Narrativa multimodale. |
| `/campaigndraw IP` | Graph ASCII. |
| `/campaigngraph IP` | Graph FULL-SOC v2. |
| `/campaignheatmap` | Distribuzione target. |
| `/campaigncompare` | Confronto tra campagne. |
| `/campaignmulticomp` | Multi-host compare. |

## 🧪 Advanced SOC Tools
| Comando | Descrizione |
| :--- | :--- |
| `/oracle IP [deep]` | Oracolo SOC: Analisi predittiva. |
| `/anomaly` | Trigger manuale anomalie. |
| `/huntreport` | Final Summary Report. |

## 🛠️ Gestione Sistema SOC
| Comando | Descrizione |
| :--- | :--- |
| `/logs [servizio]` | Log servizi (ultime 40 righe). |
| `/restart [servizio]` | Riavvio controllato servizi. |
| `/backup` | Backup leggero progetto. |
| `/backup_full` | Backup FULL (progetto + data + logs + cache). |
| `/update` | Aggiorna da Gitea e riavvia. |
| `/config` | Configurazione completa sistema. |

## ⚙️ Sistema & Navigazione
| Comando | Descrizione |
| :--- | :--- |
| `/status` | Stato del sistema. |
| `/status_watchdog` | Stato Supervisore & Uptime. |
| `/soc_monitor` | Monitoraggio carico & Performance. |
| `/health` | Diagnostica profonda. |
| `/dashboard` | Riepilogo generale SOC & Live Operations. |
| `/checkerrors` | Analisi log errori & stato task pendenti. |
| `/audith` | Genera report di audit del sistema. |
| `/help` | Questo menu. |
| `/help_fast` | Menu rapido compresso. |
| `/cancel_autoban <IP>` | Annulla ban pending. |
| `/mute` | Silenzia notifiche alerting. |
| `/unmute` | Riattiva notifiche alerting. |
| `/mute_alert` | Silenzia alert specifico. |
| `/unmute_alert` | Riattiva alert specifico. |
| `/debug on|off` | Gestione debug. |
| `/next` | Pagina successiva menu. |
| `/Indietro` | Pagina precedente. |
| `/annulla` | Interrompe operazione. |

## 🔐 UBA — User Behavior Analytics
| Comando | Descrizione |
| :--- | :--- |
| `/uba_last` | Ultimi 5 alert UBA. |
| `/uba_high` | Solo alert HIGH/CRITICAL. |
| `/host <ip>` | Analisi completa host (Persona + UBA). |
| `/user <username>` | Baseline e anomalie utente. |
| `/persona_high` | Host interni con stabilità critica (PSI < 70). |
| `/ja3_suspicious` | Ultimi fingerprint JA3 sospetti. |
| `/threat_ip <IP>` | Analisi correlata completa (Persona + UBA + Geo). |
| `/uba_stats` | Statistiche aggregate motore UBA. |
| `/threat_map` | Riepilogo Threat Actor Map e link live. |
| `/correlated` | Alert correlati multi-vettore (24h). |
| `/correlation_stats` | Statistiche pattern multi-vettore. |

## 🛡️ SOAR & Automation
| Comando | Descrizione |
| :--- | :--- |
| `/soar_audit` | Registro azioni SOAR (automatiche e manuali). |
| `/escalate <ip>` | Escalation manuale: ban 48h + alert priorità. |
| `/soar_hunt <actor|campaign> <valore>` | Threat Hunting nel DB locale. |
| `/soar_isolate <ip>` | Isolamento totale host (Ban 7 giorni). |
| `/soar_quarantine <ip>` | Quarantena IP (Ban 3 giorni). |

---

**Totale comandi**: 323  
**Ultimo aggiornamento**: Settembre 2026  
**Versione**: v14.10.150

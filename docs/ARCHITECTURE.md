# 🏗️ Architettura Nanobot SOC Engine

## Panoramica

Nanobot SOC Engine è un sistema **XDR (Extended Detection and Response) ibrido** che integra **6 motori principali** in un'architettura modulare e scalabile, completamente locale e autonomo.

**Versione attuale**: v14.10.30  
**Comandi operativi**: 252  
**Linguaggio**: Python 3.12  
**Architettura**: Modular, Stateless, Zero-Crash

## Architettura ad Alto Livello

    ┌─────────────────────────────────────────────────────────────┐
    │                    NANOBOT SOC ENGINE                        │
    ├─────────────────────────────────────────────────────────────┤
    │  📡 Network Intelligence (Suricata 7)                       │
    │     ├─ Beaconing Detection (varianza temporale < 0.5)       │
    │     ├─ DGA Detection (entropia Shannon > 4.8)               │
    │     └─ ASN/CDN-aware filtering                              │
    ├─────────────────────────────────────────────────────────────┤
    │  🔧 Kernel Runtime (Falco + Sysmon/eBPF)                    │
    │     ├─ Process monitoring (T1059, T1105, T1041)             │
    │     └─ MITRE ATT&CK mapping                                 │
    ├─────────────────────────────────────────────────────────────┤
    │  💾 Host Forensics (Osquery + Atop + Accounting)            │
    │     ├─ SQL forensics queries                                │
    │     └─ Historical timeline                                  │
    ├─────────────────────────────────────────────────────────────┤
    │  🧠 Oracle Engine v8.0 (Unified Scoring 0-100)              │
    │     ├─ DNS Ultra-Intelligence                               │
    │     └─ Behavioral analysis + Baseline dinamica              │
    ├─────────────────────────────────────────────────────────────┤
    │  🎯 Cluster & Campaign Engine (Multi-Modal)                 │
    │     ├─ Temporal / Wide / Detail clustering                  │
    │     └─ Story Mode SOC-grade                                 │
    ├─────────────────────────────────────────────────────────────┤
    │  🛡️ Defense & Deception (CrowdSec + Honeyports)             │
    │     └─ Active Response Engine (ARE) con conferma umana      │
    └─────────────────────────────────────────────────────────────┘

## Unified Context Engine

Il cuore del sistema è il **Unified Context Engine**, che garantisce coerenza tra tutti i moduli.

### Funzionalità Chiave

1. **Normalizzazione Timestamp**: Conversione ISO8601 → Unix Epoch
2. **Deduplicazione Eventi**: Rimozione di alert ridondanti
3. **Validazione Campi**: Verifica IP, PID, ASN prima del processing
4. **Anti-Noise Filtering**: Eliminazione traffico legittimo (CDN, DynDNS)

### Flusso Dati

    ┌──────────────┐
    │   Suricata   │ ──┐
    └──────────────┘   │
                       │
    ┌──────────────┐   │    ┌─────────────────┐    ┌──────────────┐
    │    Falco     │ ──┼──▶ │ Unified Context │──▶ │    Oracle    │
    └──────────────┘   │    │     Engine      │    │    Engine    │
                       │    └─────────────────┘    └──────────────┘
    ┌──────────────┐   │             │                    │
    │   Sysmon     │ ──┘             │                    ▼
    └──────────────┘                 │             ┌──────────────┐
                                     │             │   Cluster    │
    ┌──────────────┐                 │             │    Engine    │
    │   Osquery    │ ────────────────┘             └──────────────┘
    └──────────────┘

## Moduli Principali

### 1. Network Intelligence Engine

**File**: `modules/network_engine.py`, `modules/suricata_engine.py`

**Responsabilità**:
- Analisi flussi di rete in tempo reale
- Riconoscimento protocolli (DNS, TLS, HTTP, QUIC)
- Estrazione SNI e certificati TLS
- Beaconing detection con varianza temporale
- DGA detection con entropia Shannon

**Metriche**:
- Latenza: < 100ms
- Throughput: 10k+ eventi/sec
- Falsi positivi: < 5%

### 2. Kernel Runtime Engine

**File**: `modules/falco_engine.py`, `modules/sysmon_parser.py`

**Responsabilità**:
- Monitoraggio syscall sospette
- Rilevamento esecuzioni in /tmp, /dev/shm
- MITRE ATT&CK mapping automatico
- Correlazione PID ↔ processo ↔ connessione

**MITRE Techniques**:
- T1059 (Command and Scripting Interpreter)
- T1105 (Ingress Tool Transfer)
- T1041 (Exfiltration Over C2 Channel)

### 3. Host Forensics Engine

**File**: `modules/osquery_handler.py`, `modules/atop_handler.py`

**Responsabilità**:
- Query SQL forensi su sistema operativo
- Shell detection e user activity
- Kernel accounting storico
- Process lineage tracking

**Comandi**:
- `/os_query SQL` - Esecuzione query SQL
- `/os_check_shell` - Rilevamento shell attive
- `/os_listening` - Porte aperte e processi
- `/host_last N` - Ultimi N comandi eseguiti

### 4. Oracle Engine v8.0

**File**: `modules/oracle_engine.py`, `modules/profile.py`

**Responsabilità**:
- Unified scoring (0-100)
- DNS Ultra-Intelligence
- Behavioral analysis con Z-Score
- Baseline dinamica per host critici

**Algoritmo di Scoring**:

    Score = (entropy_weight * entropy_score) +
            (jitter_weight * jitter_score) +
            (asn_weight * asn_score) +
            (baseline_weight * baseline_deviation)

### 5. Cluster & Campaign Engine

**File**: `modules/cluster.py`, `modules/campaign.py`

**Responsabilità**:
- Temporal clustering (coerenza millimetrica)
- Wide clustering (target condivisi)
- Multi-host correlation
- Story Mode SOC-grade

**Modalità**:
- `/cluster IP temporal` - Analisi beaconing/C2
- `/cluster IP wide` - Target condivisi
- `/cluster IP detail` - Analisi completa + MITRE

### 6. Defense & Deception Engine

**File**: `modules/deception.py`, `modules/autoban.py`

**Responsabilità**:
- Honeyports dinamici
- Mass-ban pipeline (CrowdSec)
- Active Response Engine (ARE)
- ASN/Country heatmap

**ARE Actions**:
- `/ban IP` - Blocco perimetrale
- `/isolate IP` - Quarantena host
- `/kill IP PID` - Terminazione processo
- `/rollback IP` - Ripristino connettività

## Innovazioni Tecniche

### 1. Zero-Crash Architecture

Il sistema è progettato per **non crashare mai**:
- **Anti-NoneType globale**: Protezione contro dati mancanti
- **Sanitizzazione logica**: Pulizia automatica dei log corrotti
- **Fallback narrativi**: Risposte tecniche anche con dati parziali
- **Deduplicazione dataset**: Rimozione eventi duplicati

### 2. Snapshot Architecture

Ogni analisi genera uno **snapshot JSON persistente** in `/cache`:
- Cross-modulo persistence
- Evita ricalcoli costosi
- Mantiene coerenza tra moduli
- Simile a un data lake leggero, ma completamente locale

### 3. Temporal Beaconing Engine

Analisi millimetrica degli intervalli DNS:
- **Varianza temporale < 0.5**: Rilevamento C2
- **Jitter (Coefficient of Variation)**: Distingue umano vs meccanico
- **Entropia Shannon > 4.8**: DGA detection
- **MITRE T1071.004**: Application Layer Protocol

### 4. Anti-Stupidità Layer

Il sistema intercetta risposte IA incoerenti e le corregge:
- Se l'AI dice "host isolato" con 90 eventi → corregge
- Usa dati statistici reali invece di allucinazioni
- Garantisce narrazioni coerenti con i dati

### 5. Multi-Modal Cluster Engine

Tre modalità di clustering:
- **Temporal**: Coerenza millimetrica (beaconing, C2)
- **Wide**: Target condivisi (CDN, Cloud)
- **Detail**: Temporal + Wide + MITRE + Narrativa

## Performance Characteristics

| Componente | Latenza | Memoria | CPU |
|------------|---------|---------|-----|
| Import nanobot | 0.9s | - | - |
| Fusion Engine init | 0.039s | ~100MB | 2% |
| Profile Engine | 0.224s | ~150MB | 5% |
| Oracle Engine | < 0.5s | ~200MB | 8% |
| Cluster Engine | < 1s | ~300MB | 10% |
| Response time | < 200ms | - | - |
| Memory usage | ~850MB | - | - |
| CPU idle | 93-97% | - | - |

## Scalabilità

L'architettura è **modulare e stateless**:
- Ogni motore produce snapshot JSON indipendenti
- Nessun database centrale pesante
- Scalabilità orizzontale (aggiungere pipeline)
- Zero dipendenze tra moduli

## Security Model

1. **Zero-Trust**: Ogni evento validato prima del processing
2. **Anti-NoneType**: Protezione globale contro dati mancanti
3. **Snapshot Isolation**: Cross-modulo persistence
4. **Audit Trail**: Logging completo in `logs/xdr_audit.log`
5. **Human-in-the-Loop**: ARE richiede conferma per azioni distruttive

## Data Flow Completo

    ┌─────────────┐
    │  Suricata   │
    │  (eve.json) │
    └──────┬──────┘
           │
           ▼
    ┌─────────────────┐
    │ Traffic Filter  │ ← Noise suppression
    └──────┬──────────┘
           │
           ▼
    ┌─────────────────┐
    │ Unified Context │ ← Normalizzazione
    └──────┬──────────┘
           │
           ├──────────────┬──────────────┐
           ▼              ▼              ▼
    ┌──────────┐  ┌──────────┐  ┌──────────┐
    │  Oracle  │  │ Cluster  │  │  Radar   │
    │  Engine  │  │  Engine  │  │  Engine  │
    └────┬─────┘  └────┬─────┘  └────┬─────┘
         │             │             │
         └─────────────┴─────────────┘
                       │
                       ▼
              ┌─────────────────┐
              │  AI Dispatcher  │ ← Gemini 2.0 Flash
              └────────┬────────┘
                       │
                       ▼
              ┌─────────────────┐
              │ Telegram Output │
              └─────────────────┘

## Casi d'Uso Reali

### A) Rilevamento Beaconing C2
1. Varianza temporale < 0.5
2. Entropia > 4.8
3. ASN sconosciuto
4. MITRE T1071.004

### B) Rilevamento DGA
1. Dominio ad alta entropia
2. TLD sospetto
3. Nessuna CDN nota
4. Pattern DNS anomalo

### C) Lateral Movement Detection
1. SMB/RDP/SSH interni
2. Cluster temporale multi-host
3. MITRE T1021

### D) Rilevamento Attività Amministrative
1. Sysmon → interpreti (T1059)
2. Osquery → shell attive
3. Accounting → comandi recenti

## Confronto con Soluzioni Enterprise

Il sistema è stato confrontato con:
1. CrowdStrike Falcon
2. SentinelOne Singularity
3. Elastic Security
4. Wazuh
5. Darktrace

### Punti in cui Nanobot è superiore
1. Correlazione locale kernel ↔ rete
2. Velocità operativa (Telegram < 0.2s)
3. Deception integrata
4. Narrativa SOC-grade
5. Baseline DNS dinamica
6. Cluster engine multi-host
7. Zero-cloud, zero lock-in

### Punti migliorabili
1. JA3/JA3S fingerprinting
2. Memory forensics
3. User behavior analytics
4. Threat intelligence locale avanzata

## Future Roadmap

### v14.11 (Q3 2026)
- [ ] JA3/JA3S advanced fingerprinting
- [ ] Memory forensics deep analysis
- [ ] User Behavior Analytics (UBA)

### v15.0 (Q4 2026)
- [ ] ML integration (Isolation Forest)
- [ ] Distributed deployment support
- [ ] GitHub public release

### v16.0 (2027)
- [ ] Advanced MITRE Navigator integration
- [ ] Multi-tenant architecture
- [ ] REST API pubblica documentata

## Conclusioni

Nanobot SOC Engine rappresenta un sistema XDR ibrido completo che unisce:
- **Ricerca** (algoritmi euristici avanzati)
- **Ingegneria** (architettura modulare scalabile)
- **Sicurezza** (zero-crash, zero-trust)
- **Automazione** (ARE con human-in-the-loop)
- **Forensics** (kernel + network + host)
- **Analisi comportamentale** (multi-modal clustering)

Il sistema è progettato per essere **autonomo, locale e reattivo**, capace di analizzare, correlare e reagire in tempo reale senza dipendenze cloud.

---

**Autore**: Fabio Power  
**Versione**: v14.10.30  
**Data**: Luglio 2026

from pathlib import Path
import subprocess
import json
import os
import logging
from datetime import datetime
from modules.persistence_mgr import db_get_violation_count

import logging
logger = logging.getLogger(__name__)


# ============================================================
# CODA PENDING AUTO-BAN (Risk-Adaptive Auto-Remediation)
# ============================================================
PENDING_AUTOBAN_FILE = "/opt/nanobot/data/pending_autoban.json"

# Timing dinamico in base alla severità (in minuti)
PENDING_TIMEOUT_MINUTES = {
    "CRITICAL": 3,
    "HIGH": 10,
    "MEDIUM": 20,
    "LOW": 30
}

def _load_pending_autobans():
    try:
        if os.path.exists(PENDING_AUTOBAN_FILE):
            with open(PENDING_AUTOBAN_FILE, 'r') as f:
                return json.load(f)
        return {}
    except Exception as e:
        logging.error(f"[PENDING_AUTOBAN] Errore lettura coda: {e}")
        return {}

def _save_pending_autobans(pending):
    try:
        with open(PENDING_AUTOBAN_FILE, 'w') as f:
            json.dump(pending, f, indent=2)
        return True
    except Exception as e:
        logging.error(f"[PENDING_AUTOBAN] Errore scrittura coda: {e}")
        return False


def queue_autoban(ip, reason, severity, source="AutonomousDefense", **ban_kwargs):
    """
    Accoda un ban automatico invece di eseguirlo subito.
    Il timeout prima dell'esecuzione dipende dalla severity (risk-adaptive).
    Ritorna il timestamp di esecuzione previsto, o None se già in coda.
    """
    from datetime import timedelta

    # ═══════════════════════════════════════════════════════════════
    # WHITELIST CHECK - MAI bannare IP fidati specifici
    # NO subnet per permettere rilevamento pivoting
    # ═══════════════════════════════════════════════════════════════
    try:
        from pathlib import Path
        import json

        # IP fidati hardcoded (solo questi!)
        TRUSTED_IPS = {
            '192.168.1.54',    # PC principale
            '192.168.1.52',    # Wazuh SIEM server
            '192.168.1.155',   # Nanobot server
            '192.168.1.195',   # Server Debian admin
            '192.168.1.254',   # Router
            '127.0.0.1',       # Localhost
            '::1',             # IPv6 localhost
        }

        # Aggiungi da whitelist_persistent.txt
        wl_file = Path('/opt/nanobot/config/whitelist_persistent.txt')
        if wl_file.exists():
            for line in wl_file.read_text().splitlines():
                line = line.strip()
                if line and not line.startswith('#'):
                    TRUSTED_IPS.add(line)

        # Aggiungi da soc_whitelist.json
        soc_wl = Path('/opt/nanobot/config/soc_whitelist.json')
        if soc_wl.exists():
            try:
                data = json.loads(soc_wl.read_text())
                for wl_ip in data.get('whitelisted_ips', []):
                    TRUSTED_IPS.add(wl_ip)
            except:
                pass

        # Check diretto (solo IP singoli, no subnet)
        if ip in TRUSTED_IPS:
            print(f"[WHITELIST] IP {ip} fidato - BAN BLOCCATO")
            return False

    except Exception as e:
        print(f"[WHITELIST] Errore check whitelist: {e}")

    pending = _load_pending_autobans()

    SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

    if ip in pending:
        existing_severity = pending[ip].get("severity", "LOW")
        # Aggiorna solo se il nuovo tentativo ha severity pari o superiore
        if SEVERITY_RANK.get(severity, 0) < SEVERITY_RANK.get(existing_severity, 0):
            return None

    timeout_minutes = PENDING_TIMEOUT_MINUTES.get(severity, 15)
    execute_at = (datetime.now() + timedelta(minutes=timeout_minutes)).isoformat()

    pending[ip] = {
        "ip": ip,
        "reason": reason,
        "severity": severity,
        "source": source,
        "queued_at": datetime.now().isoformat(),
        "execute_at": execute_at,
        "timeout_minutes": timeout_minutes,
        "ban_kwargs": ban_kwargs
    }

    _save_pending_autobans(pending)
    logging.info(f"[PENDING_AUTOBAN] {ip} accodato, esecuzione tra {timeout_minutes}min ({severity})")

    # Notifica Telegram
    try:
        from modules.telegram_alert import send_alert
        message = f"""⏳ BAN PENDING ACCODATO
IP: {ip}
Motivo: {reason}
Severità: {severity}
Esecuzione automatica tra: {timeout_minutes} minuti
Per annullare: /cancel_autoban {ip}"""
        send_alert(message)
        print(f"[PENDING_AUTOBAN] 📱 Notifica Telegram inviata per {ip}")
    except Exception as e:
        print(f"[PENDING_AUTOBAN] ⚠️ Errore invio notifica Telegram: {e}")

    return execute_at


def cancel_pending_autoban(ip):
    """Annulla un auto-ban in coda. Ritorna True se trovato e rimosso."""
    pending = _load_pending_autobans()
    if ip not in pending:
        return False
    del pending[ip]
    _save_pending_autobans(pending)
    logging.info(f"[PENDING_AUTOBAN] {ip} annullato manualmente")
    return True

def get_pending_autobans():
    """Ritorna la lista degli auto-ban attualmente in coda."""
    return list(_load_pending_autobans().values())

def process_pending_autobans():
    """
    Da chiamare periodicamente (stesso runner della difesa autonoma).
    Esegue i ban la cui finestra di attesa è scaduta e nessuno ha annullato.
    """
    pending = _load_pending_autobans()
    if not pending:
        return []

    now = datetime.now()
    executed = []
    still_pending = {}

    for ip, entry in pending.items():
        try:
            execute_at = datetime.fromisoformat(entry["execute_at"])
        except Exception:
            # Timestamp corrotto: esegui subito per non restare bloccati per sempre
            execute_at = now

        if now >= execute_at:
            # Filtra i parametri non accettati da ban_ip()
            ban_kwargs = entry.get("ban_kwargs", {})
            # Filtro robusto: mantieni SOLO i parametri accettati da ban_ip()
            # (evita TypeError per qualsiasi parametro extra aggiunto dai moduli upstream)
            import inspect as _inspect
            _allowed = set(_inspect.signature(ban_ip).parameters.keys()) - {'ip', 'reason', 'source'}
            _dropped = {k: v for k, v in ban_kwargs.items() if k not in _allowed}
            if _dropped:
                logging.debug(f"[PENDING_AUTOBAN] {ip}: filtrati parametri non supportati: {list(_dropped.keys())}")
            ban_kwargs = {k: v for k, v in ban_kwargs.items() if k in _allowed}
            
            result = ban_ip(
                ip=ip,
                reason=entry["reason"],
                source=entry.get("source", "AutonomousDefense"),
                **ban_kwargs
            )
            executed.append({"ip": ip, "result": result, "entry": entry})
            logging.info(f"[PENDING_AUTOBAN] {ip} eseguito dopo {entry['timeout_minutes']}min di attesa")
        else:
            still_pending[ip] = entry

    _save_pending_autobans(still_pending)
    return executed


# --- CONFIGURAZIONE PATH ---
BAN_DB_PATH = "/opt/nanobot/data/bans.json"
RECIDIVI_DB_PATH = "/opt/nanobot/data/recidivi.json"  # Nuovo file per lo storico
WHITELIST_PATH = "/opt/nanobot/data/whitelist.json"
ALT_WHITELIST_PATH = "/opt/nanobot/whitelist.json"

class WhitelistManager:
    def __init__(self):
        self.cached_wl = []
        self._last_mtime = 0
        self.hardcoded_safe = ["127.0.0.1", "::1", "192.168.1.1"]
        self.reload()

    def _get_active_path(self):
        if os.path.isfile(WHITELIST_PATH): return WHITELIST_PATH
        if os.path.isfile(ALT_WHITELIST_PATH): return ALT_WHITELIST_PATH
        return None

    def reload(self):
        path = self._get_active_path()
        if not path: return
        try:
            current_mtime = os.path.getmtime(path)
            if current_mtime > self._last_mtime:
                with open(path, "r") as f:
                    data = json.load(f)
                if isinstance(data, list): raw_list = data
                elif isinstance(data, dict): raw_list = list(data.keys())
                else: raw_list = []
                self.cached_wl = [str(ip).strip().lower() for ip in raw_list if ip]
                self._last_mtime = current_mtime
        except Exception as e:
            print(f"⚠️ [Whitelist] Errore: {e}")

    def is_protected(self, ip):
        if not ip: return False
        self.reload()
        target = str(ip).strip().lower()
        return target in self.cached_wl or target in self.hardcoded_safe

wl_manager = WhitelistManager()

def is_whitelisted(ip):
    """
    Controlla se un IP è nella whitelist.
    
    PROTEZIONE CHIRURGICA:
    - Solo IP infrastruttura CRITICA (gateway, hypervisor, questo server)
    - NO subnet protection (permette ban su VM compromesse per pivoting)
    - Legge whitelist.json per IP espliciti
    
    NOTA: IP come 192.168.1.195, 192.168.1.52 possono essere bannati
    perché sono VM che potrebbero essere compromesse e usate per pivoting.
    """
    import ipaddress
    
    # IP MAI bannabili (infrastruttura critica assoluta)
    CRITICAL_IPS = {
        "192.168.1.1",      # Gateway router
        "192.168.1.254",    # Gateway ISP
        "192.168.1.155",    # Questo server (Nanobot SOC)
        "192.168.1.54",     # Windows Hypervisor (HOST di tutte le VM)
        "127.0.0.1",        # Localhost
    }
    
    # Subnet MAI bannabili (solo loopback)
    PROTECTED_SUBNETS = [
        "127.0.0.0/8",      # Loopback
    ]
    
    # Controllo 1: IP critici hardcoded
    if ip in CRITICAL_IPS:
        logger.warning(f"[WHITELIST] 🛡️ Bloccato ban su IP CRITICO: {ip}")
        
        # ALERT SPECIALE per hypervisor compromesso
        if ip == "192.168.1.54":
            logger.critical(f"[HYPERVISOR_ALERT] 🚨 Attività malevola rilevata dall'HYPERVISOR 192.168.1.54!")
            logger.critical("[HYPERVISOR_ALERT] Attivare playbook 'HYPERVISOR_COMPROMISED' manualmente")
            # TODO: Trigger playbook speciale per hypervisor compromesso
            # - Alert CRITICO su Telegram
            # - Shutdown VM sensibili
            # - Isolamento rete
            
        return True
    
    # Controllo 2: Subnet protette (solo loopback)
    try:
        ip_obj = ipaddress.ip_address(ip)
        for subnet in PROTECTED_SUBNETS:
            if ip_obj in ipaddress.ip_network(subnet):
                logger.warning(f"[WHITELIST] 🛡️ Bloccato ban su IP in subnet protetta: {ip} ({subnet})")
                return True
    except ValueError:
        pass
    
    # Controllo 3: whitelist.json (per IP espliciti aggiunti manualmente)
    wl_path = "/opt/nanobot/data/whitelist.json" if Path("/opt/nanobot/data/whitelist.json").exists() else "/opt/nanobot/whitelist.json" if Path("/opt/nanobot/whitelist.json").exists() else None
    if wl_path and os.path.isfile(wl_path):
        try:
            with open(wl_path, 'r') as f:
                data = json.load(f)
            
            # Lista IP espliciti
            if 'ips' in data and ip in data['ips']:
                return True
            
            # IP in critical_infrastructure
            if 'critical_infrastructure' in data and ip in data['critical_infrastructure']:
                return True
            
        except Exception as e:
            logger.warning(f"[WHITELIST] Errore lettura whitelist: {e}")
    
    return False


def _get_violation_count(ip):
    """Recupera quante volte un IP è stato bannato usando SQLite."""
    return db_get_violation_count(ip)

def _increment_violation(ip):
    """L'incremento ora avviene automaticamente durante db_add_ban."""
    # Possiamo lasciarla vuota o rimuoverla se la logica è nel DB,
    # ma per compatibilità con il tuo ban_ip attuale:
    return db_get_violation_count(ip) + 1

# --- LOGICA CROWDSEC (ACTIVE RESPONSE) ---
def _crowdsec_ban(ip, reason, duration="24h"):
    """Esegue il ban tramite CrowdSec LAPI REST API (alerts endpoint)."""
    if is_whitelisted(ip): return False
    try:
        import requests
        from datetime import datetime, timedelta
        
        # Login per ottenere token
        login_resp = requests.post(
            "http://127.0.0.1:8080/v1/watchers/login",
            json={
                "machine_id": "6bd25f4c754b46e0960f90fbf2105341ApyKh7MQRGQ3Ew4D",
                "password": "vwjWGOHy8pfSV2817rOJpfopJ3UTtf2jcmMmAcehAmqNlEKKzpenCWAMUmfMMabD"
            },
            timeout=5
        )
        if login_resp.status_code != 200:
            logging.error(f"CrowdSec login failed: {login_resp.status_code}")
            return False
        
        token = login_resp.json().get("token")
        
        # Creo alert con decisione
        now = datetime.utcnow()
        alert = [{
            "scenario": "nanobot/manual_block",
            "scenario_hash": "manual",
            "scenario_version": "1.0",
            "source": {"scope": "ip", "value": ip, "ip": ip},
            "message": f"Manual block: {reason}",
            "events_count": 1,
            "leakspeed": "1s",
            "capacity": 0,
            "simulated": False,
            "start_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "stop_at": (now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "events": [{"timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "meta": [{"key": "source_ip", "value": ip}]}],
            "decisions": [{
                "type": "ban",
                "scope": "ip",
                "value": ip,
                "duration": duration,
                "reason": f"Nanobot: {reason}",
                "origin": "crowdsec",
                "scenario": "nanobot/manual_block",
                "simulated": False
            }]
        }]
        
        resp = requests.post(
            "http://127.0.0.1:8080/v1/alerts",
            headers={"Authorization": f"Bearer {token}"},
            json=alert,
            timeout=5
        )
        
        if resp.status_code in [200, 201]:
            return True
        logging.error(f"CrowdSec REST API error: {resp.status_code} - {resp.text}")
        return False
    except Exception as e:
        logging.error(f"CrowdSec Ban Error per {ip}: {e}")
        return False

def _crowdsec_unban(ip):
    """Rimuove il ban tramite CrowdSec LAPI REST API."""
    try:
        import requests
        resp = requests.delete(
            f"http://127.0.0.1:8080/v1/decisions?scope=ip&value={ip}",
            timeout=5
        )
        if resp.status_code in [200, 204]:
            return True
        logging.error(f"CrowdSec REST API error: {resp.status_code}")
        return False
    except Exception as e:
        logging.error(f"CrowdSec Unban Error per {ip}: {e}")
        return False

# --- GESTIONE DATABASE LOCALE ---
def _load_bans():
    """Carica i ban attivi dal Database SQL."""
    from modules.persistence_mgr import db_get_all_bans_structured
    return db_get_all_bans_structured()

def _save_bans(entry_or_list):
    """Ora il salvataggio è gestito singolarmente da db_add_ban."""
    pass # Possiamo renderla una funzione vuota perché il DB scrive in tempo reale

# --- COMANDI PUBBLICI ---
def ban_ip(ip, reason="manual", source="telegram", duration=None, actor_name=None, campaign_id=None, mitre_techniques=None, geo=None, asn=None):
    """
    Versione V4 (SQL-Powered): Gestione Recidivi e Persistenza.
    Sostituisce la gestione JSON con query SQLite atomiche.
    """
    from modules.persistence_mgr import db_add_ban, db_get_violation_count

    # Controllo whitelist - ritorna False immediatamente se protetto
    if is_whitelisted(ip):
        return False
    
    now = datetime.utcnow().isoformat() + "Z"
    protected = is_whitelisted(ip)

    # 1. Calcolo escalation recidivi interrogando direttamente il DB
    # Recuperiamo quante volte l'IP è già presente nella storia
    past_violations = db_get_violation_count(ip)
    v_count = past_violations + 1 if not protected else 0

    if not duration: # Logica automatica Nanobot
        if v_count >= 3:
            duration = "8760h" # 1 anno (Hard Ban)
            prefix = "🔥 HARD-BAN"
        elif v_count == 2:
            duration = "168h"  # 7 giorni
            prefix = "⚠️ RECIDIVO"
        else:
            duration = "24h"   # Default
            prefix = "🚫 BAN"
    else:
        prefix = "👤 MANUAL"

    full_reason = f"[{prefix} #{v_count}] {reason}"

    # 2. Esegue il ban effettivo tramite CrowdSec
    active_response_ok = _crowdsec_ban(ip, full_reason, duration) if not protected else False

    # 3. Preparazione Entry per compatibilità Telegram
    entry = {
        "ip": ip,
        "reason": "[WL_PROT] " + reason if protected else full_reason,
        "source": source,
        "timestamp": now,
        "active": True if (active_response_ok and not protected) else False,
        "iptables": active_response_ok,
        "duration": duration,
        "violations": v_count
    }

    # 4. SALVATAGGIO SU DATABASE (Sostituisce _save_bans)
    # Salviamo l'azione nel DB. Se l'IP esiste già, viene aggiornato lo stato.
    db_add_ban(
        ip=ip,
        score=v_count * 10, # Score basato sulle violazioni
        reason=entry["reason"],
        status='ACTIVE' if entry["active"] else 'INACTIVE'
    )

    # 5. HOOK ZTNA: Notifica Zero Trust Engine del ban (FASE 1 FIX)
    if entry.get("active") and not protected:
        try:
            from modules.zero_trust_engine import get_zt_engine
            zt_engine = get_zt_engine()
            zt_result = zt_engine.notify_ip_banned(ip, reason, source=source)
            if zt_result.get('sessions_terminated', 0) > 0:
                print(f"🔐 ZTNA: terminated {zt_result['sessions_terminated']} sessions for {ip}")
        except Exception as e:
            print(f"⚠️  ZTNA hook error (non-critical): {e}")

    return entry

def unban_ip(ip):
    """Rimuove il ban da CrowdSec e aggiorna lo stato nel DB."""
    bans = _load_bans()
    response_ok = _crowdsec_unban(ip)

    changed = False
    for b in bans:
        if b.get("ip") == ip and b.get("active", True):
            b["active"] = False
            b["unban_ts"] = datetime.utcnow().isoformat() + "Z"
            changed = True

    if changed:
        _save_bans(bans)
        # Sincronizza anche il database SQL
        try:
            from modules.persistence_mgr import db_update_ban_status
            db_update_ban_status(ip, 'INACTIVE')
        except Exception as e:
            print(f"⚠️ Errore sync DB unban: {e}")
    
    return response_ok or changed

def list_bans(limit=15):
    """Recupera la lista dei ban attivi dal database SQL."""
    try:
        from modules.persistence_mgr import db_get_all_bans_structured
        # Recuperiamo i dati strutturati dal DB
        all_bans = db_get_all_bans_structured()
        # Restituiamo solo i primi N (limit)
        return all_bans[:limit]
    except Exception as e:
        print(f"❌ Errore list_bans: {e}")
        return []

def last_ban():
    bans = list_bans(limit=1)
    return bans[0] if bans else None

def last_n_bans(n=10):
    return list_bans(limit=n)

def bans_today():
    bans = _load_bans()
    today = datetime.utcnow().date().isoformat()
    return [b for b in bans if b.get("timestamp", "").startswith(today)]

def bans_last_hour():
    bans = _load_bans()
    now = datetime.utcnow()
    result = []
    for b in bans:
        ts = b.get("timestamp")
        if not ts: continue
        try:
            t = datetime.fromisoformat(ts.replace("Z", ""))
            if (now - t).total_seconds() <= 3600:
                result.append(b)
        except: continue
    return result

def get_crowdsec_status():
    status = {
        "bouncer_ok": False,
        "active_decisions": 0,
        "bouncer_info": "Scollegato"
    }
    try:
        b_out = subprocess.check_output(["sudo", "cscli", "bouncers", "list", "-o", "json"])
        bouncers = json.loads(b_out)
        for b in bouncers:
            if "bouncer" in b.get("name", "").lower():
                status["bouncer_ok"] = not b.get("revoked", False)
                status["bouncer_info"] = f"Online (v{b.get('version', '??')})"
                break

        d_out = subprocess.check_output(["sudo", "cscli", "decisions", "list", "-o", "json"])
        decisions = json.loads(d_out)
        status["active_decisions"] = sum(len(a.get("decisions", [])) for a in decisions) if decisions else 0
    except Exception as e:
        logging.error(f"Errore CS Status: {e}")
        status["bouncer_info"] = "Errore LAPI / cscli"
    return status

def get_ban_by_ip(ip):
    """Helper per cercare un ban esistente nel DB locale."""
    bans = _load_bans()
    for b in bans:
        if b.get("ip") == ip and b.get("active"):
            return b
    return None

def sync_with_crowdsec():
    try:
        cmd = ["sudo", "cscli", "decisions", "list", "-o", "json"]
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        decisions = json.loads(result.stdout)

        if not decisions:
            return "Nessuna decisione attiva da sincronizzare."

        new_entries = 0
        for alert in decisions:
            for dec in alert.get('decisions', []):
                ip = dec.get('value')
                reason = dec.get('scenario', 'Unknown Scenario')
                # Se non c'è già, lo aggiungiamo con logica standard
                if not get_ban_by_ip(ip):
                    ban_ip(ip, reason=f"Sync: {reason}", source="CrowdSec Sync")
                    new_entries += 1
        
        return f"Sincronizzazione completata: {new_entries} nuovi record aggiunti."
    except Exception as e:
        logging.error(f"Errore durante la sincronizzazione CrowdSec: {e}")
        return f"Errore: {e}"

def get_top_offenders(limit=10):
    """
    Analizza i recidivi dal Database SQL e restituisce il report per API Native.
    """
    try:
        from modules.persistence_mgr import db_get_top_offenders, DB_PATH
        from modules.geoip import get_params
        import sqlite3

        # 1. Recupero dati dal DB SQL (Query aggregata)
        offenders = db_get_top_offenders(limit)

        if not offenders:
            return "📊 Nessun dato sui recidivi disponibile nel database SQL.", None

        report = [f"🔥 **TOP {limit} PERICOLO RECIDIVI**", "--- --- --- --- --- ---"]

        # 2. Iterazione e arricchimento dati
        for i, o in enumerate(offenders, 1):
            ip = o.get('ip', 'Unknown')
            count = o.get('total', 0) 
            
            # GeoIP lookup
            geo = get_params(ip)
            flag = geo.get('flag', '🌐')
            country = geo.get('country', 'Unknown')
            isp = geo.get('isp', 'N/A')[:25]

            # Logica di severità (Tua logica originale)
            severity = "🔴" if count >= 3 else "🟡"
            status = "HARD-BAN" if count >= 3 else "RECIDIVO"

            line = f"{i}. {severity} `{ip:<15}` | {flag} {country}\n   └ **{count}** violazioni ({status}) | 🏢 {isp}"
            report.append(line)

        report.append("--- --- --- --- --- ---")
        
        # 3. Conteggio IP unici per il footer
        conn = sqlite3.connect(DB_PATH)
        total_unique = conn.execute("SELECT COUNT(DISTINCT ip) FROM bans").fetchone()[0]
        conn.close()

        report.append(f"📦 Totale IP unici tracciati: {total_unique}")
        report_text = "\n".join(report)

        # 4. Creazione Tastiera Inline (Formato DICT per API Native)
        # Questo formato viene digerito direttamente dal tuo send_message
        markup = {
            "inline_keyboard": [
                [
                    {"text": "🔄 Aggiorna", "callback_data": "refresh_recidivi"},
                    {"text": "🗑️ Reset Storico", "callback_data": "ask_reset_recidivi"}
                ]
            ]
        }

        return report_text, markup

    except Exception as e:
        import logging
        logging.error(f"Errore generazione Top Offenders: {e}")
        return f"❌ Errore durante l'analisi dei recidivi: {e}", None

def reset_recidivi_db():
    """Svuota il database dei recidivi."""
    try:
        with open(RECIDIVI_DB_PATH, "w") as f:
            json.dump({}, f, indent=2)
        return True
    except:
        return False


def check_and_process_expired_bans():
    """
    AUTO-UNBAN ENGINE (FASE 8.5)
    Controlla i ban scaduti, li rimuove da CrowdSec, aggiorna il DB e invia alert.
    """
    try:
        from modules.persistence_mgr import db_get_all_bans_structured
        from datetime import datetime
        import logging
        
        bans = db_get_all_bans_structured()
        now_dt = datetime.now()
        unbanned_count = 0
        
        for ban in bans:
            # Controlla solo i ban attivi che hanno una scadenza
            if ban.get('status') == 'ACTIVE' and ban.get('expires_at'):
                try:
                    expires_str = ban['expires_at'].replace('Z', '+00:00')
                    expires_dt = datetime.fromisoformat(expires_str)
                    
                    # Se la scadenza è passata
                    if now_dt >= expires_dt:
                        ip = ban['ip']
                        
                        # 1. Rimuovi da CrowdSec
                        _crowdsec_unban(ip)
                        
                        # 2. Aggiorna stato nel DB a INACTIVE
                        from modules.persistence_mgr import db_update_ban_status
                        db_update_ban_status(ip, 'INACTIVE')
                        
                        # 3. Invia Alert Telegram di chiusura ciclo (se configurato)
                        try:
                            import yaml
                            with open('/opt/nanobot/nanobot_config.yaml', 'r') as cfg:
                                config = yaml.safe_load(cfg)
                            
                            if config.get('autonomous_defense', {}).get('notify_telegram', True):
                                from modules.telegram_alert import send_alert
                                
                                duration = ban.get('duration_minutes', 1440) // 60
                                msg = f"🟢 *Autonomous Defense: Ban Scaduto*\n"
                                msg += "━━━━━━━━━━━━━━━━━━━━\n"
                                msg += f"🌐 *IP:* `{ip}`\n"
                                msg += f"⏱️ *Durata:* {duration}h\n"
                                msg += f"📝 *Motivo:* {ban.get('reason', 'N/A')}\n"
                                if ban.get('actor_name'):
                                    msg += f"👤 *Attore:* `{ban['actor_name']}`\n"
                                msg += "\n✅ *Azione:* Unban automatico completato."
                                
                                send_alert(msg, silent=True) # Silent=True per non spammare
                        except Exception as e:
                            logging.error(f"[AUTO-UNBAN] Errore invio alert Telegram: {e}")
                            
                        unbanned_count += 1
                        print(f"[AUTO-UNBAN] ✅ IP {ip} sbloccato automaticamente (scaduto).")
                        
                except Exception as e:
                    logging.error(f"[AUTO-UNBAN] Errore processing ban {ban.get('ip')}: {e}")
                    continue
                    
        if unbanned_count > 0:
            print(f"[AUTO-UNBAN] Ciclo completato: {unbanned_count} IP sbloccati.")
            
    except Exception as e:
        import logging
        logging.error(f"[AUTO-UNBAN] Errore critico nel motore di unban: {e}")

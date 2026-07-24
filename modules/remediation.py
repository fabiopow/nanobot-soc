# /opt/nanobot/modules/remediation.py

import os
import signal
import logging
import time
import subprocess
import ipaddress

logger = logging.getLogger("nanobot.remediation")

# Processi che NON devono MAI essere terminati
CRITICAL_PROCESSES = {
    "systemd", "init", "sshd", "cron", "rsyslogd",
    "journald", "containerd", "dockerd", "kthreadd",
    "kworker", "ksoftirqd", "runc", "podman",
    "firewalld", "NetworkManager", "nanobot"
}

PROTECTED_USERS = {"root", "systemd-network", "systemd-resolve"}

def is_process_alive(pid):
    """ Verifica se il PID esiste ancora """
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False

def kill_process(pid):
    """ Termina un processo con escalation sicura """
    if not is_process_alive(pid):
        return True

    try:
        os.kill(pid, signal.SIGTERM)
        logger.warning(f"[REMEDIATION] SIGTERM inviato a PID {pid}")

        for _ in range(10):
            time.sleep(0.1)
            if not is_process_alive(pid):
                return True

        if is_process_alive(pid):
            os.kill(pid, signal.SIGKILL)
            logger.error(f"[REMEDIATION] SIGKILL forzato su PID {pid}")
            return True

    except Exception as e:
        logger.error(f"[REMEDIATION] Errore critico su PID {pid}: {e}")
        return False
    return False

def is_critical_process(proc):
    """ Determina se un processo è intoccabile """
    if not proc: return True

    name = proc.get("name", "")
    user = proc.get("user", "")
    pid = proc.get("pid")

    if pid == os.getpid():
        return True

    if name in CRITICAL_PROCESSES:
        return True

    if user in PROTECTED_USERS:
        return True

    if not proc.get("exe"):
        return True

    return False

def auto_remediate(process_list, risk_threshold=90):
    """ Esegue la pulizia dei processi malevoli """
    terminated = []
    if not process_list:
        return terminated

    for proc in process_list:
        pid = proc.get("pid")
        risk = proc.get("risk", 0)

        if pid is None or risk < risk_threshold:
            continue

        if is_critical_process(proc):
            logger.info(f"[REMEDIATION] Processo critico ignorato: PID {pid} ({proc.get('name')})")
            continue

        if kill_process(pid):
            terminated.append(proc)
            logger.info(f"[REMEDIATION] Neutralizzato con successo: PID {pid}")

    return terminated

# Wrapper per compatibilità con persona_cmd.py
def _get_process_info(pid):
    """Legge info processo da /proc/<pid>/. Ritorna None solo se il processo non esiste."""
    if not os.path.exists(f"/proc/{pid}"):
        return None
    try:
        proc_info = {"pid": pid}
        
        # Nome processo
        with open(f"/proc/{pid}/comm", "r") as f:
            proc_info["name"] = f.read().strip()
        
        # Executable path
        try:
            proc_info["exe"] = os.readlink(f"/proc/{pid}/exe")
        except:
            proc_info["exe"] = None
        
        # Utente (da /proc/<pid>/status)
        with open(f"/proc/{pid}/status", "r") as f:
            for line in f:
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                    import pwd
                    try:
                        proc_info["user"] = pwd.getpwuid(uid).pw_name
                    except:
                        proc_info["user"] = str(uid)
                    break
        
        return proc_info
    except Exception as e:
        logger.error(f"[REMEDIATION] Errore lettura info processo PID {pid}: {e}")
        return {"pid": pid, "name": "UNKNOWN", "user": "UNKNOWN", "exe": None}

def are_kill_process(pid, force=False):
    """ Termina un processo dato il PID con protezione processi critici """
    # Ottieni info processo
    proc_info = _get_process_info(pid)
    
    # Se non riesco a leggere il processo, procedi (potrebbe essere già morto)
    if not force and proc_info and is_critical_process(proc_info):
        # Processo critico: richiedi conferma
        from modules.persona_cmd import create_pending_action
        return create_pending_action("ARE_KILL", pid)
    
    # Processo non critico: procedi normalmente
    if kill_process(pid):
        return f"✅ Processo PID `{pid}` terminato con successo."
    return f"❌ Impossibile terminare il processo PID `{pid}`."

# === IMPLEMENTAZIONI REALI ARE (Action Request Engine) ===

def validate_ip(ip):
    """Valida che l'IP sia in formato corretto"""
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

def is_local_ip(ip):
    """Verifica se l'IP è nella rete locale (per evitare auto-blocco)"""
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private or ip_obj.is_loopback
    except Exception:
        return False

def are_block_ip(ip, target=None, duration="4h", reason="Nanobot ARE"):
    """
    Blocca un IP usando CrowdSec (metodo preferito) o iptables (fallback).
    
    Args:
        ip: IP da bloccare
        target: Opzionale, destinazione specifica (non usata con CrowdSec)
        duration: Durata del blocco (default: 4h)
        reason: Motivo del blocco (per audit)
    """
    if not validate_ip(ip):
        return f"❌ IP non valido: {ip}"
    
    # Sicurezza: non bloccare IP locali per errore
    if is_local_ip(ip):
        return f"⚠️ BLOCCO RIFIUTATO: {ip} è un IP locale/privato. Usa con cautela."
    
    try:
        # Tentativo 1: CrowdSec (metodo preferito)
        cmd = ["cscli", "decisions", "add", "--ip", ip, "--duration", duration, "--reason", reason]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        
        if result.returncode == 0:
            logger.warning(f"[ARE] IP {ip} bloccato via CrowdSec per {duration} - Motivo: {reason}")
            return (f"✅ IP `{ip}` bloccato con successo via CrowdSec.\n"
                    f"⏱️ Durata: {duration}\n"
                    f"📝 Motivo: {reason}\n\n"
                    f"Per rimuovere: `/confirm` con rollback o `cscli decisions delete --ip {ip}`")
        else:
            # Fallback: iptables
            logger.warning(f"[ARE] CrowdSec fallito per {ip} ({result.stderr.strip()}), tentativo iptables...")
            cmd_iptables = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
            result_ipt = subprocess.run(cmd_iptables, capture_output=True, text=True, timeout=5)
            
            if result_ipt.returncode == 0:
                logger.warning(f"[ARE] IP {ip} bloccato via iptables - Motivo: {reason}")
                return (f"✅ IP `{ip}` bloccato con successo via iptables (CrowdSec non disponibile).\n"
                        f"⚠️ Blocco permanente, rimuovere con: `iptables -D INPUT -s {ip} -j DROP`")
            else:
                return f"❌ Errore blocco IP {ip}: {result_ipt.stderr}"
    
    except subprocess.TimeoutExpired:
        return f"❌ Timeout durante il blocco di {ip}"
    except Exception as e:
        return f"❌ Errore critico blocco {ip}: {str(e)}"

def are_rollback(ip):
    """
    Rimuove il blocco di un IP da CrowdSec o iptables (incluso isolamento FORWARD).

    Args:
        ip: IP da sbloccare
    """
    if not validate_ip(ip):
        return f"❌ IP non valido: {ip}"

    try:
        # Tentativo 1: CrowdSec
        cmd = ["cscli", "decisions", "delete", "--ip", ip]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

        if result.returncode == 0 and "decision" in result.stdout.lower():
            logger.info(f"[ARE] IP {ip} sbloccato via CrowdSec")
            return f"✅ IP `{ip}` sbloccato con successo da CrowdSec."
        else:
            # Fallback: iptables (rimuove blocchi INPUT e regole di isolamento FORWARD)
            logger.info(f"[ARE] CrowdSec non ha decisioni per {ip}, tentativo pulizia iptables...")
            
            management_ip = "192.168.1.1"
            rules_to_remove = [
                ["iptables", "-D", "FORWARD", "-s", ip, "-d", management_ip, "-j", "ACCEPT"],
                ["iptables", "-D", "FORWARD", "-s", management_ip, "-d", ip, "-j", "ACCEPT"],
                ["iptables", "-D", "FORWARD", "-s", ip, "-j", "DROP"],
                ["iptables", "-D", "FORWARD", "-d", ip, "-j", "DROP"],
                ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
            ]
            
            removed_count = 0
            for rule in rules_to_remove:
                res = subprocess.run(rule, capture_output=True, text=True, timeout=5)
                if res.returncode == 0:
                    removed_count += 1
            
            if removed_count > 0:
                logger.info(f"[ARE] Rimosse {removed_count} regole iptables per {ip}")
                return f"✅ `{removed_count}` regole di blocco/isolamento rimosse per `{ip}`."
            else:
                return f"⚠️ Nessuna regola di blocco o isolamento trovata per `{ip}` (già sbloccato?)"

    except subprocess.TimeoutExpired:
        return f"❌ Timeout durante lo sblocco di {ip}"
    except Exception as e:
        return f"❌ Errore critico sblocco {ip}: {str(e)}"


def are_isolate_host(ip, management_ip="192.168.1.1", force=False):
    """
    Isola un host bloccando tutto il traffico tranne verso l'IP di management.
    Utile per contenere minacce interne senza perdere controllo.
    
    Args:
        ip: IP dell'host da isolare
        management_ip: IP del server di gestione (default: gateway)
    """
    if not validate_ip(ip):
        return f"❌ IP non valido: {ip}"
    
    if not validate_ip(management_ip):
        return f"❌ IP di management non valido: {management_ip}"

    # Sicurezza: non isolare mai l'IP di management o localhost
    protected_ips = {management_ip, "127.0.0.1", "::1"}
    if ip in protected_ips:
        return (f"⚠️ ISOLAMENTO RIFIUTATO: {ip} è l'IP di management o localhost. "
                f"Isolarlo taglierebbe fuori il SOC dal controllo dell'host.")
    

    # Check di raggiungibilità (ping) prima di isolare
    if not force:
        try:
            ping_result = subprocess.run(
                ["ping", "-c", "1", "-W", "2", ip],
                capture_output=True,
                text=True,
                timeout=5
            )
            if ping_result.returncode != 0:
                return (f"❌ Host `{ip}` non raggiungibile (ping fallito).\n"
                        f"L'host potrebbe non esistere o essere già offline.\n"
                        f"Usa `/isolate {ip} --force` per forzare l'isolamento.")
        except Exception as e:
            logger.warning(f"[ARE] Ping check fallito per {ip}: {e}")
            # Se il ping fallisce per errore, procediamo comunque

    try:
        # Regole iptables per isolamento
        # 1. Permetti traffico verso management (per controllo remoto)
        subprocess.run(["iptables", "-I", "FORWARD", "-s", ip, "-d", management_ip, "-j", "ACCEPT"],
                      capture_output=True, text=True, timeout=5)
        subprocess.run(["iptables", "-I", "FORWARD", "-s", management_ip, "-d", ip, "-j", "ACCEPT"],
                      capture_output=True, text=True, timeout=5)
        
        # 2. Blocca tutto il resto
        subprocess.run(["iptables", "-I", "FORWARD", "-s", ip, "-j", "DROP"],
                      capture_output=True, text=True, timeout=5)
        subprocess.run(["iptables", "-I", "FORWARD", "-d", ip, "-j", "DROP"],
                      capture_output=True, text=True, timeout=5)
        
        logger.warning(f"[ARE] Host {ip} isolato. Solo traffico verso {management_ip} permesso.")
        return (f"✅ Host `{ip}` isolato con successo.\n"
                f"🔒 Solo traffico verso management (`{management_ip}`) permesso.\n"
                "⚠️ Per rimuovere: usa rollback o rimuovi regole iptables manualmente.")
    
    except Exception as e:
        return f"❌ Errore isolamento host {ip}: {str(e)}"

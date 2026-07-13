# modules/service_manager.py
import subprocess
import re
from modules.healthcheck import run_healthcheck

SERVICES = {
    "nanobot": "nanobot.service",
    "dashboard": "nanobot-dashboard.service",
    "soc": "nanobot-soc.service",
    "xdr": "nanobot-xdr.service",
    "webhook": "nanobot-webhook.service"
}

def service_status(name):
    try:
        svc = SERVICES.get(name)
        if not svc:
            return {"status": "CRIT", "detail": "Servizio sconosciuto"}
        out = subprocess.check_output(["systemctl", "is-active", svc], stderr=subprocess.STDOUT).decode().strip()
        if out == "active": return {"status": "OK", "detail": "Attivo"}
        elif out == "inactive": return {"status": "WARN", "detail": "Inattivo"}
        else: return {"status": "CRIT", "detail": out}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def service_uptime(name):
    try:
        svc = SERVICES.get(name)
        if not svc: return {"status": "CRIT", "detail": "Servizio sconosciuto"}
        out = subprocess.check_output(["systemctl", "show", svc, "--property=ActiveEnterTimestamp"], stderr=subprocess.STDOUT).decode().strip()
        ts = out.split("=", 1)[1] if "=" in out else "N/A"
        return {"status": "OK", "detail": ts}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def service_usage(name):
    try:
        svc = SERVICES.get(name)
        if not svc: return {"status": "CRIT", "detail": "Servizio sconosciuto"}
        out = subprocess.check_output(["systemctl", "status", svc], stderr=subprocess.STDOUT).decode()
        cpu = re.search(r"CPU:\s+([0-9\.]+)s", out)
        mem = re.search(r"Memory:\s+([0-9\.]+)([GMK]?)", out)
        mem_val = mem.group(1) if mem else "N/A"
        mem_unit = mem.group(2) if mem else ""
        return {"status": "OK", "cpu": cpu.group(1) if cpu else "N/A", "mem": f"{mem_val}{mem_unit}"}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def service_logs(name, lines=30):
    try:
        svc = SERVICES.get(name)
        if not svc: return {"status": "CRIT", "detail": "Servizio sconosciuto"}
        out = subprocess.check_output(["journalctl", "-u", svc, "-n", str(lines), "--no-pager"], stderr=subprocess.STDOUT).decode()
        return {"status": "OK", "detail": out}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def restart_pipeline():
    try:
        # Nota: richiede permessi sudo configurati in /etc/sudoers per l'utente della dashboard
        subprocess.check_output(["sudo", "systemctl", "restart", "suricata"])
        subprocess.check_output(["sudo", "systemctl", "restart", "elasticsearch"])
        subprocess.check_output(["sudo", "systemctl", "restart", "nanobot-dashboard.service"])
        return {"status": "OK", "detail": "Pipeline Suricata -> Elastic -> Dashboard riavviata"}
    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def get_global_health():
    """Restituisce l'healthcheck globale mappato sui nomi dei servizi"""
    hc = run_healthcheck()
    return {
        "nanobot": hc["bot"]["status"],
        "dashboard": hc["dashboard"]["status"],
        "soc": hc["suricata"]["status"],
        "xdr": hc["elastic"]["status"],
        "webhook": "OK" # Fallback per webhook
    }

def service_restart(name):
    try:
        svc = SERVICES.get(name)
        if not svc:
            return {"status": "CRIT", "detail": "Servizio sconosciuto"}

        subprocess.check_output(["sudo", "systemctl", "restart", svc])
        return {"status": "OK", "detail": "Riavviato con successo"}

    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

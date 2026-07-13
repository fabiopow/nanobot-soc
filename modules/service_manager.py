# modules/service_manager.py
import subprocess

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

        out = subprocess.check_output(
            ["systemctl", "is-active", svc],
            stderr=subprocess.STDOUT
        ).decode().strip()

        if out == "active":
            return {"status": "OK", "detail": "Attivo"}
        elif out == "inactive":
            return {"status": "WARN", "detail": "Inattivo"}
        else:
            return {"status": "CRIT", "detail": out}

    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

def service_restart(name):
    try:
        svc = SERVICES.get(name)
        if not svc:
            return {"status": "CRIT", "detail": "Servizio sconosciuto"}

        subprocess.check_output(["sudo", "systemctl", "restart", svc])
        return {"status": "OK", "detail": "Riavviato con successo"}

    except Exception as e:
        return {"status": "CRIT", "detail": str(e)}

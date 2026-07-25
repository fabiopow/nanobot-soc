# /opt/nanobot/modules/sysmon_parser.py
import subprocess
import re
import xml.etree.ElementTree as ET

# ---------------------------
#  UTILS
# ---------------------------

def clean_xml(raw: str) -> str:
    """Rimuove caratteri invalidi che rompono il parser XML."""
    return raw.replace("\x00", "").strip()


def safe_get(ev: dict, key: str, default="N/A"):
    return ev.get(key, default)


def normalize_time(t: str) -> str:
    """Sysmon Linux usa TimeCreated SystemTime="...". Normalizziamo."""
    if not t:
        return "N/A"
    try:
        return t.split(".")[0].replace("T", " ")
    except:
        return t


# ---------------------------
#  PARSER PRINCIPALE
# ---------------------------

def get_sysmon_events(limit=20):
    """
    Estrae gli eventi Sysmon da journalctl, estrae XML, li converte in dict.
    """
    cmd = "journalctl -u sysmon.service -n 500 --no-pager"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)

    events = []
    xml_pattern = re.compile(r'(<Event>.*?</Event>)', re.DOTALL)

    for match in xml_pattern.finditer(result.stdout):
        try:
            xml_data = clean_xml(match.group(1))
            root = ET.fromstring(xml_data)

            ev = {}

            # ---- SYSTEM ----
            system = root.find(".//System")
            if system is not None:
                ev["EventID"] = safe_get(
                    {"EventID": system.findtext("EventID")}, "EventID"
                )
                tc = system.find(".//TimeCreated")
                if tc is not None:
                    ev["Time"] = tc.get("SystemTime")

            # ---- EVENT DATA ----
            for data in root.findall(".//Data"):
                name = data.get("Name")
                if name:
                    ev[name] = data.text

            events.append(ev)

        except Exception:
            continue

    # Filtra solo gli eventi rilevanti per la formattazione (1 e 3)
    # prima di applicare il limite, così il parametro N funziona come previsto.
    relevant_events = [ev for ev in events if ev.get("EventID") in ("1", "3")]
    return relevant_events[-limit:]


# ---------------------------
#  MITRE + RISK ENGINE
# ---------------------------

def mitre_tags(ev):
    tags = []

    # Process Creation
    if ev.get("EventID") == "1":
        img = ev.get("Image", "").lower()
        cmd = ev.get("CommandLine", "").lower()

        if any(x in img for x in ["python", "perl", "ruby", "php", "bash", "sh"]):
            tags.append("T1059")  # Command & Scripting Interpreter

        if "/tmp" in img or "/dev/shm" in img:
            tags.append("T1105")  # Ingress Tool Transfer

        if "curl" in cmd or "wget" in cmd:
            tags.append("T1105")

    # Network Connect
    if ev.get("EventID") == "3":
        tags.append("T1041")  # Exfiltration over C2

    return list(set(tags))


def risk_score(ev):
    score = 0

    # Process creation
    if ev.get("EventID") == "1":
        score += 10

    # Interpreter
    if any(x in safe_get(ev, "Image", "").lower() for x in ["python", "bash", "sh"]):
        score += 20

    # Path sospetti
    if "/tmp" in safe_get(ev, "Image", ""):
        score += 20

    # Network
    if ev.get("EventID") == "3":
        score += 15

    # MITRE
    score += len(mitre_tags(ev)) * 10

    return min(score, 100)


# ---------------------------
#  FORMATTER SOC-GRADE
# ---------------------------

def format_sysmon_events(events):
    if not events:
        return "🤷 Nessun evento Sysmon recente (Process Creation o Network) trovato negli ultimi log." 

    out = []

    for ev in events:
        eid = ev.get("EventID")
        time = normalize_time(ev.get("Time", ""))

        if eid == "1":  # Process Creation
            out.append(
                f"🕒 `{time}` — **Process Creation** (EventID 1)\n"
                f"🧬 PID: `{safe_get(ev, 'ProcessId')}` | PPID: `{safe_get(ev, 'ParentProcessId')}`\n"
                f"🛡️ Parent: `{safe_get(ev, 'ParentImage')}`\n"
                f"🚀 Image: `{safe_get(ev, 'Image')}`\n"
                f"⌨️ CMD: `{safe_get(ev, 'CommandLine')}`\n"
                f"📌 MITRE: `{', '.join(mitre_tags(ev)) or 'None'}`\n"
                f"🔥 RISK SCORE: **{risk_score(ev)} / 100**"
            )

        elif eid == "3":  # Network Connect
            out.append(
                f"🕒 `{time}` — **Network Connection** (EventID 3)\n"
                f"🌐 Process: `{safe_get(ev, 'Image')}`\n"
                f"🔗 {safe_get(ev, 'SourceIp')}:{safe_get(ev, 'SourcePort')} ➜ "
                f"{safe_get(ev, 'DestinationIp')}:{safe_get(ev, 'DestinationPort')}\n"
                f"📌 MITRE: `{', '.join(mitre_tags(ev)) or 'None'}`\n"
                f"🔥 RISK SCORE: **{risk_score(ev)} / 100**"
            )

    return "\n\n".join(out)


# ---------------------------
#  ENTRYPOINT PER NANOBOT
# ---------------------------

def sysmon_last_handler(parts):
    events = get_sysmon_events(limit=20)
    return format_sysmon_events(events)

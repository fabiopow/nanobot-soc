# /opt/nanobot/modules/sentinel_engine.py

import re
import subprocess
import json
import logging
import time
import os
from enum import Enum
from dataclasses import dataclass, field
from typing import List, Dict, Tuple

# ============================================================
#  CONFIGURAZIONE & MAPPING
# ============================================================

MITRE_MAP = {
    "tmp_exec": ["T1059", "T1105"],         # Command/Scripting + Ingress Tool Transfer
    "shm_exec": ["T1059", "T1027"],         # Obfuscated Files / Memory Execution
    "sysmon_high_risk": ["T1055", "T1106"], # Process Injection / Native API
}

@dataclass
class SentinelStats:
    suspicious_processes: List[Dict] = field(default_factory=list)
    sysmon_events: List[Dict] = field(default_factory=list)
    risk_score: int = 0
    mitre_tags: List[str] = field(default_factory=list)
    osquery_latency_ms: int = 0
    sysmon_latency_ms: int = 0
    status: str = "CLEAN"  # CLEAN / SUSPICIOUS / CRITICAL

class SentinelState(Enum):
    CLEAN = 0
    SUSPICIOUS = 1
    CRITICAL = 2
    UNKNOWN = 3

# ============================================================
#  OSQUERY WRAPPER
# ============================================================

def run_osquery(query: str) -> Tuple[List[Dict], int]:
    start = time.time()
    try:
        result = subprocess.check_output(
            ["osqueryi", "--json", query],
            stderr=subprocess.DEVNULL,
            timeout=15
        )
        latency = int((time.time() - start) * 1000)
        return json.loads(result), latency
    except Exception as e:
        logging.error(f"[SENTINEL] Osquery error: {e}")
        return [], -1

# ============================================================
#  SYSMON VIA SYSLOG (XML embedded)
# ============================================================

def run_sysmon_query(limit: int = 30) -> Tuple[List[Dict], int]:
    """
    Legge eventi Sysmon dal syslog (XML embedded).
    Estrae EventID, Level e Image con regex robuste.
    Converte il Level Sysmon (1=critico, 4=info) in un risk score 0–100.
    """
    start = time.time()
    events: List[Dict] = []

    try:
        cmd = f"grep -i 'sysmon:' /var/log/syslog | tail -n {limit}"
        raw_output = subprocess.check_output(
            cmd,
            shell=True,
            stderr=subprocess.DEVNULL
        ).decode("utf-8", errors="ignore")

        for line in raw_output.splitlines():
            if not line.strip():
                continue

            event_id = re.search(r"<EventID>(\d+)</EventID>", line)
            level = re.search(r"<Level>(\d+)</Level>", line)
            image = re.search(r'<Data Name="Image">(.*?)</Data>', line)

            if not event_id:
                continue

            sysmon_level = int(level.group(1)) if level else 4

            if sysmon_level <= 2:
                risk_score = 90
            elif sysmon_level == 3:
                risk_score = 40
            else:
                risk_score = 10

            events.append({
                "id": event_id.group(1),
                "risk": risk_score,
                "image": image.group(1) if image else "unknown"
            })

        latency = int((time.time() - start) * 1000)
        return events, latency

    except Exception as e:
        logging.error(f"[SENTINEL] Sysmon Syslog Error: {e}")
        return [], -1

# ============================================================
#  RISK SCORING
# ============================================================

def compute_risk(processes: List[Dict], sysmon_events: List[Dict]) -> Tuple[int, List[str]]:
    score = 0
    tags: List[str] = []

    has_tmp = any((p.get("path", "") or "").startswith("/tmp/") for p in processes)
    has_shm = any((p.get("path", "") or "").startswith("/dev/shm/") for p in processes)

    if has_tmp or has_shm:
        score += 45
        if has_tmp:
            tags.extend(MITRE_MAP["tmp_exec"])
        if has_shm:
            tags.extend(MITRE_MAP["shm_exec"])

    high_risk = [ev for ev in sysmon_events if ev.get("risk", 0) >= 70]
    if high_risk:
        score += 55
        tags.extend(MITRE_MAP["sysmon_high_risk"])

    score = min(score, 100)
    tags = sorted(list(set(tags)))

    return score, tags

# ============================================================
#  CORE: SENTINEL SCAN
# ============================================================

def sentinel_scan() -> Tuple[str, SentinelStats]:
    query_proc = """
        SELECT pid, name, cmdline, path
        FROM processes
        WHERE path LIKE '/tmp/%' OR path LIKE '/dev/shm/%';
    """
    suspicious, osq_latency = run_osquery(query_proc)

    sysmon_events, sys_latency = run_sysmon_query()

    risk, mitre_tags = compute_risk(suspicious, sysmon_events)

    if risk >= 80:
        status = "CRITICAL"
    elif risk >= 40:
        status = "SUSPICIOUS"
    else:
        status = "CLEAN"

    stats = SentinelStats(
        suspicious_processes=suspicious,
        sysmon_events=sysmon_events,
        risk_score=risk,
        mitre_tags=mitre_tags,
        osquery_latency_ms=osq_latency,
        sysmon_latency_ms=sys_latency,
        status=status
    )

    report = build_report(stats)
    return report, stats

# ============================================================
#  REPORT BUILDER
# ============================================================

def build_report(stats: SentinelStats) -> str:
    emojis = {"CLEAN": "🛡️", "SUSPICIOUS": "🟡", "CRITICAL": "🚨"}
    header = f"{emojis[stats.status]} **SENTINEL XDR STATUS: {stats.status}**"

    lines: List[str] = [header, "━━━━━━━━━━━━━━━━━━━━━━━━"]

    if stats.suspicious_processes:
        lines.append("⚠️ **Processi Volatili Rilevati:**")
        for p in stats.suspicious_processes[:3]:
            name = p.get("name", "unknown")
            pid = p.get("pid", "?")
            lines.append(f"• `{name}` (PID: {pid})")
    else:
        lines.append("✅ **Processes**: No suspicious volatile execution")

    critical_ev = [ev for ev in stats.sysmon_events if ev.get("risk", 0) >= 70]
    if critical_ev:
        lines.append(f"⚠️ **Kernel**: {len(critical_ev)} eventi Sysmon ad alto rischio")
    else:
        lines.append("✅ **Kernel**: No critical Sysmon events")

    lines.append(f"\n🔥 **Risk Score**: `{stats.risk_score}/100`")
    if stats.mitre_tags:
        lines.append(f"🧩 **MITRE**: `{', '.join(stats.mitre_tags)}`")

    lines.append(f"\n⏱️ `Osq: {stats.osquery_latency_ms}ms | Sys: {stats.sysmon_latency_ms}ms`")

    return "\n".join(lines)

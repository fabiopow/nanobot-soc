import ipaddress
import logging
from collections import Counter
import requests
import urllib3

from modules.secret_loader import get_elastic_pass, get_elastic_url, get_elastic_user

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
logger = logging.getLogger(__name__)


def _elastic_search_url():
    raw_url = (get_elastic_url() or "https://127.0.0.1:9200").rstrip("/")
    if raw_url.endswith("/_search"):
        return raw_url
    return f"{raw_url}/_search"


def _wazuh_search_url():
    raw_url = (get_elastic_url() or "https://127.0.0.1:9200").rstrip("/")
    base = raw_url[:-8] if raw_url.endswith("/_search") else raw_url
    return f"{base}/wazuh-*/_search"


def query_vulnerability_hits(ip=None, agent_id=None, size=100):
    must = [{"match": {"rule.groups": "vulnerability-detector"}}]
    if ip:
        must.append({"match": {"agent.ip": str(ip)}})
    if agent_id:
        must.append({"match": {"agent.id": str(agent_id)}})

    payload = {
        "size": size,
        "query": {"bool": {"must": must}},
        "sort": [{"@timestamp": {"order": "desc"}}],
    }

    url = _wazuh_search_url()
    auth = (get_elastic_user(), get_elastic_pass())

    resp = requests.post(
        url,
        json=payload,
        auth=auth,
        verify=False,
        timeout=15,
        proxies={"http": None, "https": None},
    )
    resp.raise_for_status()
    data = resp.json()
    hits = data.get("hits", {}).get("hits", [])
    total_raw = data.get("hits", {}).get("total", 0)
    total = total_raw.get("value", 0) if isinstance(total_raw, dict) else int(total_raw or 0)
    return total, hits


def get_wazuh_vulnerabilities(ip):
    try:
        total, hits = query_vulnerability_hits(ip=ip, size=100)
        if total == 0 or not hits:
            return ""

        sev, pkg, cves = Counter(), Counter(), set()
        for h in hits:
            v = h.get("_source", {}).get("data", {}).get("vulnerability", {})
            sev[v.get("severity", "Unknown")] += 1
            pkg[v.get("package", {}).get("name", "Unknown")] += 1
            c = v.get("cve", "Unknown")
            if c and c != "Unknown":
                cves.add(c)

        rep = "🛡️ **Vulnerabilità Pacchetti (Wazuh)**\n━━━━━━━━━━━━━━━━━━\n"
        icons = {
            "Critical": "🔴",
            "High": "🟠",
            "Medium": "🟡",
            "Low": "🟢",
            "Unknown": "⚪",
        }
        for k in ["Critical", "High", "Medium", "Low", "Unknown"]:
            if sev[k] > 0:
                rep += f"{icons[k]} {k}: **{sev[k]}**\n"

        rep += "\n📦 **Top Pacchetti Vulnerabili:**\n"
        for k, v in pkg.most_common(5):
            rep += f"• `{k}` ({v} alert)\n"

        return rep + f"\n🔢 CVE uniche (ultimi 100): **{len(cves)}** (Totale: {total})\n\n"
    except Exception as exc:
        logger.warning("Errore recupero vulnerabilità Wazuh per IP %s: %s", ip, exc)
        return ""


def is_private_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False

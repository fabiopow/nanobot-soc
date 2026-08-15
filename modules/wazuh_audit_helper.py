import requests, urllib3, ipaddress
from collections import Counter
import os
urllib3.disable_warnings()

def get_wazuh_vulnerabilities(ip):
    try:
        r = requests.post("https://localhost:9200/_search", json={"size":100, "query":{"bool":{"must":[{"match":{"agent.ip":ip}}, {"match":{"rule.groups":"vulnerability-detector"}}]}}, "sort":[{"@timestamp":{"order":"desc"}}]}, auth=("elastic", os.environ.get("ELASTIC_PASS", "changeme")), verify=False, timeout=15, proxies={"http":None, "https":None})
        r.raise_for_status()
        hits = r.json()["hits"]["hits"]
        total = r.json()["hits"]["total"]["value"]
        if total == 0 or not hits: return ""
        sev, pkg, cves = Counter(), Counter(), set()
        for h in hits:
            v = h.get("_source",{}).get("data",{}).get("vulnerability",{})
            sev[v.get("severity","Unknown")] += 1
            pkg[v.get("package",{}).get("name","Unknown")] += 1
            c = v.get("cve","Unknown")
            if c != "Unknown": cves.add(c)
        rep = "🛡️ **Vulnerabilità Pacchetti (Wazuh)**\n━━━━━━━━━━━━━━━━━━\n"
        for k in ["Critical","High","Medium","Low","Unknown"]:
            if sev[k]>0: rep += f"{'🔴' if k=='Critical' else '🟠' if k=='High' else '🟡' if k=='Medium' else '🟢' if k=='Low' else '⚪'} {k}: **{sev[k]}**\n"
        rep += "\n📦 **Top Pacchetti Vulnerabili:**\n"
        for k,v in pkg.most_common(5): rep += f"• `{k}` ({v} alert)\n"
        return rep + f"\n🔢 CVE uniche (ultimi 100): **{len(cves)}** (Totale: {total})\n\n"
    except: return ""

def is_private_ip(ip):
    try: return ipaddress.ip_address(ip).is_private
    except: return False

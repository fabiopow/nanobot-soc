import datetime

# ---------------------------------------------------------
# MAPPE DI ARRICCHIMENTO
# ---------------------------------------------------------

MITRE_MAP = {
    "ET SCAN": "T1046 — Network Service Discovery",
    "ET POLICY": "T1071 — Application Layer Protocol",
    "ET EXPLOIT": "T1203 — Exploitation for Client Execution",
    "ET CNC": "T1105 — Ingress Tool Transfer",
    "ET TROJAN": "T1059 — Command and Scripting Interpreter",
}

AGENT_MAP = {
    "192.168.1.10": "fabiopow-lab",
    "192.168.1.52": "wazuh-manager",
    "192.168.1.155": "ubuntu-agent-lab"
}

class AlertFormatter:
    def __init__(self, alerting_config):
        self.config = alerting_config
        self.templates = alerting_config.get_templates()

    def _get_template(self, category):
        if category in self.templates:
            return self.templates[category]
        return self.templates.get("default", "{severity} {category} {rule_description}")

def format_event(self, event, category, severity, rule_name):
        template = self._get_template(category)

        # ---------------------------------------------------------
        # NORMALIZZAZIONE CAMPI SURICATA / ECS
        # ---------------------------------------------------------
        src_ip = (
            event.get("src_ip")
            or event.get("source", {}).get("ip")
            or event.get("flow", {}).get("src_ip")
            or "N/A"
        )

        dst_ip = (
            event.get("dest_ip")
            or event.get("destination", {}).get("ip")
            or event.get("flow", {}).get("dest_ip")
            or "N/A"
        )

        rule_description = (
            event.get("signature")
            or event.get("alert", {}).get("signature")
            or event.get("rule", {}).get("description")
            or "N/A"
        )

        # Estrazione SNI o DNS Query (fondamentale per evitare unknown)
        # Cerchiamo live03p-col.msf.cdn.mediaset.net che vedo nel tuo log
        target_info = (
            event.get("tls", {}).get("sni")
            or event.get("dns", {}).get("query", {}).get("name")
            or event.get("http", {}).get("hostname")
            or "N/A"
        )

        # MITRE automatico
        mitre = "N/A"
        for key, val in MITRE_MAP.items():
            if key in rule_description:
                mitre = val
                break

        # GeoIP / ASN
        geo = event.get("geoip", {})
        country = geo.get("country_name") or event.get("source", {}).get("geo", {}).get("country_name") or "N/A"
        asn = event.get("asn") or event.get("source", {}).get("as", {}).get("organization", {}).get("name") or "N/A"

        # Agent mapping (Usiamo fabiopow se presente nel log)
        agent_name = (
            event.get("agent", {}).get("name")
            or event.get("host", {}).get("name")
            or AGENT_MAP.get(dst_ip)
            or "fabiopow-lab" # Fallback più carino di unknown
        )

        # ---------------------------------------------------------
        # COSTRUZIONE DATASET
        # ---------------------------------------------------------
        data = {
            "severity": severity.upper(),
            "category": category,
            "rule_name": rule_name,
            "timestamp": event.get("timestamp", datetime.datetime.utcnow().isoformat()),
            "agent_name": agent_name,
            "rule_description": rule_description,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "target": target_info,  # <--- Questo popola il campo che prima era unknown
            "country": country,
            "asn": asn,
            "mitre": mitre,
            "app_proto": event.get("app_proto", "N/A"),
            "details": event.get("alert", {}).get("category", "N/A")
        }

        # Pulizia N/A: se un campo è N/A, proviamo a non renderlo orrendo
        for key in data:
            if data[key] == "N/A":
                data[key] = "—"

        try:
            message = template.format(**data)
        except Exception as e:
            message = f"⚠️ <b>Alert SOC</b>\n{rule_description}\nTarget: {target_info}"

        return message

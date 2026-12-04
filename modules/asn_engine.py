# modules/asn_engine.py

from typing import Dict, Any
from modules.asn import asn_lookup
from modules.whois_engine import run_whois

# Utility per le bandiere (Sincronizzata con nanobot.py)
def _get_flag(code: str) -> str:
    if not code or code in ["N/A", "UN", "UNKNOWN"]:
        return "🌐"
    return "".join(chr(127397 + ord(c)) for c in code.upper())

def _format_country(asn_data: dict) -> str:
    """Logica Anycast-Resilient per la visualizzazione del paese"""
    as_num = asn_data.get('asn')
    raw_country = asn_data.get('country') or asn_data.get('country_asn')
    
    if raw_country == "UN" or (as_num in [13335, 15169] and not raw_country):
        return "🌐 `Global Anycast`"
    
    if not raw_country or raw_country == "N/A":
        return "🏳️ `N/A`"
        
    flag = _get_flag(raw_country)
    return f"{flag} `{raw_country}`"

def _fallback_prefix_registry(ip: str, asn: dict) -> dict:
    prefix = asn.get("prefix")
    registry = asn.get("registry")

    if prefix and registry:
        return asn

    who = run_whois(ip)
    if not who:
        return asn

    if not prefix:
        try:
            for line in who.splitlines():
                if "NetRange:" in line or "inetnum:" in line:
                    rng = line.split(":", 1)[1].strip()
                    asn["prefix"] = rng
                    break
        except:
            pass

    if not registry:
        for r in ["ARIN", "RIPE", "APNIC", "LACNIC", "AFRINIC"]:
            if r in who:
                asn["registry"] = r
                break
    return asn

def _compute_confidence(asn: dict) -> dict:
    infra = (asn.get("infrastructure") or "").upper()
    conf = "LOW"
    reasons = []

    if infra in ("VPN", "VPN / ANON", "ANON"):
        conf = "HIGH"
        reasons.append("Infrastruttura VPN / anonimizzante.")
    elif infra in ("HOSTING",):
        conf = "MEDIUM"
        reasons.append("Infrastruttura hosting/datacenter.")
    elif infra in ("CLOUD", "CDN"):
        conf = "LOW"
        reasons.append("Infrastruttura cloud/CDN multi-tenant.")
    elif infra in ("ISP", "ISP_NAT", "RESIDENTIAL_ISP"):
        conf = "LOW"
        reasons.append("ASN consumer/residenziale, bassa attribuibilità.")
    else:
        reasons.append("Nessun indicatore di attribuibilità forte.")

    return {"confidence": conf, "reasons": reasons}

def _build_risk(asn: Dict[str, Any]) -> Dict[str, Any]:
    infra = (asn.get("infrastructure") or "").upper()
    score, level, reasons = 0, "LOW", []

    if infra in ("VPN / ANON", "VPN", "ANON"):
        score, level = 8, "HIGH"
        reasons.append("Infrastruttura VPN / anonimizzante.")
    elif infra in ("HOSTING",):
        score, level = 7, "MEDIUM"
        reasons.append("Infrastruttura hosting/datacenter, facilmente riutilizzabile.")
    elif infra in ("CLOUD", "CDN"):
        score, level = 5, "MEDIUM"
        reasons.append("Infrastruttura cloud/CDN multi-tenant.")
    elif infra in ("RESIDENTIAL_ISP", "ISP", "ISP_NAT"):
        score, level = 3, "LOW"
        reasons.append("ASN di ISP/residenziale, bassa attribuibilità.")
    
    if not reasons:
        reasons.append("Nessuna evidenza specifica di rischio dall'ASN.")

    return {"level": level, "score": score, "reasons": reasons}

def _build_graph(ip: str, asn: Dict[str, Any]) -> str:
    country_str = _format_country(asn).replace("`", "") # Pulito per il grafo
    
    lines = [
        f"IP `{ip}`",
        f"  ├── ASN: `{asn.get('asn', 'N/A')}`",
        f"  ├── Org: `{asn.get('org', 'N/A')}`",
        f"  ├── Country: {country_str}",
        f"  ├── Prefix: `{asn.get('prefix', 'N/A')}`",
        f"  ├── Infra: `{asn.get('infrastructure', 'UNKNOWN')}`",
        f"  └── Registry: `{asn.get('registry', 'N/A')}`"
    ]
    return "\n".join(lines)

def run_asn(ip: str) -> str:
    asn = asn_lookup(ip)
    if not asn:
        return f"❌ Nessuna informazione ASN trovata per `{ip}`."

    asn = _fallback_prefix_registry(ip, asn)
    confidence = _compute_confidence(asn)
    risk = _build_risk(asn)
    
    country_display = _format_country(asn)
    
    lines = []
    lines.append("🏢 *ASN Summary*")
    lines.append(f"- IP: `{ip}`")
    lines.append(f"- ASN: `{asn.get('asn', 'N/A')}`")
    lines.append(f"- Org: `{asn.get('org', 'N/A')}`")
    lines.append(f"- Country: {country_display}")
    lines.append(f"- Prefix: `{asn.get('prefix', 'N/A')}`")
    lines.append(f"- Registry: `{asn.get('registry', 'N/A')}`")
    lines.append(f"- Infrastructure Type: `{asn.get('infrastructure', 'UNKNOWN')}`")
    lines.append(f"- Source: `{asn.get('source', 'Local-DB')}`")

    lines.append("\n🔥 *ASN Risk Engine*")
    risk_icon = "✅" if risk['level'] == "LOW" else "⚠️" if risk['level'] == "MEDIUM" else "🚨"
    lines.append(f"- Rischio stimato: {risk_icon} {risk['level']}")
    lines.append(f"- Score interno: `{risk['score']}`")
    for r in risk["reasons"]:
        lines.append(f"  • {r}")

    lines.append("\n🎯 *IOC Confidence*")
    lines.append(f"- Confidence: `{confidence['confidence']}`")
    for r in confidence["reasons"]:
        lines.append(f"  • {r}")

    lines.append("\n📝 *ASN Narrative*")
    narrative = asn.get("narrative")
    if narrative:
        lines.append(f"_{narrative.strip()}_")
    else:
        lines.append(f"_L'ASN {asn.get('asn')} ({asn.get('org')}) è classificato come {asn.get('infrastructure')}. Profilo neutro._")

    lines.append("\n🌐 *ASN Graph*")
    lines.append(_build_graph(ip, asn))

    lines.append("\n📄 *ASN Raw Data*")
    lines.append("```")
    for k, v in asn.items():
        lines.append(f"{k}: {v}")
    lines.append("```")

    return "\n".join(lines)

# ---------------------------------------------------------
# ASN LOOKUP ENGINE (LOCAL DB)
# ---------------------------------------------------------
import maxminddb

ASN_DB = "/opt/nanobot/data/GeoLite2-ASN.mmdb"

try:
    reader_asn = maxminddb.open_database(ASN_DB)
except Exception as e:
    # Un log veloce in console aiuta il debugging se il file sparisce
    print(f"⚠️ Errore critico: Impossibile caricare {ASN_DB} - {e}")
    reader_asn = None

def lookup_asn(ip: str) -> str:
    """
    Lookup ultra-veloce per task di background.
    Restituisce solo il numero ASN (es. '13335') o None.
    Nessuna rete, nessun timeout, nessun crash.
    """
    if not reader_asn:
        return None
    try:
        data = reader_asn.get(ip)
        if data:
            asn_num = data.get("autonomous_system_number")
            return str(asn_num) if asn_num else None
    except Exception:
        pass
    return None

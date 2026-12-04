# ---------------------------------------------------------
# OSINT MODULE (ENTERPRISE+ RESILIENT, IBRIDO FULL)
# ---------------------------------------------------------
# - Usa SEMPRE i dati interni di /analizza
# - Arricchisce SEMPRE con OSINT esterno (GeoIP/ASN/WHOIS/RDNS)
# - Non propaga mai eccezioni verso l’esterno
# - Compatibile con format_osint() e dispatcher attuale
# ---------------------------------------------------------
import socket
import subprocess
from typing import Dict, Any, List, Optional
from modules.osint_cache_manager import get_cached, set_cached

try:
    import requests
except Exception:
    requests = None

# ---------------------------------------------------------
# HELPERS
# ---------------------------------------------------------
def _safe_get(d, key, default=None):
    if not isinstance(d, dict):
        return default
    return d.get(key, default)

def _merge_dict(base: Dict[str, Any], extra: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(base, dict):
        base = {}
    if not isinstance(extra, dict):
        return base
    merged = dict(base)
    for k, v in extra.items():
        if k not in merged or merged[k] in (None, "", "N/A"):
            merged[k] = v
    return merged

def _normalize_patterns(patterns: List[str]) -> List[str]:
    """Rimuove punti finali, spazi superflui e duplicati preservando l’ordine."""
    seen = set()
    normalized: List[str] = []

    for p in patterns or []:
        if not p:
            continue
        p_clean = p.strip()
        while p_clean.endswith("."):
            p_clean = p_clean[:-1].rstrip()
        if not p_clean:
            continue
        if p_clean not in seen:
            seen.add(p_clean)
            normalized.append(p_clean)

    return normalized

# ---------------------------------------------------------
# INFRASTRUTTURA
# ---------------------------------------------------------
def _infer_infra_from_rdns(rdns: Optional[str]) -> str:
    if not rdns:
        return "UNKNOWN"
    r = rdns.lower()

    if "tor-exit" in r or ("tor" in r and "exit" in r):
        return "TOR EXIT"

    if any(x in r for x in ["vpn", "proxy"]):
        return "VPN / PROXY"

    if any(x in r for x in ["google", "amazonaws", "cloudflare", "azure", "digitalocean", "linode", "gcloud"]):
        return "CLOUD"

    if "cdn" in r:
        return "CDN"

    if any(x in r for x in ["dynamic", "pool", "pppoe", "dsl", "fibra", "adsl"]):
        return "RESIDENTIAL"

    return "UNKNOWN"


# ---------------------------------------------------------
# NOISE OSINT
# ---------------------------------------------------------

def _compute_noise_level(infra: str, suri: dict) -> str:
    cats = _safe_get(suri, "categories", {}) or {}

    if infra == "CLOUD":
        return "Alto (cloud con attività osservata)" if cats else "Medio (cloud generico, possibile rumore)"

    if infra == "CDN":
        return "Alto (nodo CDN, traffico eterogeneo)"

    if infra == "RESIDENTIAL":
        return "Medio (endpoint residenziale con eventi)" if cats else "Basso (endpoint residenziale senza eventi)"

    if infra in ("VPN / PROXY", "TOR EXIT"):
        return "Alto (endpoint di transito con attività osservata)" if cats else "Medio (endpoint di transito, possibile rumore)"

    if cats:
        return "Medio (attività osservata, infrastruttura generica)"

    return "Sconosciuto (nessun evento osservato)"

def _detect_bad_actor(org: str, rdns: str, patterns: list) -> bool:
    """Euristica per identificare scanner industriali incrociando ASN e RDNS."""
    full_text = f"{org} {rdns} {' '.join(patterns)}".upper()
    return any(word in full_text for word in BAD_WORDS)

def _detect_commercial_vpn(org: str, rdns: str) -> Optional[str]:
    """Ritorna il nome della VPN se identificata via ASN/RDNS, altrimenti None."""
    full_info = f"{org} {rdns}".upper()
    for provider, keywords in VPN_PROVIDERS.items():
        if any(key in full_info for key in keywords):
            return provider
    return None

# ---------------------------------------------------------
# RISK SCORE NARRATIVO
# ---------------------------------------------------------
def _compute_risk_label(infra: str, noise: str, suri: dict, patterns: List[str], org: str = "", rdns: str = "") -> str:
    cats = [c.upper() for c in (_safe_get(suri, "categories", {}) or {}).keys()]
    is_scanner = _detect_bad_actor(org, rdns, patterns)

    # 1. LIVELLO CRITICO: Log locali confermano attacchi gravi
    if any(c in ("MALWARE", "EXPLOIT") for c in cats):
        return "Critico – IP associato a tentativi di exploit/malware su infrastruttura esposta."

    # 2. LIVELLO ELEVATO: Scanner via Intelligence o Log locali
    if is_scanner or "SCAN" in cats:
        return "Elevato – IP identificato come Scanner/Recon tramite Intelligence o locale."

    # 3. LIVELLO ELEVATO: Transito + Eventi (qualsiasi evento, anche minore)
    if infra in ("TOR EXIT", "VPN / PROXY") and cats:
        return "Elevato – endpoint di transito con eventi di sicurezza osservati."

    # 4. LIVELLO MODERATO: Transito SILENZIOSO (Niente log, ma è TOR/VPN)
    # Spostato qui per garantire che TOR non sia mai "Verde"
    if infra in ("TOR EXIT", "VPN / PROXY"):
        return "Moderato – endpoint di transito noto; monitorare per possibile uso improprio o evasione."

    # 5. LIVELLO MODERATO: Cloud + Eventi
    if infra == "CLOUD" and cats:
        return "Moderato – infrastruttura cloud con eventi di sicurezza osservati."

    # 6. LIVELLO BASSO: Solo per infrastrutture standard senza log e senza pattern malevoli
    if not cats and not is_scanner:
        return "Basso – nessun evento di sicurezza osservato, profilo OSINT neutro."

    return "Moderato – attività osservata su infrastruttura generica."

# ---------------------------------------------------------
# PROFILO COMPORTAMENTALE
# ---------------------------------------------------------
def _build_behavior_profile(infra: str, rdns: str, scan: dict, suri: dict, patterns: List[str]) -> str:
    cats = _safe_get(suri, "categories", {}) or {}
    open_ports = sorted([int(p) for p, s in (scan or {}).items() if str(s).lower() == "open"])
    pats = ", ".join(_normalize_patterns(patterns or []))

    if infra == "TOR EXIT":
        return "Comportamento tipico di nodo di transito anonimo: traffico eterogeneo, non attribuibile all’origine reale."

    if infra == "VPN / PROXY":
        return "Comportamento coerente con endpoint di transito VPN/proxy: possibile instradamento di traffico di terzi."

    if infra == "CLOUD":
        if open_ports:
            return f"Comportamento compatibile con workload applicativi su cloud (porte aperte: {', '.join(map(str, open_ports))})."
        return "Comportamento compatibile con automazione o servizi non esposti su infrastruttura cloud."

    if infra == "CDN":
        return "Comportamento tipico di nodo CDN: traffico distribuito, non riconducibile a un singolo host applicativo."

    if infra in ("RESIDENTIAL", "ISP / CONSUMER"):
        if cats:
            return "Comportamento potenzialmente anomalo per endpoint consumer, con eventi di sicurezza osservati."
        return "Comportamento coerente con endpoint consumer senza eventi di sicurezza rilevanti."

    if pats:
        return f"Comportamento OSINT caratterizzato da: {pats}."
    return "Comportamento OSINT privo di elementi distintivi, profilo neutro."

# ---------------------------------------------------------
# IMPLICAZIONI PER IL SOC (V3.4 - VPN COMMERCIALI & SILENT MODE)
# ---------------------------------------------------------
def _build_soc_implications(infra: str, risk_label: str) -> str:
    risk_l = (risk_label or "").lower()

    # Identifichiamo se il verdetto è "Moderato" (triggerato dalla natura dell'infra senza log locali)
    is_silent = "monitorare" in risk_l or "silenzioso" in risk_l

    if "TOR EXIT" in infra:
        if is_silent:
            return ("Nodo TOR Exit attualmente 'silenzioso'. Non bloccare, ma monitorare i tentativi di "
                    "autenticazione e le query DNS verso domini interni. L'assenza di log Suricata "
                    "non esclude attività di crawling o reconnaissance a basso volume.")
        return ("Non attribuire direttamente il traffico a questo IP: è un nodo di uscita TOR. "
                "Correlare sempre con altri indicatori (User-Agent, JA3 fingerprint) e contesto applicativo.")

    if "COMMERCIAL VPN" in infra:
        # Recupera il nome del provider se presente nella stringa infra (es. "COMMERCIAL VPN (NORDVPN)")
        provider = infra.split('(')[-1].replace(')', '') if '(' in infra else "noto"
        return (f"IP appartenente al provider VPN commerciale {provider}. Verificare se l'accesso rispetta "
                "le policy aziendali (Geo-fencing) e controllare eventuali pattern di 'Impossible Travel' "
                "(cambio IP geografico troppo rapido per lo stesso utente).")

    if "VPN" in infra or "PROXY" in infra:
        if is_silent:
            return ("L'IP è un endpoint VPN/Proxy generico senza alert recenti. Verificare se l'accesso è coerente "
                    "con la geolocalizzazione attesa dei dipendenti o se indica un tentativo di bypass.")
        return ("Considerare l’IP come nodo di transito: l’utente reale è a monte della VPN/proxy. "
                "Usare log di autenticazione e analizzare eventuali header X-Forwarded-For per l’attribuzione.")

    if infra == "CLOUD":
        return ("Correlare gli eventi con il contesto applicativo: gli IP cloud possono ospitare sia servizi legittimi "
                "sia automazioni malevole. Valutare pattern temporali e volumetrici per distinguere bot da utenti.")

    if infra == "CDN":
        return ("Non interpretare il traffico come proveniente da un singolo host: i nodi CDN servono molti clienti simultaneamente. "
                "Correlare con Host Header, SNI e log del Web Application Firewall (WAF).")

    if infra in ("RESIDENTIAL", "ISP / CONSUMER"):
        return ("Trattare l’IP come potenziale endpoint utente: verificare se il comportamento è coerente con uso legittimo "
                "o se indica possibile compromissione del dispositivo (botnet IoT o workstation infetta).")

    # Fallback basati sul livello di rischio se l'infra non è specifica
    if "critico" in risk_l:
        return ("Prioritizzare la revisione degli eventi associati a questo IP: rischio compromissione imminente. "
                "Valutare blocco temporaneo e apertura di un incidente formale di Sicurezza.")

    if "elevato" in risk_l:
        return ("Monitorare attivamente gli eventi correlati in tempo reale. Valutare l'implementazione di "
                "regole di rilevazione dedicate o rate-limiting mirato.")

    return ("Integrare questo profilo OSINT con log di rete, applicativi e di autenticazione per una valutazione "
            "completa del rischio e delle azioni di risposta.")

# ---------------------------------------------------------
# WHOIS SUMMARY
# ---------------------------------------------------------
def _build_whois_summary(whois: dict) -> str:
    if not isinstance(whois, dict) or not whois:
        return ""

    keys_org = ["OrgName", "org-name", "org", "owner", "descr"]
    keys_country = ["Country", "country", "countryCode"]
    keys_abuse = ["abuse-mailbox", "OrgAbuseEmail", "abuse-mail", "abuse-mailbox"]

    org = None
    for k in keys_org:
        if k in whois and whois[k]:
            org = whois[k]
            break

    country = None
    for k in keys_country:
        if k in whois and whois[k]:
            country = whois[k]
            break

    abuse = None
    for k in keys_abuse:
        if k in whois and whois[k]:
            abuse = whois[k]
            break

    parts = []
    if org and country:
        parts.append(f"l’IP risulta assegnato all’organizzazione `{org}` in {country}")
    elif org:
        parts.append(f"l’IP risulta assegnato all’organizzazione `{org}`")
    elif country:
        parts.append(f"il WHOIS indica una registrazione in {country}")

    if abuse:
        parts.append(f"con contatto abuse `{abuse}`")

    return ", ".join(parts)


# ---------------------------------------------------------
# FINGERPRINT
# ---------------------------------------------------------
def _build_fingerprint(scan: dict, rdns: str, asn: dict, infra_final: str) -> str:
    if not isinstance(scan, dict):
        scan = {}

    open_ports = sorted([int(p) for p, s in scan.items() if str(s).lower() == "open"])
    isp = _safe_get(asn, "org", "N/A")
    infra_norm = infra_final if infra_final and infra_final != "UNKNOWN" else "non chiaramente classificata"

    parts = []

    if open_ports:
        parts.append(f"Porte aperte rilevate: {', '.join(str(p) for p in open_ports)}.")
    else:
        parts.append("Nessuna porta aperta rilevata dal mini-scan.")

    if rdns:
        parts.append(f"Reverse DNS: `{rdns}`.")

    if infra_final == "CLOUD":
        parts.append("Probabile endpoint su infrastruttura cloud.")
    elif infra_final == "CDN":
        parts.append("Probabile nodo CDN (edge distribuito).")
    elif infra_final == "RESIDENTIAL":
        parts.append("Probabile endpoint residenziale / accesso utente finale.")
    elif infra_final == "VPN / PROXY":
        parts.append("Probabile endpoint di transito (VPN / proxy).")
    elif infra_final == "TOR EXIT":
        parts.append("Nodo TOR Exit (traffico anonimo e non attribuibile).")
    else:
        parts.append(f"Infrastruttura {infra_norm}.")

    if isp and isp != "N/A":
        parts.append(f"Provider/Org: {isp}.")

    return " ".join(parts)

# --- COSTANTI DI INTELLIGENCE ---
BAD_WORDS = ["DRIFTNET", "SCAN", "CENSYS", "SHODAN", "STRETCHOID", "NETSYSTEMS", "RESEARCH", "SPYSE", "ZAPPIER", "LEAKIX"]

# --- DATABASE VPN COMMERCIALI ---
VPN_PROVIDERS = {
    "NORDVPN": ["NORDVPN", "TEFINCOM", "PACKET-HUB"],
    "MULLVAD": ["MULLVAD", "AMNEZIA"],
    "PROTON": ["PROTONVPN", "PROTON AG"],
    "EXPRESSVPN": ["EXPRESSVPN", "SURFSHARK"],
    "PRIVATE_INTERNET_ACCESS": ["LONDON TRUST", "PRIVATE INTERNET ACCESS"],
    "IVPN": ["IVPN"],
    "WINDSCRIBE": ["WINDSCRIBE"]
}

def _build_osint_patterns(infra: str, rdns: str, suri: dict, scan: dict, asn: dict) -> list:
    patterns: List[str] = []
    org = _safe_get(asn, "org", "").upper()
    indicators = " ".join(_safe_get(asn, "infra_indicators", []))
    cats = [c.upper() for c in (_safe_get(suri, "categories", {}) or {}).keys()]

    # 1. Rilevamento Intelligence (Scanner Industriali)
    if any(word in org for word in BAD_WORDS):
        patterns.append(f"Scanner Attivo ({org.split()[0]})")

    # 2. Infrastruttura Specifica (V3.4 - VPN Commerciali Aware)
    if "DNS" in indicators.lower() or (rdns and "dns" in rdns.lower()):
        patterns.append("DNS-heavy (resolver / servizi DNS pubblici)")

    if "TOR EXIT" in infra:
        patterns.append("Nodo TOR Exit (traffico anonimo)")

    if "COMMERCIAL VPN" in infra:
        # Estrae il nome tra parentesi, es: "COMMERCIAL VPN (NORDVPN)" -> "NORDVPN"
        provider = infra.split('(')[-1].replace(')', '') if '(' in infra else "Noto"
        patterns.append(f"VPN Commerciale ({provider})")

    elif "VPN" in infra or "PROXY" in infra:
        patterns.append("Endpoint di transito (VPN / Proxy generico)")

    if "CLOUD" in infra:
        if not cats:
            patterns.append("Automazione cloud legittima (profilo neutro)")
        else:
            patterns.append("Infrastruttura Cloud (attività osservata)")

    if "CDN" in infra:
        patterns.append("Nodo CDN (edge distribuito)")

    if "RESIDENTIAL" in infra or "ISP" in infra:
        patterns.append("Endpoint residenziale / utente finale")

    # 3. Pattern dai Log Locali (Suricata)
    if "SCAN" in cats:
        patterns.append("Attività Scanning locale")
    if "EXPLOIT" in cats:
        patterns.append("Tentativi Exploit rilevati")
    if "MALWARE" in cats:
        patterns.append("Pattern Malware rilevato")

    # 4. Analisi Superficie d'Attacco (Scan Porte)
    if isinstance(scan, dict):
        open_ports = [int(p) for p, s in scan.items() if str(s).lower() == "open"]
        if 3389 in open_ports:
            patterns.append("RDP Esposto (Attack Surface Critica)")
        if 22 in open_ports:
            patterns.append("SSH Esposto")
        if 443 in open_ports and infra == "CLOUD":
            patterns.append("Servizio HTTPS su Cloud")
        if 25 in open_ports or 587 in open_ports:
            patterns.append("Server Mail esposto")

    if not patterns:
        patterns.append("Nessun pattern OSINT rilevante")

    return patterns

def _build_osint_profile_summary(target_ip, infra, noise, patterns, geo, asn, rdns, whois_summary, risk_label, behavior, soc_impl):
    """Costruisce il report OSINT finale Enterprise senza duplicati."""
    
    # Pulizia dai residui legacy
    clean_behavior = behavior.replace("stile Shodan, ", "").replace("stile Shodan", "").strip()
    
    risk_map = {"critico": "⚫", "elevato": "🔴", "moderato": "🟡", "basso": "🟢"}
    badge = next((v for k, v in risk_map.items() if k in risk_label.lower()), "⚪")
    p_text = "\n".join([f" • {p}" for p in patterns]) if patterns else " • Nessun pattern specifico"

    # COSTRUZIONE REPORT UNICO (Sostituisce tutto l'output precedente)
    summary = (
        f"📑 <b>INTEL REPORT:</b> <code>{target_ip}</code>\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "<b>[ 🆔 IDENTITY ]</b>\n"
        f"🌐 <b>Infra:</b> <code>{infra}</code>\n"
        f"🏢 <b>Org:</b> <code>{asn.get('org', 'N/A') or 'Unknown'}</code>\n"
        f"🌍 <b>Loc:</b> {geo.get('flag', '🏳️')} <code>{geo.get('country', 'N/D')}</code>\n"
        f"🔗 <b>rDNS:</b> <code>{rdns or 'N/A'}</code>\n\n"
        
        "<b>[ 🛡️ SECURITY ]</b>\n"
        f"🚦 <b>Verdict:</b> {badge} <b>{risk_label.upper()}</b>\n"
        f"🔊 <b>Noise:</b> <code>{noise}</code>\n"
        f"🧬 <b>Patterns:</b>\n{p_text}\n\n"
        
        "<b>[ 🔬 BEHAVIOR ]</b>\n"
        f"<i>{clean_behavior}</i>\n\n"

        "<b>[ 💡 SOC ACTION ]</b>\n"
        f"> {soc_impl}\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "⚡️ <b>TRIAGE ACTION PLAN:</b>\n"
        f"├─ <code>/summary {target_ip}</code> (CTI & Kill Chain)\n"
        f"├─ <code>/advisor {target_ip}</code> (AI Threat mitigation)\n"
        f"├─ <code>/correlate {target_ip}</code> (SOC Brain Analysis)\n"
        f"└─ <code>/huntip {target_ip}</code> (Targeted search)"
    )
    return summary

# ---------------------------------------------------------
# OSINT LOCALE (MAXMIND SOC-GRADE)
# ---------------------------------------------------------
def _external_geo(ip: str) -> Dict[str, Any]:
    try:
        import os
        import geoip2.database

        city_db_path = "/usr/share/GeoIP/GeoLite2-City.mmdb"
        if not os.path.exists(city_db_path):
            city_db_path = "/opt/nanobot/data/GeoLite2-City.mmdb"

        asn_db_path = "/usr/share/GeoIP/GeoLite2-ASN.mmdb"
        if not os.path.exists(asn_db_path):
            asn_db_path = "/opt/nanobot/data/GeoLite2-ASN.mmdb"

        country = country_code = region_name = city = isp = as_str = lat = lon = None

        # 1. Lookup City / Geo
        if os.path.exists(city_db_path):
            with geoip2.database.Reader(city_db_path) as reader:
                try:
                    response = reader.city(ip)
                    if response:
                        if response.country:
                            country = response.country.name
                            country_code = response.country.iso_code
                        if response.subdivisions:
                            region_name = response.subdivisions[0].name
                        if response.city:
                            city = response.city.name
                        if response.location:
                            lat = response.location.latitude
                            lon = response.location.longitude
                except Exception:
                    pass

        # 2. Lookup ASN / ISP
        if os.path.exists(asn_db_path):
            with geoip2.database.Reader(asn_db_path) as reader:
                try:
                    response = reader.asn(ip)
                    if response:
                        asn_num = response.autonomous_system_number
                        org = response.autonomous_system_organization
                        if asn_num and org:
                            as_str = f"AS{asn_num} {org}"
                            isp = org
                except Exception:
                    pass

        return {
            "country": country,
            "countryCode": country_code,
            "regionName": region_name,
            "city": city,
            "isp": isp,
            "as": as_str,
            "lat": lat,
            "lon": lon,
        }
    except Exception:
        return {}

def _external_asn_from_geo(geo: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(geo, dict):
        return {}
    as_field = geo.get("as") or ""
    isp = geo.get("isp") or ""
    country = geo.get("countryCode") or geo.get("country") or "N/A"

    asn_num = None
    org = None

    if as_field.startswith("AS"):
        parts = as_field.split(" ", 1)
        if len(parts) == 2:
            asn_num = parts[0].replace("AS", "").strip()
            org = parts[1].strip()
        else:
            asn_num = as_field.replace("AS", "").strip()
    else:
        org = as_field or isp

    return {
        "asn": asn_num or "N/A",
        "org": org or isp or "N/A",
        "country": country,
    }


def _external_rdns(ip: str) -> str:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return ""


def _external_whois(ip: str) -> Dict[str, Any]:
    try:
        result = subprocess.run(
            ["whois", ip],
            capture_output=True,
            text=True,
            timeout=8
        )
        text = result.stdout or ""
    except Exception:
        return {}

    if not text.strip():
        return {}

    whois_dict = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        whois_dict[k.strip()] = v.strip()

    return whois_dict

# ---------------------------------------------------------
# ENTRYPOINT (V3.4 - FIX NOISE & VPN INTEGRATION)
# ---------------------------------------------------------
def osint_lookup(ip: str, data: dict = None) -> dict:
    """
    Entrypoint OSINT Engine v3.4.
    Esegue il merge tra dati locali/cache e OSINT live esterno.
    """
    # Gestione safe del dizionario data (se chiamato senza contesto)
    data = data or {}
    
    # 1. Recupero dati interni (da /analizza o DB locale)
    geo_internal = _safe_get(data, "geoip", {}) or {}
    asn_internal = _safe_get(data, "asn", {}) or {}
    rdns_internal = _safe_get(data, "rdns", "")
    suri = _safe_get(data, "suricata", {}) or {}
    scan = _safe_get(data, "scan", {}) or {}
    whois_internal = _safe_get(data, "whois", {}) or {}

    # 2. Arricchimento OSINT Esterno (Cached + Live Lookup)
    # Check cache prima di chiamate esterne per ridurre API calls
    
    # GeoIP
    geo_ext = get_cached(ip, "geoip")
    if geo_ext is None:
        geo_ext = _external_geo(ip)
        if geo_ext:
            set_cached(ip, "geoip", geo_ext)
    
    # ASN
    asn_ext = get_cached(ip, "asn")
    if asn_ext is None:
        asn_ext = _external_asn_from_geo(geo_ext) if geo_ext else {}
        if asn_ext:
            set_cached(ip, "asn", asn_ext)
    
    # RDNS
    rdns_cached = get_cached(ip, "rdns")
    if rdns_cached is None:
        rdns_ext = _external_rdns(ip)
        if rdns_ext:
            set_cached(ip, "rdns", {"rdns": rdns_ext})
    else:
        rdns_ext = rdns_cached.get("rdns", "")
    
    # WHOIS
    whois_ext = get_cached(ip, "whois")
    if whois_ext is None:
        whois_ext = _external_whois(ip)
        if whois_ext:
            set_cached(ip, "whois", whois_ext)

    # 3. Merge Intelligente (Priorità al dato fresco esterno)
    geo = _merge_dict(geo_internal, geo_ext)
    asn = _merge_dict(asn_internal, asn_ext)
    rdns = rdns_internal or rdns_ext
    whois = _merge_dict(whois_internal, whois_ext)

    # 4. Identificazione Infrastruttura e Calcolo Noise
    infra = _safe_get(asn, "infrastructure", "UNKNOWN")
    vpn_name = _detect_commercial_vpn(asn.get("org", ""), rdns)

    if rdns and "tor-exit" in rdns.lower():
        infra = "TOR EXIT"
    elif vpn_name:
        infra = f"COMMERCIAL VPN ({vpn_name})"
    elif infra == "UNKNOWN":
        infra = _infer_infra_from_rdns(rdns)

    # Calcolo del Noise Level (Cruciale per il verdetto)
    noise = _compute_noise_level(infra, suri)

    # 5. Generazione Patterns (Euristica Bad Actors inclusa)
    patterns_raw = _build_osint_patterns(infra, rdns, suri, scan, asn)
    patterns = _normalize_patterns(patterns_raw)

    # 6. Calcolo del Rischio Potenziato (Euristica ASN + RDNS)
    risk_label = _compute_risk_label(
        infra,
        noise,
        suri,
        patterns,
        org=asn.get("org", ""),
        rdns=rdns
    )

    # 7. Generazione Narrativa (Pulita da riferimenti Shodan/Legacy)
    behavior_profile = _build_behavior_profile(infra, rdns, scan, suri, patterns)
    soc_implications = _build_soc_implications(infra, risk_label)
    whois_summary = _build_whois_summary(whois)
    fingerprint = _build_fingerprint(scan, rdns, asn, infra)

    # 8. Build Summary Tecnico
    # Forziamo il passaggio di 'ip' per evitare i "None" nel Triage
    profile_summary = _build_osint_profile_summary(
        target_ip=ip,  # <--- PASSAGGIO ESPLICITO
        infra=infra,
        noise=noise,
        patterns=patterns,
        geo=geo,
        asn=asn,
        rdns=rdns,
        whois_summary=whois_summary,
        risk_label=risk_label,
        behavior=behavior_profile,
        soc_impl=soc_implications,
    )

    # 9. Badge & Confidence Logic (Helper interni)
    def _risk_badge(label: str) -> str:
        if not label: return "⚪"
        l = label.lower()
        if "critico" in l: return "⚫"
        if "elevato" in l: return "🔴"
        if "moderato" in l: return "🟡"
        if "basso" in l: return "🟢"
        return "⚪"

    def _compute_confidence(geo: dict, asn: dict, rdns: str, patterns: list) -> str:
        score = sum([1 for x in [geo, asn, rdns, patterns] if x and x != "N/A"])
        if score >= 3: return "Alta"
        if score == 2: return "Media"
        return "Bassa"

    # 10. Return Finale (Dizionario strutturato per il dispatcher)
    return {
        "ip": ip,
        "geo": geo,
        "asn": asn,
        "rdns": rdns,
        "whois": whois,
        "fingerprint": fingerprint,
        "noise": noise,
        "patterns": patterns,
        "infra": infra,
        "risk": risk_label,
        "risk_badge": _risk_badge(risk_label),
        "confidence": _compute_confidence(geo, asn, rdns, patterns),
        "behavior_profile": behavior_profile,
        "soc_implications": soc_implications,
        "profile_summary": profile_summary,
        "abuse": "Nessun dato AbuseIPDB disponibile (resilient mode)."
    }

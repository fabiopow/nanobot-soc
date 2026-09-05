#!/usr/bin/env python3
"""
Validazione Whitelist Nanobot SOC
Controlla incoerenze e problemi nelle whitelist
"""
import json
import sys
from pathlib import Path
from datetime import datetime

BASE_DIR = Path("/opt/nanobot")

# Colori per output
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
RESET = "\033[0m"

def print_ok(msg):
    print(f"{GREEN}✅ {msg}{RESET}")

def print_warn(msg):
    print(f"{YELLOW}⚠️  {msg}{RESET}")

def print_err(msg):
    print(f"{RED}❌ {msg}{RESET}")

def load_json(path):
    """Carica JSON con gestione errori"""
    try:
        with open(path, 'r') as f:
            return json.load(f)
    except Exception as e:
        print_err(f"Errore caricamento {path}: {e}")
        return None

def validate():
    """Validazione completa whitelist"""
    print("\n" + "="*60)
    print("🔍 VALIDAZIONE WHITELIST NANOBOT SOC")
    print("="*60)
    print(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()
    
    issues = []
    warnings = []
    
    # ═══════════════════════════════════════════════════════════
    # 1. Carica tutte le whitelist
    # ═══════════════════════════════════════════════════════════
    print("📂 Caricamento whitelist...")
    
    whitelists = {
        "ban": load_json(BASE_DIR / "data/whitelist.json"),
        "dns": load_json(BASE_DIR / "config/domains_whitelist.json"),
        "soc": load_json(BASE_DIR / "config/soc_whitelist.json"),
        "ja3": load_json(BASE_DIR / "data/ja3_blacklist.json"),
        "detection": load_json(BASE_DIR / "config/detection_whitelist.json"),
        "soar": load_json(BASE_DIR / "data/soar_whitelist.json"),
    }
    
    loaded = sum(1 for v in whitelists.values() if v is not None)
    print(f"✅ Caricate {loaded}/{len(whitelists)} whitelist")
    print()
    
    # ═══════════════════════════════════════════════════════════
    # 2. Check IP critici
    # ═══════════════════════════════════════════════════════════
    print("🔒 Check IP critici infrastruttura...")
    
    critical_ips = {
        "192.168.1.1": "Gateway Router",
        "192.168.1.254": "Gateway ISP",
        "192.168.1.155": "Nanobot SOC Core",
        "192.168.1.54": "Windows Hypervisor",
    }
    
    ban_ips = whitelists.get("ban", {}).get("ips", [])
    
    for ip, desc in critical_ips.items():
        if ip in ban_ips:
            print_ok(f"{desc} ({ip}) protetto")
        else:
            print_err(f"{desc} ({ip}) NON protetto!")
            issues.append(f"IP critico {ip} ({desc}) non in whitelist ban")
    
    print()
    
    # ═══════════════════════════════════════════════════════════
    # 3. Check duplicati
    # ═══════════════════════════════════════════════════════════
    print("🔄 Check duplicati tra categorie...")
    
    all_ips = []
    
    # Raccogli tutti gli IP
    if "ips" in (whitelists.get("ban") or {}):
        all_ips.extend(whitelists["ban"]["ips"])
    
    if "critical_infrastructure" in (whitelists.get("ban") or {}):
        all_ips.extend(whitelists["ban"]["critical_infrastructure"].keys())
    
    if "trusted_ips" in (whitelists.get("soc") or {}):
        all_ips.extend(whitelists["soc"]["trusted_ips"])
    
    if whitelists.get("detection"):
        for item in whitelists["detection"].get("whitelisted_ips", []):
            if isinstance(item, dict):
                all_ips.append(item.get("ip", ""))
            elif isinstance(item, str):
                all_ips.append(item)
    
    # Trova duplicati
    seen = set()
    duplicates = set()
    for ip in all_ips:
        if ip in seen:
            duplicates.add(ip)
        seen.add(ip)
    
    if duplicates:
        print_warn(f"Trovati {len(duplicates)} IP duplicati: {sorted(duplicates)}")
        warnings.append(f"Duplicati: {sorted(duplicates)}")
    else:
        print_ok("Nessun duplicato trovato")
    
    print()
    
    # ═══════════════════════════════════════════════════════════
    # 4. Check domini sospetti
    # ═══════════════════════════════════════════════════════════
    print("🌐 Check domini whitelist...")
    
    dns_domains = (whitelists.get("dns") or {}).get("safe_domains", [])
    
    suspicious = []
    for domain in dns_domains:
        # Check per domini sospetti (non .com/.net/.org)
        if not any(domain.endswith(tld) for tld in ['.com', '.net', '.org', '.io']):
            suspicious.append(domain)
    
    if suspicious:
        print_warn(f"Trovati {len(suspicious)} domini non standard:")
        for d in suspicious[:5]:
            print(f"   • {d}")
        warnings.append(f"Domini sospetti: {suspicious[:5]}")
    else:
        print_ok("Tutti i domini hanno estensioni standard")
    
    print()
    
    # ═══════════════════════════════════════════════════════════
    # 5. Check JA3
    # ═══════════════════════════════════════════════════════════
    print("🔐 Check JA3 fingerprints...")
    
    ja3_data = whitelists.get("ja3") or {}
    if "fingerprints" in ja3_data:
        ja3_count = len(ja3_data["fingerprints"])
    elif isinstance(ja3_data, list):
        ja3_count = len(ja3_data)
    else:
        ja3_count = 0
    
    if ja3_count > 0:
        print_ok(f"JA3 blacklist: {ja3_count} fingerprint")
    else:
        print_warn("JA3 blacklist vuota")
    
    print()
    
    # ═══════════════════════════════════════════════════════════
    # 6. Check detection whitelist
    # ═══════════════════════════════════════════════════════════
    print("🔍 Check detection whitelist...")
    
    detection = whitelists.get("detection") or {}
    det_ips = detection.get("whitelisted_ips", [])
    det_subnets = detection.get("whitelisted_subnets", [])
    det_domains = detection.get("whitelisted_domains", [])
    
    print_ok(f"Detection: {len(det_ips)} IP, {len(det_subnets)} subnet, {len(det_domains)} domini")
    
    print()
    
    # ═══════════════════════════════════════════════════════════
    # 7. Riepilogo
    # ═══════════════════════════════════════════════════════════
    print("="*60)
    print("📊 RIEPILOGO VALIDAZIONE")
    print("="*60)
    
    print(f"\n✅ Whitelist caricate: {loaded}/{len(whitelists)}")
    print(f"🔒 IP critici protetti: {len(ban_ips)}")
    print(f"🌐 Domini whitelist: {len(dns_domains)}")
    print(f"🔐 JA3 fingerprint: {ja3_count}")
    print(f"🔍 Detection entries: {len(det_ips) + len(det_subnets) + len(det_domains)}")
    
    if issues:
        print(f"\n{RED}❌ PROBLEMI CRITICI ({len(issues)}):{RESET}")
        for issue in issues:
            print(f"   • {issue}")
    
    if warnings:
        print(f"\n{YELLOW}⚠️  AVVERTIMENTI ({len(warnings)}):{RESET}")
        for warn in warnings:
            print(f"   • {warn}")
    
    if not issues and not warnings:
        print(f"\n{GREEN}✅ NESSUN PROBLEMA TROVATO{RESET}")
    
    print()
    
    return len(issues) == 0

if __name__ == "__main__":
    success = validate()
    sys.exit(0 if success else 1)

import re

def simulate_release(last_tag, auto=True, manual_version=None):
    print("=== SIMULAZIONE RELEASE MANAGER ===")

    # 1) Calcolo versione
    if auto:
        print("[INFO] Auto-versioning attivo")
        clean = last_tag.lstrip("v")
        major, minor, patch = clean.split(".")
        patch = str(int(patch) + 1)
        version = f"v{major}.{minor}.{patch}"
        print(f"[INFO] Versione calcolata automaticamente: {version}")
    else:
        version = manual_version
        print(f"[INFO] Versione manuale: {version}")

    # 2) Protezione anti-tag errati (FIX)
    clean_version = version.lstrip("v")
    expected_tag = f"v{clean_version}"

    print(f"[DEBUG] clean_version = {clean_version}")
    print(f"[DEBUG] expected_tag = {expected_tag}")

    if version != expected_tag:
        print(f"[ERROR] Tag NON valido: {version}")
        print(f"[INFO] Il tag corretto deve essere: {expected_tag}")
        return False

    # 3) Simulazione creazione tag
    print(f"[OK] Tag valido: {version}")
    print(f"[OK] Simulazione: git tag -a {version} -m 'Release {version}'")
    print(f"[OK] Simulazione: git push origin {version}")
    print("[SUCCESS] Release simulata correttamente")
    return True


# ESEMPIO DI ESECUZIONE
simulate_release(last_tag="v14.10.51", auto=True)

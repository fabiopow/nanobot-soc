#!/usr/bin/env python3
import sqlite3
import requests
import time

DB_PATH = "/opt/nanobot/data/nanobot_soc.db"

def geoip_lookup(ip):
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=2)
        data = r.json()
        return data.get("lat"), data.get("lon")
    except:
        return None, None

def migrate():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # Trova tutti i record senza lat/lon
    cur.execute("SELECT ip FROM bans WHERE lat IS NULL OR lon IS NULL")
    rows = cur.fetchall()

    print(f"🔍 Trovati {len(rows)} IP senza GeoIP")

    for (ip,) in rows:
        print(f"🌍 Aggiorno GeoIP per {ip}...")

        lat, lon = geoip_lookup(ip)

        if lat is None or lon is None:
            print(f"   ❌ GeoIP fallito per {ip}")
            continue

        cur.execute("UPDATE bans SET lat=?, lon=? WHERE ip=?", (lat, lon, ip))
        conn.commit()

        print(f"   ✅ Aggiornato: {lat}, {lon}")

        time.sleep(1)  # evita rate limit

    conn.close()
    print("🎉 Migrazione completata!")

if __name__ == "__main__":
    migrate()

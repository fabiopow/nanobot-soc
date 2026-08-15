"""
Server Location API - Rileva posizione del server dall'IP pubblico
"""
import requests
import geoip2.database
from pathlib import Path
from fastapi import APIRouter
from typing import Optional

router = APIRouter()

# Database GeoIP
GEOIP_DB_PATH = Path("/opt/nanobot/data/GeoLite2-City.mmdb")

@router.get("/auto-investigate/api/system/location")
async def get_server_location():
    """
    Rileva posizione del server basandosi sull'IP pubblico
    """
    try:
        # 1. Ottieni IP pubblico del server
        public_ip = None
        try:
            response = requests.get('https://api.ipify.org?format=json', timeout=5)
            public_ip = response.json().get('ip')
        except Exception as e:
            print(f"Errore ipify: {e}")
            # Fallback se ipify non funziona
            try:
                response = requests.get('https://api.ip.sb/geoip', timeout=5)
                data = response.json()
                public_ip = data.get('ip')

                # Se abbiamo già la posizione, usala
                return {
                    "success": True,
                    "ip": public_ip,
                    "lat": float(data.get('latitude', 0)),
                    "lon": float(data.get('longitude', 0)),
                    "city": data.get('city', 'Unknown'),
                    "country": data.get('country', 'Unknown'),
                    "region": data.get('region', 'Unknown')
                }
            except Exception as e2:
                print(f"Errore ip.sb: {e2}")
                return {
                    "success": False,
                    "error": "Impossibile rilevare IP pubblico"
                }

        if not public_ip:
            return {
                "success": False,
                "error": "IP pubblico non disponibile"
            }

        # 2. Usa GeoIP per geolocalizzare
        if not GEOIP_DB_PATH.exists():
            return {
                "success": False,
                "error": "Database GeoIP non trovato"
            }

        reader = geoip2.database.Reader(str(GEOIP_DB_PATH))
        response = reader.city(public_ip)

        location = {
            "success": True,
            "ip": public_ip,
            "lat": float(response.location.latitude or 0),
            "lon": float(response.location.longitude or 0),
            "city": response.city.name or "Unknown",
            "country": response.country.name or "Unknown",
            "region": response.subdivisions.most_specific.name if response.subdivisions else "Unknown"
        }

        reader.close()
        return location

    except Exception as e:
        print(f"Errore generale: {e}")
        return {
            "success": False,
            "error": str(e)
        }

import requests

def whois_lookup(ip):
    try:
        url = f"https://rdap.org/ip/{ip}"
        r = requests.get(url, timeout=3).json()

        entities = r.get("entities", [])
        if not entities:
            return "Unknown"

        for ent in entities:
            vcard = ent.get("vcardArray")
            if not vcard:
                continue

            for item in vcard[1]:
                if item[0] == "fn":
                    return item[3]

        return "Unknown"

    except:
        return "Unknown"

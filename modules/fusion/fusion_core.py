# modules/fusion/fusion_core.py
from .network_mapper import NetworkMapper
from .process_identity import ProcessIdentity
from .fusion_cache import FusionCache
from .time_sync import TimeSync
from .fusion_utils import calculate_file_hash, sanitize_string

# Inizializzazione moduli core
mapper = NetworkMapper()
identity = ProcessIdentity()
cache = FusionCache()
sync = TimeSync()

def fuse_event(event):
    """
    Core Engine della Milestone 2:
    Sincronizza eventi di rete (TLS/HTTP) con i processi locali del sistema.
    """
    # etype = event.get("event_type")
    dst_ip = event.get("dest_ip")
    dst_port = event.get("dest_port")
    src_ip = event.get("src_ip")
    src_port = event.get("src_port")
    
    # Log di tracciamento per il debug in tempo reale
#    print(f"--- TENTATIVO FUSION: {etype} -> {dst_ip}:{dst_port} ---", flush=True)

    # 1. TENTATIVO A: NetworkMapper 
    # (Cerca l'inode tramite mappatura passiva o cache di flusso)
    inode = mapper.find_inode(src_ip, src_port, dst_ip, dst_port)

    # 2. TENTATIVO B (FALLBACK): Ricerca diretta nei Socket Vivi
    # Se il mapper non ha l'inode (tipico degli eventi Suricata live),
    # interroghiamo direttamente il kernel (/proc/net/tcp) tramite l'identità.
    if not inode:
        inode = identity.get_inode_from_socket(dst_ip, dst_port)

    # Se dopo entrambi i tentativi non c'è inode, la fusion non è possibile
    if not inode:
#        print(f"DEBUG-FUSION: Nessun inode trovato per la destinazione {dst_ip}. Connessione probabilmente già chiusa.", flush=True)
        return {"event": event, "process": None}

    # 3. CONTROLLO CACHE
    # Evitiamo di scansionare /proc se abbiamo già identificato questo socket recentemente
    cached_proc = cache.get(inode)
    if cached_proc:
        return {"event": event, "process": cached_proc}

    # 4. IDENTIFICAZIONE PROCESSO
    # Scansione di /proc alla ricerca del PID che possiede l'inode trovato
    proc = identity.get_process_by_inode(inode)

    if proc:
        # Arricchimento dati: calcolo Hash del binario e pulizia cmdline
       # print(f"🧬 [TLS FUSION] TROVATO: {proc.get('exe')} (PID: {proc.get('pid')})", flush=True)
        
        try:
            proc["hash"] = calculate_file_hash(proc.get("exe"))
            proc["cmdline"] = sanitize_string(proc.get("cmdline"))
            
            # Salvataggio in cache per velocizzare eventi successivi dello stesso flusso
            cache.set(inode, proc)
        except Exception as e:
            print(f"ERRORE arricchimento processo: {e}")

    return {
        "event": event,
        "process": proc
    }

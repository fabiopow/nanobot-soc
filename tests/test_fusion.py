import os
import sys
import time
import subprocess
import socket

# Path alignment
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from modules.fusion.fusion_core import fuse_event
from modules.fusion.network_mapper import NetworkMapper

def run_debug_test():
    print("🚀 [DEBUG FUSION] Avvio validazione profonda Milestone 1...")
    
    target_ip = "1.1.1.1"
    target_port = 80
    
    # 1. Lanciamo nc in background
    print(f"📡 Apertura socket persistente: nc {target_ip}:{target_port}")
    proc = subprocess.Popen(["nc", "-w", "10", target_ip, str(target_port)], 
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    
    time.sleep(1) # Tempo generoso per il Kernel

    # 2. DEBUG: Vediamo cosa c'è nel file del Kernel prima di chiamare la Fusion
    print("\n🔬 [DEBUG KERNEL] Contenuto di /proc/net/tcp (prime linee):")
    try:
        with open("/proc/net/tcp", "r") as f:
            lines = f.readlines()
            for line in lines[:5]: # Vediamo le prime connessioni
                print(f"   {line.strip()}")
    except Exception as e:
        print(f"   Errore lettura /proc: {e}")

    # 3. Test Fusion
    dummy_event = {
        "src_ip": "0.0.0.0",
        "src_port": 0,
        "dest_ip": target_ip,
        "dest_port": target_port
    }

    print(f"\n🔍 Interrogazione Fusion Engine per {target_ip}:{target_port}...")
    result = fuse_event(dummy_event)

    if result.get("process"):
        p = result["process"]
        print("\n✅ MATCH RIUSCITO!")
        print(f"   PID: {p['pid']} | EXE: {p['exe']} | CMD: {p['cmdline']}")
    else:
        print("\n❌ MATCH FALLITO.")
        print("💡 POSSIBILI CAUSE:")
        print("   - L'IP 1.1.1.1 in /proc/net/tcp è scritto come 01010101:0050.")
        print("   - Il tuo mapper potrebbe aspettarsi un ordine dei byte diverso.")
    
    proc.terminate()

if __name__ == "__main__":
    run_debug_test()

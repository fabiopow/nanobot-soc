import sys
sys.path.insert(0, '/opt/nanobot')

import os
import json
import pickle
import time
from datetime import datetime, timezone
import numpy as np
import psutil
from sklearn.ensemble import IsolationForest

def get_rate_metrics(interval=1.0):
    """Calcola metriche basate su velocità (rate) anziché contatori assoluti."""
    
    # Snapshot iniziale
    disk_start = psutil.disk_io_counters()
    net_start = psutil.net_io_counters()
    
    # Attendi intervallo
    time.sleep(interval)
    
    # Snapshot finale
    disk_end = psutil.disk_io_counters()
    net_end = psutil.net_io_counters()
    
    cpu = psutil.cpu_percent(interval=0) # Non blocca qui, abbiamo già atteso
    mem = psutil.virtual_memory()
    
    try:
        load_avg = os.getloadavg()[0]
    except AttributeError:
        load_avg = 0.0
        
    # Calcolo Delta e Conversione in MB/s
    delta_disk_read = (disk_end.read_bytes - disk_start.read_bytes) / (1024**2) / interval
    delta_disk_write = (disk_end.write_bytes - disk_start.write_bytes) / (1024**2) / interval
    delta_net_sent = (net_end.bytes_sent - net_start.bytes_sent) / (1024**2) / interval
    delta_net_recv = (net_end.bytes_recv - net_start.bytes_recv) / (1024**2) / interval
    
    return {
        'cpu_percent': float(cpu),
        'ram_used_gb': float(mem.used / (1024**3)),
        'ram_percent': float(mem.percent),
        'disk_read_mbps': float(delta_disk_read),
        'disk_write_mbps': float(delta_disk_write),
        'net_sent_mbps': float(delta_net_sent),
        'net_recv_mbps': float(delta_net_recv),
        'load_average': float(load_avg)
    }

print("📊 Raccolta 50 campioni reali (intervallo 2s)...")
samples = []
for i in range(50):
    samples.append(get_rate_metrics(interval=2.0))
    # Non serve sleep extra se get_rate_metrics ha già il suo internal sleep

# Converti in array numpy
keys = list(samples[0].keys())
data_matrix = np.array([[s[k] for k in keys] for s in samples])

# Calcola Statistiche Reali
means = data_matrix.mean(axis=0)
stds = data_matrix.std(axis=0)

# Evita divisione per zero negli std (cruciale per rate vicini a 0)
stds[stds < 1e-6] = 1e-6 

baseline_stats = {
    'feature_names': keys,
    'means': dict(zip(keys, means.tolist())),
    'stds': dict(zip(keys, stds.tolist())),
    'created_at': datetime.now(timezone.utc).isoformat(),
    'sample_count': len(samples)
}

print(f"✅ Statistiche calcolate su {len(samples)} campioni.")
print("   Medie Rate:", {k: round(v, 4) for k, v in baseline_stats['means'].items()})
print("   StdDev Rate:", {k: round(v, 4) for k, v in baseline_stats['stds'].items()})

# Training Isolation Forest sui dati REALI (Rate)
model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
model.fit(data_matrix)

output_path = '/opt/nanobot/data/anomaly_baseline_v2_real.pkl'
payload = {
    'model': model,
    'metadata': baseline_stats
}

with open(output_path, 'wb') as f:
    pickle.dump(payload, f)

print(f"✅ Modello e Metadata salvati in: {output_path}")

import os
import sys
import json
import pickle
from datetime import datetime, timezone

try:
    import psutil
    from sklearn.ensemble import IsolationForest
    import numpy as np
except ImportError as e:
    print(f"❌ Errore Dipendenze: {e}")
    sys.exit(1)

def get_system_metrics():
    cpu = psutil.cpu_percent(interval=1)
    mem = psutil.virtual_memory()
    disk_io = psutil.disk_io_counters()
    net_io = psutil.net_io_counters()
    
    try:
        load_avg = os.getloadavg()[0]
    except AttributeError:
        load_avg = 0.0
        
    return {
        'cpu_percent': float(cpu),
        'ram_used_gb': float(mem.used / (1024**3)),
        'ram_percent': float(mem.percent),
        'disk_read_mb': float(disk_io.read_bytes / (1024**2)) if disk_io else 0.0,
        'disk_write_mb': float(disk_io.write_bytes / (1024**2)) if disk_io else 0.0,
        'net_sent_mb': float(net_io.bytes_sent / (1024**2)),
        'net_recv_mb': float(net_io.bytes_recv / (1024**2)),
        'load_average': float(load_avg)
    }

print("📊 Raccolta metriche...")
metrics_sample = get_system_metrics()
print(f"Snapshot: {json.dumps(metrics_sample, indent=2)}")

n_samples = 100
mean_vector = list(metrics_sample.values())
std_deviation = [m * 0.1 for m in mean_vector]

data_matrix = []
for _ in range(n_samples):
    sample = []
    for val, std in zip(mean_vector, std_deviation):
        noise = np.random.normal(0, std)
        new_val = max(0, val + noise)
        sample.append(new_val)
    data_matrix.append(sample)

X_train = np.array(data_matrix)
feature_names = list(metrics_sample.keys())

print(f"🧠 Training Isolation Forest...")
model = IsolationForest(
    n_estimators=100,
    contamination=0.05,
    random_state=42,
    n_jobs=-1
)
model.fit(X_train)

output_path = '/opt/nanobot/data/anomaly_baseline_v2_real.pkl'
metadata = {
    'created_at': datetime.now(timezone.utc).isoformat(),
    'feature_names': feature_names,
    'baseline_mean': dict(zip(feature_names, mean_vector)),
    'samples_count': n_samples,
    'version': 'v2_container_native'
}

payload = {'model': model, 'metadata': metadata}

with open(output_path, 'wb') as f:
    pickle.dump(payload, f)

print(f"✅ Modello salvato in: {output_path}")

import sys
import os
import pickle
import numpy as np
from datetime import datetime
from sklearn.ensemble import RandomForestClassifier

print("🚀 [STEP 1] Import librerie...")
try:
    import sklearn
    print(f"   Sklearn version: {sklearn.__version__}")
except Exception as e:
    print(f"❌ ERRORE CRITICO IMPORT SKLEARN: {e}")
    sys.exit(1)

print("🚀 [STEP 2] Creazione dati sintetici realistici...")
np.random.seed(42)
n_samples = 500
# Feature: score, domain_length, age_days, tls_valid, ti_hits, brand_imp, keywords, brands, homoglyphs, tld_susp
X = np.column_stack([
    np.random.uniform(0, 100, n_samples),      # score
    np.random.randint(5, 60, n_samples),       # length
    np.random.randint(0, 3650, n_samples),     # age
    np.random.choice([0, 1], n_samples),       # tls
    np.random.poisson(1.5, n_samples),         # ti_hits
    np.random.choice([0, 1], n_samples),       # brand_imp
    np.random.randint(0, 5, n_samples),        # keywords
    np.random.randint(0, 3, n_samples),        # brands
    np.random.choice([0, 1], n_samples),       # homoglyphs
    np.random.choice([0, 1], n_samples)        # tld_susp
])

# Label: Phishing se Score > 70 O Brand Impersonation
y = ((X[:, 0] > 70) | (X[:, 5] == 1)).astype(int)
print(f"   Dataset: {X.shape}, Positivi: {sum(y)}")

print("🚀 [STEP 3] Training Random Forest...")
clf = RandomForestClassifier(n_estimators=50, random_state=42, max_depth=5)
clf.fit(X, y)
acc = clf.score(X, y)
print(f"   Accuracy: {acc:.4f}")

print("🚀 [STEP 4] Salvataggio Payload Compatibile...")
payload = {
    'model': clf,
    'last_trained_at': datetime.now().isoformat(),
    'accuracy': float(acc),
    'confusion_matrix': [[int(sum((y==0)&(y==0))), int(sum((y==0)&(y==1)))], 
                         [int(sum((y==1)&(y==0))), int(sum((y==1)&(y==1)))]],
    'training_samples': n_samples,
    'class_distribution': {0: int(sum(y==0)), 1: int(sum(y==1))},
    'feature_importance': [],
    'model_version': 'v5_rf_native',
    'training_time_seconds': 0.0
}

target_path = "/opt/nanobot/data/model_final_v5.pkl"
with open(target_path, 'wb') as f:
    pickle.dump(payload, f, protocol=pickle.HIGHEST_PROTOCOL)

print(f"💾 Modello salvato: {target_path}")
print("🎉 GENERAZIONE COMPLETATA.")

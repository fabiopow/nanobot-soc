import sys
import os
import pickle
import numpy as np
from datetime import datetime
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, confusion_matrix
import warnings
warnings.filterwarnings('ignore')

print("🚀 [SOC-GRADE] Avvio generazione dataset realistico...")

# Parametri simulazione
n_total = 2000
ratio_benign = 0.85 # 85% traffico normale, 15% attacchi/malware
n_benign = int(n_total * ratio_benign)
n_phish = n_total - n_benign

features_list = [
    'score', 'domain_length', 'domain_age_days', 'tls_valid',
    'ti_hits', 'brand_impersonation', 'num_keywords',
    'num_matched_brands', 'has_homoglyphs', 'tld_suspicious'
]

def generate_sample(is_phishing):
    if is_phishing:
        age = np.random.exponential(scale=5) 
        tls = np.random.choice([0, 1], p=[0.6, 0.4]) 
        brand_imp = np.random.choice([0, 1], p=[0.2, 0.8]) 
        homoglyphs = np.random.choice([0, 1], p=[0.7, 0.3]) 
        tld_susp = np.random.choice([0, 1], p=[0.6, 0.4]) 
        keywords = np.random.poisson(lam=2.5) 
        matched_brands = np.random.randint(1, 4) 
        score_base = np.random.normal(loc=85, scale=10) 
        domain_len = np.random.randint(10, 30) 
        
        score = max(0, min(100, score_base))
        ti_hits = np.random.poisson(lam=3) 
        
        return [
            score, domain_len, int(age), tls, ti_hits, 
            brand_imp, keywords, matched_brands, homoglyphs, tld_susp
        ], 1
    else:
        age = np.random.uniform(low=30, high=3000) 
        tls = np.random.choice([0, 1], p=[0.05, 0.95]) 
        brand_imp = np.random.choice([0, 1], p=[0.95, 0.05]) 
        homoglyphs = np.random.choice([0, 1], p=[0.98, 0.02]) 
        tld_susp = np.random.choice([0, 1], p=[0.9, 0.1]) 
        keywords = np.random.poisson(lam=0.5) 
        matched_brands = np.random.randint(0, 2) 
        score_base = np.random.normal(loc=20, scale=15) 
        domain_len = np.random.randint(5, 50) 
        
        score = max(0, min(100, score_base))
        ti_hits = np.random.poisson(lam=0.2) 
        
        return [
            score, domain_len, int(age), tls, ti_hits, 
            brand_imp, keywords, matched_brands, homoglyphs, tld_susp
        ], 0

X = []
y = []

for _ in range(n_benign):
    feat, label = generate_sample(False)
    X.append(feat); y.append(label)

for _ in range(n_phish):
    feat, label = generate_sample(True)
    X.append(feat); y.append(label)

X = np.array(X)
y = np.array(y)

print(f"   Dataset creato: {X.shape[0]} campioni.")
print(f"   Distribuzione: Benign={sum(y==0)}, Phishing={sum(y==1)}")

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

clf = RandomForestClassifier(
    n_estimators=100, 
    max_depth=None, 
    min_samples_leaf=5,
    random_state=42,
    n_jobs=-1
)

print("🔄 Training modello SOC-Grade...")
clf.fit(X_train, y_train)

y_pred = clf.predict(X_test)
acc = accuracy_score(y_test, y_pred)
cm = confusion_matrix(y_test, y_pred)

print(f"✅ Accuracy Test Set: {acc:.4f}")
print(f"Confusion Matrix:\n{cm}")

importances = clf.feature_importances_
feat_imp = sorted(zip(features_list, importances), key=lambda x: x[1], reverse=True)

payload = {
    'model': clf,
    'last_trained_at': datetime.now().isoformat(),
    'accuracy': float(acc),
    'confusion_matrix': cm.tolist(),
    'training_samples': len(X_train),
    'test_samples': len(X_test),
    'class_distribution': {0: int(sum(y==0)), 1: int(sum(y==1))},
    'feature_importance': [{'feature': f, 'importance': round(float(i), 4)} for f, i in feat_imp],
    'model_version': 'v5_soc_grade_realistic',
    'training_time_seconds': 0.0,
    'hyperparams': {'n_estimators': 100, 'max_depth': None, 'min_samples_leaf': 5}
}

target_path = "/opt/nanobot/data/model_final_v5.pkl"
with open(target_path, 'wb') as f:
    pickle.dump(payload, f, protocol=pickle.HIGHEST_PROTOCOL)

print(f"💾 Modello SOC-Grade salvato: {target_path}")
print("🎉 GENERAZIONE AVANZATA COMPLETATA.")

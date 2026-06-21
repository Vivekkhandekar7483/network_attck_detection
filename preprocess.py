"""
============================================================
PHASE 5.1 - Dataset Preprocessing & Feature Engineering
============================================================
File: preprocess.py
Description:
    - Loads the dataset (CIC-DDoS2019 / CICIDS2017 or synthetic)
    - Cleans missing/infinite values
    - Encodes labels
    - Scales features
    - Splits into train/test sets
    - Saves processed data for model training
============================================================
"""

import os
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.utils import resample
import joblib
import warnings
warnings.filterwarnings("ignore")

# ─────────────────────────────────────────────────────────────
# 1.  Paths
# ─────────────────────────────────────────────────────────────
DATASET_DIR  = "dataset"
MODELS_DIR   = "models"
DATASET_FILE = os.path.join(DATASET_DIR, "network_traffic.csv")

os.makedirs(DATASET_DIR, exist_ok=True)
os.makedirs(MODELS_DIR,  exist_ok=True)


# ─────────────────────────────────────────────────────────────
# 2.  Feature columns (CIC-DDoS2019 / CICIDS2017 compatible)
# ─────────────────────────────────────────────────────────────
FEATURE_COLUMNS = [
    "Dst Port",
    "Protocol",
    "Flow Duration",
    "Tot Fwd Pkts",
    "Tot Bwd Pkts",
    "TotLen Fwd Pkts",
    "TotLen Bwd Pkts",
    "Fwd Pkt Len Max",
    "Fwd Pkt Len Min",
    "Fwd Pkt Len Mean",
    "Bwd Pkt Len Max",
    "Bwd Pkt Len Min",
    "Bwd Pkt Len Mean",
    "Flow Byts/s",
    "Flow Pkts/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Tot",
    "Fwd IAT Mean",
    "Bwd IAT Tot",
    "Bwd IAT Mean",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Len",
    "Bwd Header Len",
    "Fwd Pkts/s",
    "Bwd Pkts/s",
    "Pkt Len Min",
    "Pkt Len Max",
    "Pkt Len Mean",
    "Pkt Len Std",
    "Pkt Len Var",
    "FIN Flag Cnt",
    "SYN Flag Cnt",
    "RST Flag Cnt",
    "PSH Flag Cnt",
    "ACK Flag Cnt",
    "URG Flag Cnt",
    "CWE Flag Count",
    "ECE Flag Cnt",
    "Down/Up Ratio",
    "Pkt Size Avg",
    "Fwd Seg Size Avg",
    "Bwd Seg Size Avg",
    "Init Fwd Win Byts",
    "Init Bwd Win Byts",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]

LABEL_COLUMN = "Label"


# ─────────────────────────────────────────────────────────────
# 3.  Synthetic Dataset Generator (for demo without real data)
# ─────────────────────────────────────────────────────────────
def generate_synthetic_dataset(n_normal: int = 8000,
                                n_attack: int = 4000,
                                save_path: str = DATASET_FILE) -> pd.DataFrame:
    """
    Generates a realistic synthetic network traffic dataset.
    Normal traffic: low packet rate, moderate sizes, regular IAT.
    Attack traffic: very high packet rate, small sizes, tiny IAT.
    """
    print("[INFO] Generating synthetic network traffic dataset ...")
    rng = np.random.default_rng(42)

    def _normal(n):
        data = {
            "Dst Port":          rng.choice([80, 443, 22, 8080, 3306], n),
            "Protocol":          rng.choice([6, 17], n),
            "Flow Duration":     rng.integers(100_000, 5_000_000, n),
            "Tot Fwd Pkts":      rng.integers(5, 150, n),
            "Tot Bwd Pkts":      rng.integers(3, 100, n),
            "TotLen Fwd Pkts":   rng.integers(500, 150_000, n),
            "TotLen Bwd Pkts":   rng.integers(300, 100_000, n),
            "Fwd Pkt Len Max":   rng.integers(500, 1500, n),
            "Fwd Pkt Len Min":   rng.integers(40, 200, n),
            "Fwd Pkt Len Mean":  rng.uniform(200, 900, n),
            "Bwd Pkt Len Max":   rng.integers(400, 1400, n),
            "Bwd Pkt Len Min":   rng.integers(40, 200, n),
            "Bwd Pkt Len Mean":  rng.uniform(150, 800, n),
            "Flow Byts/s":       rng.uniform(1_000, 500_000, n),
            "Flow Pkts/s":       rng.uniform(1, 500, n),
            "Flow IAT Mean":     rng.uniform(10_000, 500_000, n),
            "Flow IAT Std":      rng.uniform(1_000, 100_000, n),
            "Flow IAT Max":      rng.uniform(50_000, 1_000_000, n),
            "Flow IAT Min":      rng.uniform(100, 5_000, n),
            "Fwd IAT Tot":       rng.uniform(100_000, 2_000_000, n),
            "Fwd IAT Mean":      rng.uniform(10_000, 300_000, n),
            "Bwd IAT Tot":       rng.uniform(80_000, 1_500_000, n),
            "Bwd IAT Mean":      rng.uniform(8_000, 250_000, n),
            "Fwd PSH Flags":     rng.integers(0, 3, n),
            "Bwd PSH Flags":     rng.integers(0, 2, n),
            "Fwd URG Flags":     rng.integers(0, 1, n),
            "Bwd URG Flags":     rng.integers(0, 1, n),
            "Fwd Header Len":    rng.integers(20, 80, n),
            "Bwd Header Len":    rng.integers(20, 80, n),
            "Fwd Pkts/s":        rng.uniform(1, 300, n),
            "Bwd Pkts/s":        rng.uniform(1, 200, n),
            "Pkt Len Min":       rng.integers(40, 100, n),
            "Pkt Len Max":       rng.integers(500, 1500, n),
            "Pkt Len Mean":      rng.uniform(200, 900, n),
            "Pkt Len Std":       rng.uniform(50, 300, n),
            "Pkt Len Var":       rng.uniform(2500, 90_000, n),
            "FIN Flag Cnt":      rng.integers(0, 2, n),
            "SYN Flag Cnt":      rng.integers(0, 2, n),
            "RST Flag Cnt":      rng.integers(0, 1, n),
            "PSH Flag Cnt":      rng.integers(0, 4, n),
            "ACK Flag Cnt":      rng.integers(1, 10, n),
            "URG Flag Cnt":      rng.integers(0, 1, n),
            "CWE Flag Count":    rng.integers(0, 1, n),
            "ECE Flag Cnt":      rng.integers(0, 1, n),
            "Down/Up Ratio":     rng.uniform(0.5, 3.0, n),
            "Pkt Size Avg":      rng.uniform(200, 900, n),
            "Fwd Seg Size Avg":  rng.uniform(200, 900, n),
            "Bwd Seg Size Avg":  rng.uniform(150, 800, n),
            "Init Fwd Win Byts": rng.integers(1024, 65535, n),
            "Init Bwd Win Byts": rng.integers(1024, 65535, n),
            "Active Mean":       rng.uniform(10_000, 300_000, n),
            "Active Std":        rng.uniform(1_000, 50_000, n),
            "Active Max":        rng.uniform(30_000, 500_000, n),
            "Active Min":        rng.uniform(1_000, 20_000, n),
            "Idle Mean":         rng.uniform(50_000, 2_000_000, n),
            "Idle Std":          rng.uniform(5_000, 200_000, n),
            "Idle Max":          rng.uniform(100_000, 3_000_000, n),
            "Idle Min":          rng.uniform(1_000, 50_000, n),
            "Label":             ["BENIGN"] * n,
        }
        return pd.DataFrame(data)

    def _attack(n):
        """Simulates DDoS: extremely high rate, tiny packets, tiny IAT."""
        data = {
            "Dst Port":          rng.choice([80, 443], n),
            "Protocol":          rng.choice([6, 17], n),
            "Flow Duration":     rng.integers(1_000, 100_000, n),
            "Tot Fwd Pkts":      rng.integers(500, 5000, n),
            "Tot Bwd Pkts":      rng.integers(0, 10, n),
            "TotLen Fwd Pkts":   rng.integers(30_000, 500_000, n),
            "TotLen Bwd Pkts":   rng.integers(0, 500, n),
            "Fwd Pkt Len Max":   rng.integers(40, 100, n),
            "Fwd Pkt Len Min":   rng.integers(40, 60, n),
            "Fwd Pkt Len Mean":  rng.uniform(40, 80, n),
            "Bwd Pkt Len Max":   rng.integers(0, 40, n),
            "Bwd Pkt Len Min":   rng.integers(0, 20, n),
            "Bwd Pkt Len Mean":  rng.uniform(0, 30, n),
            "Flow Byts/s":       rng.uniform(500_000, 10_000_000, n),
            "Flow Pkts/s":       rng.uniform(5_000, 100_000, n),
            "Flow IAT Mean":     rng.uniform(10, 500, n),
            "Flow IAT Std":      rng.uniform(1, 100, n),
            "Flow IAT Max":      rng.uniform(50, 2_000, n),
            "Flow IAT Min":      rng.uniform(1, 20, n),
            "Fwd IAT Tot":       rng.uniform(500, 50_000, n),
            "Fwd IAT Mean":      rng.uniform(10, 300, n),
            "Bwd IAT Tot":       rng.uniform(0, 1_000, n),
            "Bwd IAT Mean":      rng.uniform(0, 100, n),
            "Fwd PSH Flags":     rng.integers(0, 1, n),
            "Bwd PSH Flags":     rng.integers(0, 1, n),
            "Fwd URG Flags":     rng.integers(0, 1, n),
            "Bwd URG Flags":     rng.integers(0, 1, n),
            "Fwd Header Len":    rng.integers(20, 40, n),
            "Bwd Header Len":    rng.integers(0, 20, n),
            "Fwd Pkts/s":        rng.uniform(1_000, 50_000, n),
            "Bwd Pkts/s":        rng.uniform(0, 10, n),
            "Pkt Len Min":       rng.integers(40, 60, n),
            "Pkt Len Max":       rng.integers(60, 100, n),
            "Pkt Len Mean":      rng.uniform(40, 80, n),
            "Pkt Len Std":       rng.uniform(1, 20, n),
            "Pkt Len Var":       rng.uniform(1, 400, n),
            "FIN Flag Cnt":      rng.integers(0, 1, n),
            "SYN Flag Cnt":      rng.integers(0, 1, n),
            "RST Flag Cnt":      rng.integers(0, 1, n),
            "PSH Flag Cnt":      rng.integers(0, 1, n),
            "ACK Flag Cnt":      rng.integers(0, 3, n),
            "URG Flag Cnt":      rng.integers(0, 1, n),
            "CWE Flag Count":    rng.integers(0, 1, n),
            "ECE Flag Cnt":      rng.integers(0, 1, n),
            "Down/Up Ratio":     rng.uniform(0.0, 0.1, n),
            "Pkt Size Avg":      rng.uniform(40, 80, n),
            "Fwd Seg Size Avg":  rng.uniform(40, 80, n),
            "Bwd Seg Size Avg":  rng.uniform(0, 30, n),
            "Init Fwd Win Byts": rng.integers(0, 1024, n),
            "Init Bwd Win Byts": rng.integers(0, 512, n),
            "Active Mean":       rng.uniform(100, 5_000, n),
            "Active Std":        rng.uniform(10, 500, n),
            "Active Max":        rng.uniform(200, 8_000, n),
            "Active Min":        rng.uniform(10, 200, n),
            "Idle Mean":         rng.uniform(100, 5_000, n),
            "Idle Std":          rng.uniform(10, 500, n),
            "Idle Max":          rng.uniform(200, 8_000, n),
            "Idle Min":          rng.uniform(10, 200, n),
            "Label":             rng.choice(["DoS Hulk", "DDoS", "DoS slowloris",
                                             "PortScan", "DoS GoldenEye"], n).tolist(),
        }
        return pd.DataFrame(data)

    df = pd.concat([_normal(n_normal), _attack(n_attack)], ignore_index=True)
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    df.to_csv(save_path, index=False)
    print(f"[INFO] Dataset saved  → {save_path}  ({len(df):,} rows)")
    return df


# ─────────────────────────────────────────────────────────────
# 4.  Preprocessing Pipeline
# ─────────────────────────────────────────────────────────────
def load_and_preprocess(filepath: str = DATASET_FILE):
    """
    Load, clean, encode, and scale the dataset.
    Returns: X_train, X_test, y_train, y_test, scaler, label_encoder
    """
    print(f"\n[STEP 1] Loading dataset from: {filepath}")
    df = pd.read_csv(filepath)
    print(f"         Shape: {df.shape}")

    # ── Strip whitespace from column names (CIC datasets have leading spaces)
    df.columns = df.columns.str.strip()

    # ── Keep only known feature columns + label
    available_features = [c for c in FEATURE_COLUMNS if c in df.columns]
    print(f"[STEP 2] Using {len(available_features)} feature columns")
    df = df[available_features + [LABEL_COLUMN]]

    # ── Replace inf / NaN
    print("[STEP 3] Cleaning infinite and NaN values")
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.fillna(df.median(numeric_only=True), inplace=True)

    # ── Binary label: BENIGN → 0, everything else → 1
    print("[STEP 4] Encoding labels (BENIGN=0, ATTACK=1)")
    le = LabelEncoder()
    df["BinaryLabel"] = (df[LABEL_COLUMN] != "BENIGN").astype(int)

    X = df[available_features].values
    y = df["BinaryLabel"].values

    print(f"         Class distribution → Normal: {(y==0).sum():,}  |  Attack: {(y==1).sum():,}")

    # ── Train/Test split
    print("[STEP 5] Splitting dataset (80% train / 20% test)")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    # ── Feature Scaling
    print("[STEP 6] Scaling features with StandardScaler")
    scaler = StandardScaler()
    X_train = scaler.fit_transform(X_train)
    X_test  = scaler.transform(X_test)

    # ── Save artefacts
    joblib.dump(scaler, os.path.join(MODELS_DIR, "scaler.pkl"))
    joblib.dump(available_features, os.path.join(MODELS_DIR, "feature_list.pkl"))
    print(f"[INFO] Scaler saved → models/scaler.pkl")

    print("\n✅ Preprocessing complete!\n")
    return X_train, X_test, y_train, y_test, scaler, available_features


# ─────────────────────────────────────────────────────────────
# 5.  Entry Point
# ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    # If no real dataset exists, generate synthetic data first
    if not os.path.exists(DATASET_FILE):
        generate_synthetic_dataset()

    X_train, X_test, y_train, y_test, scaler, features = load_and_preprocess()
    print(f"Training samples : {len(X_train):,}")
    print(f"Testing  samples : {len(X_test):,}")
    print(f"Features used    : {len(features)}")

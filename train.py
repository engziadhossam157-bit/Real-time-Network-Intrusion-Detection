"""Train the intrusion detection model on CICIDS2017.

Put the CSV files from MachineLearningCSV.zip in the data folder, then run:
    python train.py

It saves the model and a short report in the model folder.
"""
import argparse
import glob
import json
import os
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split

from nids.features import FEATURES

# Group the 15 CICIDS2017 labels into attack families.
LABEL_MAP = {
    "BENIGN": "Benign",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "FTP-Patator": "BruteForce",
    "SSH-Patator": "BruteForce",
    "Bot": "Bot",
}


def map_label(raw):
    raw = str(raw).strip()
    if raw in LABEL_MAP:
        return LABEL_MAP[raw]
    if raw.startswith("Web Attack"):
        return "WebAttack"
    return None  # Infiltration and Heartbleed have too few rows, so we drop them


def load(data_dir, benign_cap, seed):
    files = sorted(glob.glob(os.path.join(data_dir, "*.csv")))
    if not files:
        raise SystemExit(f"No CSV files found in {data_dir}. Read the README first.")
    parts = []
    for f in files:
        print("Reading", os.path.basename(f))
        df = pd.read_csv(f, encoding="latin-1", low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        missing = [c for c in FEATURES + ["Label"] if c not in df.columns]
        if missing:
            raise SystemExit(f"{f} is missing columns: {missing}")
        parts.append(df[FEATURES + ["Label"]])
    df = pd.concat(parts, ignore_index=True)
    print("Rows read:", len(df))

    df["Label"] = df["Label"].map(map_label)
    df = df.dropna(subset=["Label"])
    for c in FEATURES:
        df[c] = pd.to_numeric(df[c], errors="coerce")
    # Infinity appears when a flow lasts 0 microseconds. Use 0, like the live app.
    df[FEATURES] = df[FEATURES].replace([np.inf, -np.inf], 0)
    df = df.dropna()
    before = len(df)
    df = df.drop_duplicates()
    print(f"Removed {before - len(df)} duplicate rows")

    benign = df[df["Label"] == "Benign"]
    if len(benign) > benign_cap:
        df = pd.concat([benign.sample(benign_cap, random_state=seed), df[df["Label"] != "Benign"]])
        print(f"Kept {benign_cap} benign rows so training fits in a laptop's memory")
    return df.sample(frac=1, random_state=seed).reset_index(drop=True)


def train_models(X_tr, y_tr, seed):
    models = {
        "RandomForest": RandomForestClassifier(
            n_estimators=150, n_jobs=-1, random_state=seed, class_weight="balanced_subsample"
        )
    }
    try:
        from xgboost import XGBClassifier

        models["XGBoost"] = XGBClassifier(
            n_estimators=300, max_depth=8, learning_rate=0.1, tree_method="hist",
            n_jobs=-1, random_state=seed, eval_metric="mlogloss",
        )
    except ImportError:
        print("xgboost is not installed, training Random Forest only")
    return models


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--out", default="model")
    ap.add_argument("--benign-cap", type=int, default=400_000)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    df = load(args.data, args.benign_cap, args.seed)
    counts = df["Label"].value_counts()
    print("\nRows per class:\n" + counts.to_string())
    small = counts[counts < 20].index.tolist()
    if small:
        print(f"Dropping classes with fewer than 20 rows: {small}")
        df = df[~df["Label"].isin(small)]

    classes = sorted(df["Label"].unique())
    y = df["Label"].map({c: i for i, c in enumerate(classes)}).values
    X = df[FEATURES].astype("float32")

    # Split first: 70% train, 15% validation (to choose the model), 15% test.
    X_tr, X_tmp, y_tr, y_tmp = train_test_split(X, y, test_size=0.30, stratify=y, random_state=args.seed)
    X_val, X_te, y_val, y_te = train_test_split(X_tmp, y_tmp, test_size=0.50, stratify=y_tmp, random_state=args.seed)

    results = {}
    best_name, best_f1, best_model = None, -1, None
    for name, model in train_models(X_tr, y_tr, args.seed).items():
        print(f"\nTraining {name} ...")
        t0 = time.time()
        if name == "XGBoost":
            # Weight rare classes more, using the training split only.
            counts = np.bincount(y_tr, minlength=len(classes))
            weights = (len(y_tr) / (len(classes) * counts))[y_tr]
            model.fit(X_tr, y_tr, sample_weight=weights)
        else:
            model.fit(X_tr, y_tr)
        train_s = time.time() - t0
        t0 = time.time()
        pred = model.predict(X_val)
        ms_per_flow = (time.time() - t0) / len(X_val) * 1000
        f1 = f1_score(y_val, pred, average="macro")
        results[name] = {"val_macro_f1": round(f1, 4), "train_seconds": round(train_s, 1),
                         "ms_per_flow": round(ms_per_flow, 4)}
        print(f"{name}: validation macro-F1 {f1:.4f}, trained in {train_s:.0f} s, {ms_per_flow:.3f} ms per flow")
        if f1 > best_f1:
            best_name, best_f1, best_model = name, f1, model

    print(f"\nBest model on the validation set: {best_name}. Testing it once on the test set.")
    pred = best_model.predict(X_te)
    report = classification_report(y_te, pred, target_names=classes, digits=4)
    cm = confusion_matrix(y_te, pred)
    print(report)

    os.makedirs(args.out, exist_ok=True)
    joblib.dump(best_model, os.path.join(args.out, "model.joblib"))
    meta = {
        "model": best_name,
        "classes": classes,
        "features": FEATURES,
        "validation": results,
        "test_macro_f1": round(f1_score(y_te, pred, average="macro"), 4),
        "test_accuracy": round(float((pred == y_te).mean()), 4),
        "trained_at": time.strftime("%Y-%m-%d %H:%M"),
    }
    with open(os.path.join(args.out, "meta.json"), "w") as f:
        json.dump(meta, f, indent=2)
    with open(os.path.join(args.out, "report.txt"), "w") as f:
        f.write(report + "\n\nConfusion matrix (rows = true, columns = predicted)\n")
        f.write("classes: " + ", ".join(classes) + "\n")
        f.write(np.array2string(cm, max_line_width=200))
        f.write("\n\nValidation results\n" + json.dumps(results, indent=2))

    # Save some test rows so the app's demo mode can replay them.
    demo = X_te.copy()
    demo["Label"] = [classes[i] for i in y_te]
    parts = [g.sample(min(len(g), 400), random_state=args.seed) for _, g in demo.groupby("Label")]
    pd.concat(parts).sample(frac=1, random_state=args.seed).to_csv(os.path.join(args.out, "demo_flows.csv"), index=False)
    print(f"Saved the model, meta.json, report.txt and demo_flows.csv in {args.out}/")


if __name__ == "__main__":
    main()

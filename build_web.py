"""Build the browser version of the app in the web folder, for Vercel or any static host.

    python build_web.py

The browser version runs the same trained Random Forest, in the visitor's
browser: this script writes every tree of model/model.joblib to a small binary
file that web/nids.js reads. It also copies the demo flows, the sample
captures and the dashboard. Run it again after training a new model or
changing templates/index.html, then commit the web folder.

Exactness: the app gives the model float32 features, and a float32 value x is
<= a threshold t exactly when it is <= the largest float32 not above t. So the
thresholds are stored as float32 rounded down, and the browser makes the same
decisions as scikit-learn.
"""
import gzip
import json
import os
import shutil

import joblib
import numpy as np
import pandas as pd

from nids.features import FEATURES

ROOT = os.path.dirname(os.path.abspath(__file__))
WEB = os.path.join(ROOT, "web")
MARKER = "  <script>\n    const $ = id"  # where the dashboard script starts in the template


def export_forest(model, out_dir):
    trees = model.estimators_
    n_classes = len(model.classes_)
    feature, threshold, right = [], [], []
    leaf_values = []
    tree_start = []
    for est in trees:
        t = est.tree_
        base = len(feature)
        tree_start.append(base)
        left_ids, right_ids = t.children_left, t.children_right
        for node in range(t.node_count):
            if left_ids[node] == -1:  # leaf
                feature.append(255)
                threshold.append(0.0)
                right.append(len(leaf_values) // n_classes)
                v = t.value[node, 0, :].astype(np.float64)
                leaf_values.extend((v / v.sum()).tolist())
            else:
                # nids.js follows "left child = next node"; check the layout allows it.
                assert left_ids[node] == node + 1, "unexpected node order"
                feature.append(int(t.feature[node]))
                th = np.float32(t.threshold[node])
                if float(th) > t.threshold[node]:
                    th = np.nextafter(th, np.float32(-np.inf))
                threshold.append(th)
                right.append(base + int(right_ids[node]))
    meta = {
        "classes": None,  # filled in by the caller
        "features": FEATURES,
        "n_trees": len(trees),
        "n_nodes": len(feature),
        "n_leaves": len(leaf_values) // n_classes,
        "n_classes": n_classes,
        "tree_start": tree_start,
        # binary layout, in this order: threshold float32, right int32,
        # leaf values float32 (n_leaves x n_classes), feature uint8
    }
    blob = (np.asarray(threshold, dtype="<f4").tobytes()
            + np.asarray(right, dtype="<i4").tobytes()
            + np.asarray(leaf_values, dtype="<f4").tobytes()
            + np.asarray(feature, dtype=np.uint8).tobytes())
    with gzip.open(os.path.join(out_dir, "forest.bin.gz"), "wb", compresslevel=9) as f:
        f.write(blob)
    return meta, len(blob)


def main():
    model_dir = os.path.join(ROOT, "model")
    out = os.path.join(WEB, "model")
    os.makedirs(out, exist_ok=True)

    with open(os.path.join(model_dir, "meta.json")) as f:
        train_meta = json.load(f)
    if train_meta["features"] != FEATURES:
        raise SystemExit("model/meta.json lists other features than nids/features.py. Train again.")
    model = joblib.load(os.path.join(model_dir, "model.joblib"))
    if list(model.classes_) != list(range(len(train_meta["classes"]))):
        raise SystemExit("Unexpected class order in the model.")

    meta, raw = export_forest(model, out)
    meta["classes"] = train_meta["classes"]
    meta["model_info"] = {k: train_meta.get(k) for k in ("model", "test_macro_f1", "test_accuracy", "trained_at")}
    with open(os.path.join(out, "forest.json"), "w") as f:
        json.dump(meta, f)

    demo = pd.read_csv(os.path.join(model_dir, "demo_flows.csv"))
    columns = {"Label": demo["Label"].tolist()}
    for c in FEATURES:
        columns[c] = demo[c].astype(float).tolist()
    with open(os.path.join(out, "demo_flows.json"), "w") as f:
        json.dump(columns, f, separators=(",", ":"))

    samples_out = os.path.join(WEB, "samples")
    os.makedirs(samples_out, exist_ok=True)
    names = []
    for name in sorted(os.listdir(os.path.join(ROOT, "samples"))):
        if name.lower().endswith((".pcap", ".pcapng")):
            shutil.copyfile(os.path.join(ROOT, "samples", name), os.path.join(samples_out, name))
            names.append(name)
    with open(os.path.join(samples_out, "index.json"), "w") as f:
        json.dump(names, f)

    # The same dashboard as the Python app. browser-api.js answers its /api/... calls in the browser.
    with open(os.path.join(ROOT, "templates", "index.html"), encoding="utf-8") as f:
        page = f.read().replace("\r\n", "\n")
    if MARKER not in page:
        raise SystemExit("Could not find the script in templates/index.html.")
    page = page.replace(MARKER, '  <script src="nids.js"></script>\n  <script src="browser-api.js"></script>\n'
                        + MARKER, 1)
    with open(os.path.join(WEB, "index.html"), "w", encoding="utf-8", newline="\n") as f:
        f.write(page)

    size = os.path.getsize(os.path.join(out, "forest.bin.gz"))
    print(f"{meta['n_trees']} trees, {meta['n_nodes']:,} nodes: {raw / 1e6:.1f} MB, {size / 1e6:.1f} MB gzipped")
    print(f"{len(demo):,} demo flows, samples: {', '.join(names)}")


if __name__ == "__main__":
    main()

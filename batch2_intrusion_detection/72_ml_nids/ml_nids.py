#!/usr/bin/env python3
"""
Project #72 — Network Intrusion Detection System (ML-Based)
Batch 2: Intrusion Detection & Monitoring
Trains a Random Forest classifier on network flow features
to classify traffic as Normal / DoS / Probe / R2L / U2R.
Works with NSL-KDD, CICIDS, or custom feature CSVs.
"""

import argparse
import json
import sys
import os
import time
from datetime import datetime
from collections import Counter
from typing import Optional
import csv
import random
import math

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"

# ── Feature set (NSL-KDD subset) ──────────────────────────────────────────────

NUMERIC_FEATURES = [
    "duration","src_bytes","dst_bytes","land","wrong_fragment","urgent",
    "hot","num_failed_logins","logged_in","num_compromised","root_shell",
    "su_attempted","num_root","num_file_creations","num_shells",
    "num_access_files","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate",
    "dst_host_rerror_rate","dst_host_srv_rerror_rate",
]

ATTACK_CLASSES = {
    "normal": 0,
    "dos":    1,    # Denial of Service
    "probe":  2,    # Probe/scan
    "r2l":    3,    # Remote to Local
    "u2r":    4,    # User to Root
}

ATTACK_COLOR = {0:"green", 1:"red", 2:"yellow", 3:"yellow", 4:"red"}
ATTACK_LABEL = {v: k.upper() for k, v in ATTACK_CLASSES.items()}


# ══════════════════════════════════════════════════════════
#  PURE-PYTHON RANDOM FOREST (no scikit-learn dependency)
# ══════════════════════════════════════════════════════════

def gini(labels: list) -> float:
    n = len(labels)
    if n == 0: return 0
    counts = Counter(labels)
    return 1.0 - sum((v/n)**2 for v in counts.values())

def split(X: list, y: list, feat: int, thresh: float):
    left_X, left_y, right_X, right_y = [], [], [], []
    for xi, yi in zip(X, y):
        if xi[feat] <= thresh:
            left_X.append(xi); left_y.append(yi)
        else:
            right_X.append(xi); right_y.append(yi)
    return left_X, left_y, right_X, right_y

def best_split(X: list, y: list, n_features: int) -> tuple:
    n_feat_total = len(X[0])
    features     = random.sample(range(n_feat_total), min(n_features, n_feat_total))
    best_g, best_feat, best_thresh = float("inf"), 0, 0.0

    for feat in features:
        vals = sorted(set(xi[feat] for xi in X))
        thresholds = [(vals[i]+vals[i+1])/2 for i in range(len(vals)-1)]
        if not thresholds:
            thresholds = [vals[0]]
        for thresh in thresholds[:20]:  # limit for speed
            lX, ly, rX, ry = split(X, y, feat, thresh)
            if not ly or not ry:
                continue
            n = len(y)
            g = (len(ly)/n)*gini(ly) + (len(ry)/n)*gini(ry)
            if g < best_g:
                best_g, best_feat, best_thresh = g, feat, thresh

    return best_feat, best_thresh

class DecisionTree:
    def __init__(self, max_depth=8, min_samples=5, n_features=None):
        self.max_depth   = max_depth
        self.min_samples = min_samples
        self.n_features  = n_features
        self.tree        = None

    def fit(self, X, y, depth=0):
        if (depth >= self.max_depth or len(y) < self.min_samples
                or len(set(y)) == 1):
            return Counter(y).most_common(1)[0][0]

        n_feat = self.n_features or max(1, int(math.sqrt(len(X[0]))))
        feat, thresh = best_split(X, y, n_feat)
        lX, ly, rX, ry = split(X, y, feat, thresh)
        if not ly or not ry:
            return Counter(y).most_common(1)[0][0]

        return {
            "feat":   feat,
            "thresh": thresh,
            "left":   self.fit(lX, ly, depth+1),
            "right":  self.fit(rX, ry, depth+1),
        }

    def _predict_one(self, node, x):
        if not isinstance(node, dict):
            return node
        if x[node["feat"]] <= node["thresh"]:
            return self._predict_one(node["left"], x)
        return self._predict_one(node["right"], x)

    def train(self, X, y):
        self.tree = self.fit(X, y)

    def predict(self, X):
        return [self._predict_one(self.tree, x) for x in X]


class RandomForest:
    def __init__(self, n_trees=20, max_depth=8, min_samples=5):
        self.n_trees    = n_trees
        self.max_depth  = max_depth
        self.min_samples= min_samples
        self.trees: list[DecisionTree] = []

    def fit(self, X, y):
        n = len(X)
        self.trees = []
        n_feat = max(1, int(math.sqrt(len(X[0]))))
        for i in range(self.n_trees):
            # Bootstrap sample
            idxs = [random.randint(0, n-1) for _ in range(n)]
            bX   = [X[i] for i in idxs]
            by   = [y[i] for i in idxs]
            tree = DecisionTree(self.max_depth, self.min_samples, n_feat)
            tree.train(bX, by)
            self.trees.append(tree)
            print(f"\r  Training tree {i+1}/{self.n_trees}...", end="", flush=True)
        print()

    def predict(self, X):
        all_preds = [tree.predict(X) for tree in self.trees]
        final = []
        for i in range(len(X)):
            votes = [all_preds[t][i] for t in range(self.n_trees)]
            final.append(Counter(votes).most_common(1)[0][0])
        return final

    def predict_proba(self, x: list) -> dict:
        votes = Counter()
        for tree in self.trees:
            votes[tree.predict([x])[0]] += 1
        total = sum(votes.values())
        return {k: v/total for k, v in votes.items()}

    def save(self, path: str):
        def serialize(node):
            if isinstance(node, dict):
                return {"type":"node","feat":node["feat"],"thresh":node["thresh"],
                        "left":serialize(node["left"]),"right":serialize(node["right"])}
            return {"type":"leaf","val":node}
        data = {"n_trees":self.n_trees,"trees":[serialize(t.tree) for t in self.trees]}
        with open(path, "w") as f:
            json.dump(data, f)

    def load(self, path: str):
        def deserialize(d):
            if d["type"] == "leaf":
                return d["val"]
            t = DecisionTree()
            t.tree = {"feat":d["feat"],"thresh":d["thresh"],
                      "left":deserialize(d["left"]),"right":deserialize(d["right"])}
            return t

        with open(path) as f:
            data = json.load(f)
        self.trees = []
        for td in data["trees"]:
            dt = DecisionTree()
            dt.tree = {"feat":td["feat"],"thresh":td["thresh"],
                       "left": self._deser(td["left"]),
                       "right":self._deser(td["right"])}
            self.trees.append(dt)

    def _deser(self, d):
        if d["type"] == "leaf": return d["val"]
        return {"feat":d["feat"],"thresh":d["thresh"],
                "left":self._deser(d["left"]),"right":self._deser(d["right"])}


# ── Data generation (synthetic NSL-KDD-like) ─────────────────────────────────

def generate_synthetic_data(n: int = 2000) -> tuple[list, list]:
    """Generate synthetic network flow data for demo/testing."""
    random.seed(42)
    X, y = [], []
    n_feats = len(NUMERIC_FEATURES)

    for _ in range(n):
        cls = random.choices([0,1,2,3,4], weights=[50,25,15,7,3])[0]
        row = [0.0] * n_feats

        if cls == 0:  # Normal
            row[0] = random.uniform(0, 100)    # duration
            row[1] = random.uniform(100, 10000) # src_bytes
            row[2] = random.uniform(50, 5000)   # dst_bytes
            row[8] = 1                           # logged_in
            row[16]= random.randint(1, 100)
            row[21]= random.uniform(0.8, 1.0)   # same_srv_rate

        elif cls == 1:  # DoS
            row[0] = 0                           # short duration
            row[1] = random.randint(0, 10)       # tiny src_bytes
            row[2] = 0
            row[16]= random.randint(200, 511)    # high count
            row[18]= random.uniform(0.8, 1.0)    # high serror_rate

        elif cls == 2:  # Probe
            row[0] = random.uniform(0, 5)
            row[1] = random.uniform(10, 500)
            row[16]= random.randint(50, 200)
            row[23]= random.uniform(0.5, 1.0)    # diff_srv_rate

        elif cls == 3:  # R2L
            row[0] = random.uniform(1, 50)
            row[1] = random.uniform(1000, 50000)
            row[7] = random.randint(1, 10)       # num_failed_logins

        elif cls == 4:  # U2R
            row[0] = random.uniform(1, 20)
            row[10]= 1                            # root_shell
            row[11]= 1                            # su_attempted
            row[12]= random.randint(1, 10)        # num_root

        # Add noise
        for i in range(n_feats):
            row[i] += random.gauss(0, 0.05)
            row[i] = max(0, row[i])

        X.append(row)
        y.append(cls)

    return X, y


# ── CSV loader ────────────────────────────────────────────

def load_csv(path: str, label_col: str = "label") -> tuple[list, list, list]:
    X, y, headers = [], [], []
    label_map = {
        "normal": 0, "dos": 1, "probe": 2, "r2l": 3, "u2r": 4,
        "neptune": 1, "smurf": 1, "portsweep": 2, "ipsweep": 2,
        "satan": 2, "back": 1, "warezclient": 3, "guess_passwd": 3,
    }

    with open(path) as f:
        reader = csv.DictReader(f)
        headers = reader.fieldnames or []
        for row in reader:
            try:
                lbl_raw = row.get(label_col, "normal").lower().strip(".")
                lbl = label_map.get(lbl_raw, 0)
                feats = []
                for h in headers:
                    if h != label_col:
                        try:
                            feats.append(float(row[h]))
                        except (ValueError, TypeError):
                            feats.append(0.0)
                X.append(feats)
                y.append(lbl)
            except Exception:
                continue

    return X, y, headers


# ── Evaluation ────────────────────────────────────────────

def evaluate(y_true, y_pred) -> dict:
    classes = sorted(set(y_true) | set(y_pred))
    metrics = {}
    for cls in classes:
        tp = sum(1 for a, p in zip(y_true, y_pred) if a == cls and p == cls)
        fp = sum(1 for a, p in zip(y_true, y_pred) if a != cls and p == cls)
        fn = sum(1 for a, p in zip(y_true, y_pred) if a == cls and p != cls)
        prec = tp / (tp + fp) if (tp + fp) else 0
        rec  = tp / (tp + fn) if (tp + fn) else 0
        f1   = 2 * prec * rec / (prec + rec) if (prec + rec) else 0
        metrics[ATTACK_LABEL.get(cls, str(cls))] = {
            "precision": round(prec, 3),
            "recall":    round(rec, 3),
            "f1":        round(f1, 3),
            "support":   sum(1 for a in y_true if a == cls),
        }
    accuracy = sum(1 for a, p in zip(y_true, y_pred) if a == p) / max(len(y_true), 1)
    return {"accuracy": round(accuracy, 4), "per_class": metrics}


def print_metrics(metrics: dict):
    print(c("bold", "\n  Classification Report:"))
    print(f"  {'Class':<12} {'Precision':>10} {'Recall':>10} {'F1':>10} {'Support':>10}")
    print("  " + "─" * 48)
    for cls, m in metrics["per_class"].items():
        col = ATTACK_COLOR.get(ATTACK_CLASSES.get(cls.lower(), 0), "dim")
        print(f"  {c(col,cls):<22} {m['precision']:>10.3f} {m['recall']:>10.3f} "
              f"{m['f1']:>10.3f} {m['support']:>10}")
    print(c("bold", f"\n  Overall Accuracy: {metrics['accuracy']:.2%}"))


# ── Main ──────────────────────────────────────────────────

MODEL_FILE = "nids_model.json"

def main():
    parser = argparse.ArgumentParser(
        description="ML-Based NIDS — Batch 2 Project #72",
        epilog="""
Examples:
  python ml_nids.py --train          # train on synthetic data
  python ml_nids.py --train --data nsl_kdd.csv
  python ml_nids.py --predict --data test.csv
  python ml_nids.py --demo           # train + evaluate demo
        """
    )
    parser.add_argument("--train",   action="store_true")
    parser.add_argument("--predict", action="store_true")
    parser.add_argument("--demo",    action="store_true", help="Full train+eval on synthetic data")
    parser.add_argument("--data",    help="CSV file with features")
    parser.add_argument("--label",   default="label", help="Label column name [default: label]")
    parser.add_argument("--model",   default=MODEL_FILE)
    parser.add_argument("--trees",   type=int, default=20)
    parser.add_argument("--depth",   type=int, default=8)
    parser.add_argument("-o","--output", help="Save predictions to JSON")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║    ML-Based Intrusion Detection      ║
║  Batch 2 — Intrusion Detection       ║
╚══════════════════════════════════════╝"""))

    if args.demo or (not args.train and not args.predict):
        print(c("dim", "[*] Generating synthetic network flow data..."))
        X, y = generate_synthetic_data(3000)

        # Train/test split
        split_n = int(len(X) * 0.8)
        idxs    = list(range(len(X)))
        random.shuffle(idxs)
        train_i = idxs[:split_n]
        test_i  = idxs[split_n:]
        X_train = [X[i] for i in train_i]
        y_train = [y[i] for i in train_i]
        X_test  = [X[i] for i in test_i]
        y_test  = [y[i] for i in test_i]

        dist = Counter(y_train)
        print(c("dim", f"[*] Training set: {len(X_train)} samples"))
        for cls, cnt in sorted(dist.items()):
            print(c("dim", f"    {ATTACK_LABEL[cls]:<10}: {cnt:>5}"))

        print(c("cyan", "\n[*] Training Random Forest..."))
        start = time.time()
        rf    = RandomForest(n_trees=args.trees, max_depth=args.depth)
        rf.fit(X_train, y_train)
        print(c("green", f"[+] Trained in {time.time()-start:.1f}s"))

        print(c("cyan", "\n[*] Evaluating on test set..."))
        preds   = rf.predict(X_test)
        metrics = evaluate(y_test, preds)
        print_metrics(metrics)

        # Show a few sample predictions
        print(c("bold", "\n  Sample Predictions:"))
        print(f"  {'#':<5} {'True':<12} {'Predicted':<12} {'Confidence'}")
        print("  " + "─" * 45)
        for i in random.sample(range(len(X_test)), min(10, len(X_test))):
            true_lbl = ATTACK_LABEL[y_test[i]]
            pred_lbl = ATTACK_LABEL[preds[i]]
            proba    = rf.predict_proba(X_test[i])
            conf     = max(proba.values())
            match    = "✓" if y_test[i] == preds[i] else "✗"
            col = "green" if match == "✓" else "red"
            print(f"  {c(col,match):<8} {true_lbl:<12} {pred_lbl:<12} {conf:.1%}")

        if args.output:
            with open(args.output, "w") as f:
                json.dump({"metrics": metrics, "n_train": len(X_train),
                           "n_test": len(X_test)}, f, indent=2)
            print(c("cyan", f"[*] Report saved to {args.output}"))
        return

    if args.train:
        if args.data:
            print(c("dim", f"[*] Loading {args.data}..."))
            X, y, _ = load_csv(args.data, args.label)
            print(c("dim", f"[*] Loaded {len(X)} samples"))
        else:
            print(c("dim", "[*] No data file given, using synthetic data..."))
            X, y = generate_synthetic_data(2000)

        rf = RandomForest(n_trees=args.trees, max_depth=args.depth)
        print(c("cyan", f"\n[*] Training {args.trees} trees (depth {args.depth})..."))
        rf.fit(X, y)
        rf.save(args.model)
        print(c("green", f"[+] Model saved to {args.model}"))

    if args.predict:
        if not os.path.exists(args.model):
            print(c("red", f"[!] Model not found: {args.model}. Run --train first."))
            sys.exit(1)
        rf = RandomForest()
        rf.load(args.model)

        if args.data:
            X, y_true, _ = load_csv(args.data, args.label)
        else:
            print(c("dim", "[*] No data file, using synthetic test data..."))
            X, y_true = generate_synthetic_data(500)

        preds = rf.predict(X)
        metrics = evaluate(y_true, preds)
        print_metrics(metrics)

        if args.output:
            results = [{"true": ATTACK_LABEL.get(yt,"?"),
                        "pred": ATTACK_LABEL.get(yp,"?")}
                       for yt, yp in zip(y_true, preds)]
            with open(args.output, "w") as f:
                json.dump({"metrics": metrics, "predictions": results[:100]}, f, indent=2)
            print(c("cyan", f"[*] Results saved to {args.output}"))


if __name__ == "__main__":
    main()

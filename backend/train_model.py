import csv
import io
import random
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import joblib
import numpy as np
import requests
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import balanced_accuracy_score
from sklearn.model_selection import train_test_split

from modules.ml_module import FEATURE_COUNT, FEATURE_NAMES, extract_lexical_features


PHISHTANK_URL = "https://data.phishtank.com/data/online-valid.csv"
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
MODEL_PATH = Path(__file__).resolve().parent / "models" / "phishing_rf_model.pkl"
SAMPLES_PER_CLASS = 15000
RANDOM_SEED = 42
REQUEST_TIMEOUT_SECONDS = 60


def download_phishing_urls():
    response = requests.get(
        PHISHTANK_URL,
        headers={"User-Agent": "QRDefender-ML-Trainer/1.0"},
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    response.raise_for_status()

    reader = csv.DictReader(io.StringIO(response.content.decode("utf-8-sig", errors="replace")))
    urls = []
    for row in reader:
        url = (row.get("url") or "").strip()
        if not url:
            continue
        if row.get("verified", "yes").strip().lower() not in {"yes", "true", "1"}:
            continue
        if row.get("online", "yes").strip().lower() not in {"yes", "true", "1"}:
            continue
        parsed = urlparse(url)
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            urls.append(url)

    if not urls:
        raise RuntimeError("PhishTank returned no verified, online phishing URLs.")
    return urls


def download_benign_urls():
    response = requests.get(
        TRANCO_URL,
        headers={"User-Agent": "QRDefender-ML-Trainer/1.0"},
        timeout=REQUEST_TIMEOUT_SECONDS,
    )
    response.raise_for_status()

    urls = []
    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        csv_name = next(
            (name for name in archive.namelist() if name.lower().endswith(".csv")),
            None,
        )
        if csv_name is None:
            raise RuntimeError("Tranco archive did not contain a CSV ranking.")
        with archive.open(csv_name) as csv_file:
            reader = csv.reader(
                io.TextIOWrapper(csv_file, encoding="utf-8", errors="replace")
            )
            for row in reader:
                if len(row) < 2:
                    continue
                domain = row[1].strip().lower().rstrip(".")
                if domain and "." in domain and not domain.startswith("#"):
                    urls.append(f"https://{domain}")
                if len(urls) >= SAMPLES_PER_CLASS * 5:
                    break

    if not urls:
        raise RuntimeError("Tranco returned no usable benign domains.")
    return urls


def sample_training_urls(phishing_urls, benign_urls):
    rng = random.Random(RANDOM_SEED)
    phishing_urls = list(dict.fromkeys(phishing_urls))
    benign_urls = list(dict.fromkeys(benign_urls))

    phishing_hosts = {
        (urlparse(url).hostname or "").lower().rstrip(".")
        for url in phishing_urls
    }
    benign_urls = [
        url for url in benign_urls
        if (urlparse(url).hostname or "").lower().rstrip(".") not in phishing_hosts
    ]

    if min(len(phishing_urls), len(benign_urls)) < 500:
        raise RuntimeError(
            "Training requires at least 500 unique URLs from each public dataset "
            f"(phishing={len(phishing_urls)}, benign={len(benign_urls)})."
        )

    phishing_sample = rng.sample(
        phishing_urls,
        min(SAMPLES_PER_CLASS, len(phishing_urls)),
    )
    benign_sample = rng.sample(
        benign_urls,
        min(SAMPLES_PER_CLASS, len(benign_urls)),
    )
    return phishing_sample, benign_sample


def build_training_set(phishing_urls, benign_urls):
    phishing_sample, benign_sample = sample_training_urls(phishing_urls, benign_urls)
    urls = phishing_sample + benign_sample
    labels = np.asarray(
        [1] * len(phishing_sample) + [0] * len(benign_sample),
        dtype=np.int8,
    )
    features = np.vstack([extract_lexical_features(url)[0] for url in urls])
    if features.shape[1] != FEATURE_COUNT:
        raise RuntimeError(
            f"Feature extraction returned {features.shape[1]} values; expected {FEATURE_COUNT}."
        )
    return features, labels


def train_model():
    phishing_urls = download_phishing_urls()
    benign_urls = download_benign_urls()
    features, labels = build_training_set(phishing_urls, benign_urls)
    x_train, x_test, y_train, y_test = train_test_split(
        features,
        labels,
        test_size=0.2,
        random_state=RANDOM_SEED,
        stratify=labels,
    )

    model = RandomForestClassifier(
        n_estimators=300,
        random_state=RANDOM_SEED,
        class_weight="balanced",
        n_jobs=-1,
    )
    model.fit(x_train, y_train)
    balanced_accuracy = balanced_accuracy_score(y_test, model.predict(x_test))
    model.training_metadata = {
        "datasets": {
            "phishing": PHISHTANK_URL,
            "benign": TRANCO_URL,
        },
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "sample_counts": {
            "phishing": int(np.count_nonzero(labels == 1)),
            "benign": int(np.count_nonzero(labels == 0)),
        },
        "balanced_accuracy": float(balanced_accuracy),
        "feature_count": int(features.shape[1]),
        "feature_names": list(FEATURE_NAMES),
        "feature_schema_version": 2,
    }

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    print(f"PhishTank phishing URLs: {len(phishing_urls)}")
    print(f"Tranco benign domains: {len(benign_urls)}")
    print(f"Training samples: {len(labels)}")
    print(f"Holdout balanced accuracy: {balanced_accuracy:.3f}")
    print(f"Saved model: {MODEL_PATH}")
    return model


if __name__ == "__main__":
    train_model()

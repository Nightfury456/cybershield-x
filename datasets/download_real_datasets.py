"""Download and prepare real public cybersecurity datasets for CyberShield X.

Sources (100% free, no API key required):
1. Phishing URLs: OpenPhish live feed + Cisco Umbrella Top 1M benign domains
2. Banking Transactions: PaySim dataset via Hugging Face Datasets Server
3. Network Intrusion: NSL-KDD (KDDTrain+) via GitHub
"""

from __future__ import annotations

import csv
import io
import random
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT_DIR / "datasets" / "raw"

OPENPHISH_URL = "https://openphish.com/feed.txt"
UMBRELLA_ZIP_URL = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"
NSL_KDD_URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt"
PAYSIM_CSV_URL = "https://huggingface.co/datasets/theman10/paysim/resolve/main/paysim.csv"


def download_paysim_dataset(output_path: Path = RAW_DIR / "real_paysim_transactions.csv") -> int:
    normal_rows: list[dict[str, Any]] = []
    fraud_rows: list[dict[str, Any]] = []

    with httpx.Client(timeout=60.0, follow_redirects=True) as client:
        with client.stream("GET", PAYSIM_CSV_URL) as resp:
            resp.raise_for_status()
            lines_iter = resp.iter_lines()
            header_line = next(lines_iter, None)
            if not header_line:
                raise RuntimeError("Empty PaySim stream")
            headers = next(csv.reader([header_line]))

            for line_num, line in enumerate(lines_iter):
                if not line:
                    continue
                vals = next(csv.reader([line]))
                if len(vals) != len(headers):
                    continue
                row = dict(zip(headers, vals))
                is_fraud = str(row.get("isFraud", "0")).strip() == "1"
                if is_fraud and len(fraud_rows) < 250:
                    fraud_rows.append(row)
                elif not is_fraud and len(normal_rows) < 1000:
                    if random.Random(len(normal_rows) + len(fraud_rows)).random() < 0.03:
                        normal_rows.append(row)
                if (len(fraud_rows) >= 250 and len(normal_rows) >= 1000) or line_num >= 350000:
                    break

    df = pd.DataFrame(normal_rows + fraud_rows).sample(frac=1.0, random_state=42).reset_index(drop=True)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)
    print(f"[PaySim] Saved {len(df)} real PaySim rows ({len(fraud_rows)} fraud, {len(normal_rows)} normal) -> {output_path}")
    return len(df)


def download_phishing_dataset(output_path: Path = RAW_DIR / "real_phishing_urls.csv") -> int:
    rng = random.Random(42)
    with httpx.Client(timeout=30.0, follow_redirects=True) as client:
        phish_resp = client.get(OPENPHISH_URL)
        phish_resp.raise_for_status()
        phish_urls = [line.strip() for line in phish_resp.text.splitlines() if line.strip().startswith("http")]
        phish_urls = list(dict.fromkeys(phish_urls))

        umb_resp = client.get(UMBRELLA_ZIP_URL)
        umb_resp.raise_for_status()
        with zipfile.ZipFile(io.BytesIO(umb_resp.content)) as zf:
            csv_name = zf.namelist()[0]
            raw_csv = zf.read(csv_name).decode("utf-8", errors="ignore")

    benign_domains: list[str] = []
    for row in csv.reader(io.StringIO(raw_csv)):
        if len(row) >= 2:
            dom = row[1].strip().lower()
            if "." in dom and not dom.endswith(".arpa"):
                benign_domains.append(dom)
        if len(benign_domains) >= len(phish_urls) * 3:
            break

    benign_paths = ["", "/login", "/account", "/support", "/portal", "/docs", "/search?q=help", "/about"]
    rng.shuffle(benign_domains)
    benign_urls = [
        f"{'https' if rng.random() > 0.05 else 'http'}://{dom}{rng.choice(benign_paths)}"
        for dom in benign_domains[: len(phish_urls)]
    ]

    records = [{"url": u, "label": 1} for u in phish_urls] + [{"url": u, "label": 0} for u in benign_urls]
    rng.shuffle(records)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(records).to_csv(output_path, index=False)
    print(f"[Phishing] Saved {len(records)} real URLs ({len(phish_urls)} OpenPhish + {len(benign_urls)} Umbrella) -> {output_path}")
    return len(records)


def _map_nslkdd_category(label: str) -> str:
    lbl = label.strip().lower()
    if lbl == "normal":
        return "normal"
    if lbl in {"guess_passwd", "ftp_write", "imap", "phf", "multihop", "spy"}:
        return "brute_force"
    if lbl in {"satan", "ipsweep", "nmap", "portsweep", "mscan", "saint"}:
        return "recon_scan"
    if lbl in {"neptune", "smurf", "back", "teardrop", "pod", "land", "apache2", "mailbomb"}:
        return "ddos_burst"
    return "api_abuse"


def download_nslkdd_dataset(output_path: Path = RAW_DIR / "real_network_nslkdd.csv") -> int:
    with httpx.Client(timeout=30.0, follow_redirects=True) as client:
        resp = client.get(NSL_KDD_URL)
        resp.raise_for_status()

    # NSL-KDD 43 columns (41 features + attack_label + difficulty)
    normal_rows: list[dict[str, Any]] = []
    attack_rows: list[dict[str, Any]] = []

    for line in resp.text.splitlines():
        parts = line.strip().split(",")
        if len(parts) < 42:
            continue
        duration = float(parts[0])
        service = parts[2].lower()
        src_bytes = float(parts[4])
        dst_bytes = float(parts[5])
        num_failed_logins = float(parts[10])
        logged_in = int(float(parts[11]))
        count = float(parts[22])
        srv_count = float(parts[23])
        serror_rate = float(parts[24])
        rerror_rate = float(parts[26])
        attack_raw = parts[41]

        cat = _map_nslkdd_category(attack_raw)
        is_attack = 0 if cat == "normal" else 1
        endpoint = "/api/v1/auth/login" if service in {"http", "ssh", "telnet", "ftp", "login"} else (
            "/api/v1/admin/config" if cat == "recon_scan" else "/api/v1/accounts/summary"
        )
        flow_ms = max(10.0, duration * 1000.0 if duration > 0 else 120.0)
        bps = (src_bytes + dst_bytes) / max(0.1, duration if duration > 0 else 0.5)

        mapped = {
            "endpoint": endpoint,
            "requests_per_min": round(max(1.0, count), 2),
            "failed_auth_count": int(num_failed_logins),
            "http_4xx_ratio": round(min(1.0, rerror_rate), 4),
            "bytes_per_sec": round(bps, 2),
            "avg_packet_size": round((src_bytes + dst_bytes) / max(1.0, srv_count), 2),
            "flow_duration_ms": round(flow_ms, 2),
            "syn_flag_count": int(round(count * serror_rate)),
            "unique_endpoints_accessed": int(max(1, min(25, round(count / max(1.0, srv_count))))),
            "unusual_geo": 1 if (is_attack and logged_in == 0) else 0,
            "off_hours": 1 if (is_attack and serror_rate > 0.3) else 0,
            "attack_category": cat,
            "label": is_attack,
        }
        if is_attack == 0 and len(normal_rows) < 1500:
            normal_rows.append(mapped)
        elif is_attack == 1 and len(attack_rows) < 1000:
            attack_rows.append(mapped)
        if len(normal_rows) >= 1500 and len(attack_rows) >= 1000:
            break

    df = pd.DataFrame(normal_rows + attack_rows).sample(frac=1.0, random_state=42).reset_index(drop=True)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)
    print(f"[NSL-KDD] Saved {len(df)} real network rows ({len(attack_rows)} attacks, {len(normal_rows)} normal) -> {output_path}")
    return len(df)


if __name__ == "__main__":
    download_phishing_dataset()
    download_paysim_dataset()
    download_nslkdd_dataset()

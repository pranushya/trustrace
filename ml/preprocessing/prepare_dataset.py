from pathlib import Path
import numpy as np
import pandas as pd

BACKEND_DIR = Path(__file__).resolve().parents[2]
DATASETS_DIR = BACKEND_DIR / "datasets"
DATASETS_DIR.mkdir(parents=True, exist_ok=True)

DEFAULT_DATASET_PATH = DATASETS_DIR / "cic_ids2017_sample.csv"
EXTERNAL_CIC_PATH = DATASETS_DIR / "cic_ids2017.csv"

FEATURE_COLUMNS = [
    "duration_ms",
    "bytes_transferred",
    "packet_count",
    "dst_port",
    "is_outbound",
    "bytes_per_packet",
    "is_risky_port",
    "is_failed_or_rejected",
]

RISKY_PORTS = {21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 4444, 5900, 6667, 8443, 31337}


def generate_cic_aligned_dataset(output_path: Path = DEFAULT_DATASET_PATH, seed: int = 42) -> Path:
    """
    Generate a reproducible CIC-IDS2017-aligned network flow feature dataset
    containing benign SMB/HTTPS/DNS traffic and labeled anomalous flows
    (port scans, brute force auth bursts, and high-volume unusual outbound flows)
    for unsupervised Isolation Forest training and held-out evaluation.
    """
    rng = np.random.default_rng(seed)

    # 900 benign normal office flows
    n_benign = 900
    benign_ports = rng.choice([53, 80, 123, 443, 445, 9100], size=n_benign, p=[0.20, 0.12, 0.05, 0.45, 0.12, 0.06])
    benign_packets = rng.integers(2, 48, size=n_benign)
    benign_bytes = benign_packets * rng.integers(90, 950, size=n_benign)
    benign_dur = rng.integers(3, 450, size=n_benign)
    benign_outbound = rng.choice([0, 1], size=n_benign, p=[0.45, 0.55])
    benign_failed = rng.choice([0, 1], size=n_benign, p=[0.98, 0.02])

    benign_df = pd.DataFrame({
        "duration_ms": benign_dur,
        "bytes_transferred": benign_bytes,
        "packet_count": benign_packets,
        "dst_port": benign_ports,
        "is_outbound": benign_outbound,
        "bytes_per_packet": np.round(benign_bytes / np.maximum(benign_packets, 1), 2),
        "is_risky_port": np.isin(benign_ports, list(RISKY_PORTS)).astype(int),
        "is_failed_or_rejected": benign_failed,
        "label": 0,
        "traffic_family": "BENIGN",
    })

    # 60 PortScan-like flows
    n_scan = 60
    scan_ports = rng.choice([21, 22, 23, 80, 135, 139, 445, 1433, 3389, 5900, 8080], size=n_scan)
    scan_packets = rng.integers(1, 3, size=n_scan)
    scan_bytes = scan_packets * rng.integers(40, 74, size=n_scan)
    scan_df = pd.DataFrame({
        "duration_ms": rng.integers(1, 6, size=n_scan),
        "bytes_transferred": scan_bytes,
        "packet_count": scan_packets,
        "dst_port": scan_ports,
        "is_outbound": np.zeros(n_scan, dtype=int),
        "bytes_per_packet": np.round(scan_bytes / np.maximum(scan_packets, 1), 2),
        "is_risky_port": np.isin(scan_ports, list(RISKY_PORTS)).astype(int),
        "is_failed_or_rejected": rng.choice([0, 1], size=n_scan, p=[0.15, 0.85]),
        "label": 1,
        "traffic_family": "PortScan",
    })

    # 40 Brute-force auth failure flows (SSH / RDP)
    n_brute = 40
    brute_ports = rng.choice([22, 3389], size=n_brute)
    brute_packets = rng.integers(5, 16, size=n_brute)
    brute_bytes = brute_packets * rng.integers(50, 120, size=n_brute)
    brute_df = pd.DataFrame({
        "duration_ms": rng.integers(20, 120, size=n_brute),
        "bytes_transferred": brute_bytes,
        "packet_count": brute_packets,
        "dst_port": brute_ports,
        "is_outbound": np.zeros(n_brute, dtype=int),
        "bytes_per_packet": np.round(brute_bytes / np.maximum(brute_packets, 1), 2),
        "is_risky_port": np.ones(n_brute, dtype=int),
        "is_failed_or_rejected": np.ones(n_brute, dtype=int),
        "label": 1,
        "traffic_family": "SSH-Patator/BruteForce",
    })

    # 40 Unusual high-volume outbound exfiltration/C2-like flows
    n_exfil = 40
    exfil_ports = rng.choice([4444, 8443, 1337, 6667], size=n_exfil)
    exfil_packets = rng.integers(1400, 6000, size=n_exfil)
    exfil_bytes = exfil_packets * rng.integers(950, 1450, size=n_exfil)
    exfil_df = pd.DataFrame({
        "duration_ms": rng.integers(6000, 24000, size=n_exfil),
        "bytes_transferred": exfil_bytes,
        "packet_count": exfil_packets,
        "dst_port": exfil_ports,
        "is_outbound": np.ones(n_exfil, dtype=int),
        "bytes_per_packet": np.round(exfil_bytes / np.maximum(exfil_packets, 1), 2),
        "is_risky_port": np.ones(n_exfil, dtype=int),
        "is_failed_or_rejected": np.zeros(n_exfil, dtype=int),
        "label": 1,
        "traffic_family": "UnusualOutbound",
    })

    df = pd.concat([benign_df, scan_df, brute_df, exfil_df], ignore_index=True)
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    df.to_csv(output_path, index=False)
    return output_path


def load_and_clean_dataset() -> tuple[pd.DataFrame, str]:
    """
    Load external CIC-IDS2017 CSV if provided in backend/datasets/cic_ids2017.csv,
    otherwise load/generate the CIC-IDS2017-aligned sample dataset.
    Clean missing/infinite values and normalize feature columns.
    """
    if EXTERNAL_CIC_PATH.exists():
        raw = pd.read_csv(EXTERNAL_CIC_PATH)
        raw.columns = [c.strip() for c in raw.columns]
        # Map standard CIC-IDS2017 columns if present
        if "Flow Duration" in raw.columns and "Destination Port" in raw.columns:
            fwd_bytes = raw.get("Total Length of Fwd Packets", pd.Series(0, index=raw.index)).fillna(0)
            bwd_bytes = raw.get("Total Length of Bwd Packets", pd.Series(0, index=raw.index)).fillna(0)
            fwd_pkts = raw.get("Total Fwd Packets", pd.Series(1, index=raw.index)).fillna(1)
            bwd_pkts = raw.get("Total Backward Packets", pd.Series(0, index=raw.index)).fillna(0)
            total_bytes = (fwd_bytes + bwd_bytes).clip(lower=0)
            total_pkts = (fwd_pkts + bwd_pkts).clip(lower=1)
            dst_port = raw["Destination Port"].fillna(0).astype(int)
            label_col = raw.get("Label", pd.Series("BENIGN", index=raw.index)).astype(str)

            df = pd.DataFrame({
                "duration_ms": (raw["Flow Duration"].fillna(0) / 1000.0).clip(lower=0),
                "bytes_transferred": total_bytes,
                "packet_count": total_pkts,
                "dst_port": dst_port,
                "is_outbound": (~dst_port.isin([53, 123, 445])).astype(int),
                "bytes_per_packet": total_bytes / total_pkts,
                "is_risky_port": dst_port.isin(RISKY_PORTS).astype(int),
                "is_failed_or_rejected": (raw.get("RST Flag Count", pd.Series(0, index=raw.index)).fillna(0) > 0).astype(int),
                "label": (label_col.str.upper() != "BENIGN").astype(int),
                "traffic_family": label_col,
            })
            dataset_name = "CIC-IDS2017 (External CSV)"
        else:
            df = raw
            dataset_name = "Custom CSV Dataset"
    else:
        if not DEFAULT_DATASET_PATH.exists():
            generate_cic_aligned_dataset(DEFAULT_DATASET_PATH)
        df = pd.read_csv(DEFAULT_DATASET_PATH)
        dataset_name = "CIC-IDS2017-Aligned Benchmark Sample (1,040 Flows)"

    df = df.replace([np.inf, -np.inf], np.nan).dropna(subset=FEATURE_COLUMNS)
    for col in FEATURE_COLUMNS:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)
    return df, dataset_name

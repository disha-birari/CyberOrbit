import json
import logging
import os
from pathlib import Path
from typing import Dict

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent.parent
TEST_MODE = os.getenv("CYBERORBIT_TEST_MODE", "").strip().lower() in {"1", "true", "yes"}
if not TEST_MODE:
    try:
        from dotenv import load_dotenv
        dotenv_path = BASE_DIR / ".env"
        if dotenv_path.exists():
            load_dotenv(dotenv_path)
    except ImportError:
        pass


_PLACEHOLDER_VALUES = {
    "https://your-project-ref.supabase.co",
    "your-supabase-service-role-key",
    "your-supabase-anon-key",
    "your-gemini-api-key",
}


def _clean_env(*names: str) -> str:
    for name in names:
        val = (os.getenv(name) or "").strip()
        if val and val not in _PLACEHOLDER_VALUES:
            return val
    return ""


def _load_json_env(var_name: str, default: Dict) -> Dict:
    raw = os.getenv(var_name, "").strip()
    if not raw:
        return dict(default)
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return parsed
        logger.warning(
            "Environment variable %s must decode to a JSON object, got %s; using default.",
            var_name,
            type(parsed).__name__,
        )
    except (json.JSONDecodeError, ValueError) as exc:
        logger.warning(
            "Malformed JSON in environment variable %s (%s); falling back to default.",
            var_name,
            exc,
        )
    return dict(default)


class Settings:
    # Project Paths
    BASE_DIR: Path = BASE_DIR
    SECURITY_DATA_DIR: Path = BASE_DIR / "security-data"
    EVE_JSON_PATH: Path = SECURITY_DATA_DIR / "suricata-output" / "eve.json"
    PCAP_DIR: Path = SECURITY_DATA_DIR / "pcaps"
    MODEL_DIR: Path = BASE_DIR / "backend" / "ml" / "models"

    # Test Mode Flag (disables live .env/Supabase/Redis connections during unit tests)
    TEST_MODE: bool = TEST_MODE

    # Supabase Credentials (Backend prefers service_role key before falling back to anon key)
    SUPABASE_URL: str = "" if TEST_MODE else _clean_env("SUPABASE_URL", "VITE_SUPABASE_URL")
    SUPABASE_KEY: str = (
        ""
        if TEST_MODE
        else _clean_env(
            "SUPABASE_SERVICE_ROLE_KEY",
            "SUPABASE_KEY",
            "VITE_SUPABASE_ANON_KEY",
        )
    )

    # Gemini AI Settings
    GEMINI_API_KEY: str = _clean_env("GEMINI_API_KEY")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

    # Configurable Asset Inventory & Criticality Weights (overridable via JSON env vars)
    ASSET_PORT_MAP: Dict[int, str] = {
        int(k): str(v)
        for k, v in _load_json_env(
            "CYBERORBIT_ASSET_MAP_JSON",
            {
                "80": "edge-api-01",
                "443": "auth-gateway-01",
                "3000": "soc-dashboard-web",
                "5432": "db-cluster-primary",
                "22": "bastion-ssh-01",
                "53": "dns-resolver-04",
                "8080": "app-server-02",
            },
        ).items()
    }
    ASSET_CRITICALITY_MULTIPLIERS: Dict[str, float] = {
        str(k): float(v)
        for k, v in _load_json_env(
            "CYBERORBIT_ASSET_CRITICALITY_JSON",
            {
                "CRITICAL": 1.4,
                "HIGH": 1.2,
                "MEDIUM": 1.0,
                "LOW": 0.8,
                "auth-gateway-01": 1.3,
                "db-cluster-primary": 1.4,
                "edge-api-01": 1.1,
                "bastion-ssh-01": 1.25,
                "dns-resolver-04": 1.0,
                "soc-dashboard-web": 1.0,
            },
        ).items()
    }

    # Risk Scoring Thresholds
    RISK_THRESHOLD_CRITICAL: int = int(os.getenv("RISK_THRESHOLD_CRITICAL", "80"))
    RISK_THRESHOLD_HIGH: int = int(os.getenv("RISK_THRESHOLD_HIGH", "60"))
    RISK_THRESHOLD_MEDIUM: int = int(os.getenv("RISK_THRESHOLD_MEDIUM", "40"))

    # ML Settings
    ANOMALY_CONTAMINATION: float = float(os.getenv("ANOMALY_CONTAMINATION", "0.05"))
    MODEL_PATH: Path = MODEL_DIR / "isolation_forest.pkl"

    # Real-Time Network Anomaly Detection Thresholds
    ANOMALY_MIN_BASELINE: int = int(os.getenv("ANOMALY_MIN_BASELINE", "10"))
    ANOMALY_BASELINE_WINDOW: int = int(os.getenv("ANOMALY_BASELINE_WINDOW", "300"))
    ANOMALY_VOLUME_ZSCORE: float = float(os.getenv("ANOMALY_VOLUME_ZSCORE", "3.0"))
    ANOMALY_PACKET_RATE_ZSCORE: float = float(os.getenv("ANOMALY_PACKET_RATE_ZSCORE", "3.0"))
    ANOMALY_PROTOCOL_MIN_SHARE: float = float(os.getenv("ANOMALY_PROTOCOL_MIN_SHARE", "0.02"))
    ANOMALY_UNEXPECTED_PAIR_REPEAT: int = int(os.getenv("ANOMALY_UNEXPECTED_PAIR_REPEAT", "4"))
    ANOMALY_SCORE_THRESHOLD: float = float(os.getenv("ANOMALY_SCORE_THRESHOLD", "0.65"))

    # Port Scanning Detection Thresholds (MITRE T1046)
    PORT_SCAN_PORT_THRESHOLD: int = int(os.getenv("PORT_SCAN_PORT_THRESHOLD", "10"))
    PORT_SCAN_OPEN_PORT_THRESHOLD: int = int(os.getenv("PORT_SCAN_OPEN_PORT_THRESHOLD", "20"))
    PORT_SCAN_HOST_THRESHOLD: int = int(os.getenv("PORT_SCAN_HOST_THRESHOLD", "8"))
    PORT_SCAN_WINDOW_SEC: int = int(os.getenv("PORT_SCAN_WINDOW_SEC", "60"))

    # Brute-Force Login Detection Thresholds (MITRE T1110)
    BRUTE_FORCE_FAIL_THRESHOLD: int = int(os.getenv("BRUTE_FORCE_FAIL_THRESHOLD", "5"))
    BRUTE_FORCE_ACCOUNT_THRESHOLD: int = int(os.getenv("BRUTE_FORCE_ACCOUNT_THRESHOLD", "3"))
    BRUTE_FORCE_DISTRIBUTED_IP_THRESHOLD: int = int(os.getenv("BRUTE_FORCE_DISTRIBUTED_IP_THRESHOLD", "4"))
    BRUTE_FORCE_WINDOW_SEC: int = int(os.getenv("BRUTE_FORCE_WINDOW_SEC", "120"))

    # DNS Tunnelling Detection Thresholds (MITRE T1071.004)
    DNS_MAX_QUERY_LEN: int = int(os.getenv("DNS_MAX_QUERY_LEN", "80"))
    DNS_MAX_LABEL_LEN: int = int(os.getenv("DNS_MAX_LABEL_LEN", "40"))
    DNS_MIN_ENTROPY: float = float(os.getenv("DNS_MIN_ENTROPY", "3.6"))
    DNS_QUERY_FREQ_THRESHOLD: int = int(os.getenv("DNS_QUERY_FREQ_THRESHOLD", "30"))
    DNS_UNIQUE_SUBDOMAIN_THRESHOLD: int = int(os.getenv("DNS_UNIQUE_SUBDOMAIN_THRESHOLD", "12"))
    DNS_LARGE_RESPONSE_BYTES: int = int(os.getenv("DNS_LARGE_RESPONSE_BYTES", "512"))
    DNS_NXDOMAIN_THRESHOLD: int = int(os.getenv("DNS_NXDOMAIN_THRESHOLD", "10"))
    DNS_WINDOW_SEC: int = int(os.getenv("DNS_WINDOW_SEC", "60"))

    # Suspicious Outbound Traffic Thresholds (MITRE T1041 / T1071)
    OUTBOUND_MIN_EXFIL_BYTES: int = int(os.getenv("OUTBOUND_MIN_EXFIL_BYTES", "50000"))
    OUTBOUND_MIN_BYTE_RATIO: float = float(os.getenv("OUTBOUND_MIN_BYTE_RATIO", "5.0"))
    OUTBOUND_REPEAT_CONN_THRESHOLD: int = int(os.getenv("OUTBOUND_REPEAT_CONN_THRESHOLD", "15"))
    OUTBOUND_BEACON_MIN_SAMPLES: int = int(os.getenv("OUTBOUND_BEACON_MIN_SAMPLES", "5"))
    OUTBOUND_BEACON_MAX_CV: float = float(os.getenv("OUTBOUND_BEACON_MAX_CV", "0.25"))
    OUTBOUND_WINDOW_SEC: int = int(os.getenv("OUTBOUND_WINDOW_SEC", "300"))

    def __init__(self):
        pass

settings = Settings()


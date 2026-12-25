import json
import logging
import os
from pathlib import Path
from typing import Dict

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent.parent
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

    # Supabase Credentials (Backend prefers service_role key before falling back to anon key)
    SUPABASE_URL: str = _clean_env("SUPABASE_URL", "VITE_SUPABASE_URL")
    SUPABASE_KEY: str = _clean_env(
        "SUPABASE_SERVICE_ROLE_KEY",
        "SUPABASE_KEY",
        "VITE_SUPABASE_ANON_KEY",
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
    def __init__(self):
        pass

settings = Settings()


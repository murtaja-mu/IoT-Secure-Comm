import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
CA_CERT = str(BASE_DIR / "certs" / "ca.crt")


def _load_dotenv(path):
    values = {}
    if not path.is_file():
        return values

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        values[key] = value
    return values


_dotenv = _load_dotenv(BASE_DIR / ".env")


def _env(name, default):
    return os.environ.get(name, _dotenv.get(name, default))


def _env_int(name, default):
    raw_value = _env(name, default)
    try:
        return int(raw_value)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"{name} must be an integer; received {raw_value!r}") from exc


BROKER_HOST = _env("BROKER_HOST", "127.0.0.1")
SECURE_PORT = _env_int("BROKER_PORT", 8883)
DASHBOARD_URL = _env("DASHBOARD_URL", "http://127.0.0.1:1880/sensor-data")
MAX_MSG_AGE_SECONDS = _env_int("MAX_MSG_AGE_SECONDS", 10)
TOPIC = "iot/sensors/data"

_shared_key_hex = _env("IOT_SHARED_KEY", "")
if len(_shared_key_hex) != 64:
    raise RuntimeError(
        "IOT_SHARED_KEY must be a 64-character hexadecimal string "
        "(32 bytes). Copy .env.example to .env and run "
        "'openssl rand -hex 32' to generate it."
    )

try:
    SHARED_KEY = bytes.fromhex(_shared_key_hex)
except ValueError as exc:
    raise RuntimeError(
        "IOT_SHARED_KEY contains non-hexadecimal characters. "
        "Run 'openssl rand -hex 32' to generate a valid key."
    ) from exc

if len(SHARED_KEY) != 32:
    raise RuntimeError("IOT_SHARED_KEY must decode to exactly 32 bytes.")

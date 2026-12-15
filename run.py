#!/usr/bin/env python3
"""Start OSINT Desk. Works locally, in the live preview, and in Google Colab."""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Preview/Colab proxies use varied Host headers. osint.config reads this at import time,
# so the default must be set before that import.
os.environ.setdefault("OSINT_STRICT_HOSTS", "0")

from osint.config import DEFAULT_PORT, load_secrets, ensure_data_dir  # noqa: E402


def main() -> None:
    ensure_data_dir()
    load_secrets()
    # Colab / preview entry point: bind all interfaces unless OSINT_HOST says otherwise.
    host = os.environ.get("OSINT_HOST", "0.0.0.0")
    port = int(os.environ.get("OSINT_PORT", str(DEFAULT_PORT)))
    import uvicorn

    uvicorn.run("osint.app:app", host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()

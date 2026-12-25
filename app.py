"""Khởi động giao diện DT076 bằng lệnh ``python app.py``."""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
STREAMLIT_APP = SRC / "package_risk" / "ui" / "app.py"


def main() -> None:
    """Chạy Streamlit và giữ lại các tùy chọn truyền từ dòng lệnh."""
    for output in (sys.stdout, sys.stderr):
        if hasattr(output, "reconfigure"):
            output.reconfigure(encoding="utf-8", errors="replace")

    sys.path.insert(0, str(SRC))
    os.environ["PYTHONPATH"] = os.pathsep.join(
        part for part in (str(SRC), os.environ.get("PYTHONPATH", "")) if part
    )

    try:
        from streamlit.web import cli as streamlit_cli
    except ModuleNotFoundError:
        raise SystemExit(
            "Chưa cài Streamlit. Hãy chạy: pip install -r requirements.lock"
        ) from None

    sys.argv = ["streamlit", "run", str(STREAMLIT_APP), *sys.argv[1:]]
    streamlit_cli.main()


if __name__ == "__main__":
    main()

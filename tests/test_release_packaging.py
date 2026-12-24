from __future__ import annotations

from pathlib import Path
import re
import subprocess
import sys

from api.server import AgenticSOCApp
from soc.__version__ import __version__

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_version_alignment_across_module_pyproject_and_changelog():
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, flags=re.MULTILINE)
    assert match is not None
    assert match.group(1) == __version__

    changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{__version__}]" in changelog


def test_cli_version_and_health_endpoint_report_version():
    proc = subprocess.run(
        [sys.executable, "-m", "soc.cli", "--version"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert __version__ in proc.stdout

    app = AgenticSOCApp(db_path=":memory:")
    try:
        status, _, payload = app.dispatch("GET", "/health")
        assert status == 200
        assert payload["version"] == __version__
    finally:
        app.close()

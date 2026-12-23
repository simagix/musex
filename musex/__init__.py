"""MuseX — local capability daemon. Codex has Astra; I built MuseX."""
from pathlib import Path

try:
    __version__ = (Path(__file__).resolve().parent.parent / "VERSION") \
        .read_text().strip()
except OSError:  # package copied without the repo-root VERSION file
    __version__ = "0.2.0"

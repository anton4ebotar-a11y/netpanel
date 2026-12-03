from pathlib import Path

from .config import RELEASE_ROOT


def read_version(root: Path | str | None = None) -> str:
    p = Path(root or RELEASE_ROOT) / "VERSION"
    try:
        return p.read_text().strip() or "0.0.0"
    except OSError:
        return "0.0.0"


def parse(v: str) -> tuple[int, ...]:
    try:
        return tuple(int(x) for x in v.strip().lstrip("v").split("."))
    except ValueError:
        raise ValueError(f"bad version: {v!r}")

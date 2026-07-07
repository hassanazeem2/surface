"""User configuration — defaults loaded from ~/.surface/config.json."""

from __future__ import annotations

import json
from pathlib import Path

DEFAULT_CONFIG_PATH = Path.home() / ".surface" / "config.json"

DEFAULTS: dict = {
    "profile": "standard",
    "outdir": "./reports",
    "auto_save": False,
    "auto_html": False,
    "db_path": None,
}


def load_config(path: Path | str | None = None) -> dict:
    cfg = dict(DEFAULTS)
    config_path = Path(path) if path else DEFAULT_CONFIG_PATH
    if config_path.is_file():
        try:
            loaded = json.loads(config_path.read_text())
            if isinstance(loaded, dict):
                cfg.update({k: v for k, v in loaded.items() if k in DEFAULTS or k.startswith("_")})
        except (json.JSONDecodeError, OSError):
            pass
    return cfg


def apply_config_defaults(args, cfg: dict) -> None:
    """Fill unset CLI args from config file."""
    if getattr(args, "profile", None) == "standard" and cfg.get("profile") != "standard":
        if "--profile" not in _raw_argv():
            args.profile = cfg["profile"]
    if getattr(args, "outdir", ".") == "." and cfg.get("outdir"):
        if "--outdir" not in _raw_argv():
            args.outdir = cfg["outdir"]
    if cfg.get("auto_save") and not getattr(args, "save", False):
        args.save = True
    if cfg.get("auto_html") and not getattr(args, "html", False):
        args.html = True
    if cfg.get("db_path") and not getattr(args, "db", None):
        args.db = cfg["db_path"]


def _raw_argv() -> list[str]:
    import sys
    return sys.argv

import os
import tomllib
from pathlib import Path
from .models import Finding, ScanConfig, display_path
from .rules import inspect_lines

def load_config(config_path: Path | None) -> ScanConfig:
    if config_path is None:
        return ScanConfig()
    with config_path.open("rb") as handle:
        raw = tomllib.load(handle)
    section = raw.get("scan", {})
    defaults = ScanConfig()
    return ScanConfig(tuple(section.get("extensions", defaults.extensions)), tuple(section.get("exclude", defaults.exclude)), int(section.get("max_file_size_kb", defaults.max_file_size_kb)))

def iter_files(target: Path, config: ScanConfig):
    if target.is_file():
        if target.suffix.lower() in config.extensions:
            yield target
        return
    for current_root, dirs, names in os.walk(target):
        dirs[:] = [d for d in dirs if d not in config.exclude]
        for name in names:
            path = Path(current_root) / name
            if path.suffix.lower() in config.extensions:
                yield path

def scan_path(target: Path, config: ScanConfig) -> list[Finding]:
    if not target.exists():
        raise FileNotFoundError(f"Target does not exist: {target}")
    root = target if target.is_dir() else target.parent
    findings = []
    for path in iter_files(target, config):
        try:
            if path.stat().st_size > config.max_file_size_kb * 1024:
                continue
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        findings.extend(inspect_lines(content.splitlines(), display_path(path, root)))
    return findings

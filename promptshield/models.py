from dataclasses import asdict, dataclass
from pathlib import Path

@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    path: str
    line: int
    snippet: str
    def to_dict(self) -> dict:
        return asdict(self)

@dataclass(frozen=True)
class ScanConfig:
    extensions: tuple[str, ...] = (".py", ".js", ".jsx", ".ts", ".tsx", ".md", ".txt", ".prompt", ".jinja", ".j2")
    exclude: tuple[str, ...] = (".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".tox")
    max_file_size_kb: int = 512

def display_path(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)

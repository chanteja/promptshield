from promptshield.models import ScanConfig
from promptshield.scanner import scan_path

def test_scans_supported_files_and_skips_unsupported(tmp_path):
    (tmp_path / "app.py").write_text('api_key = "sk-1234567890abcdefghijklmnop"')
    (tmp_path / "notes.csv").write_text('api_key = "sk-1234567890abcdefghijklmnop"')
    findings = scan_path(tmp_path, ScanConfig())
    assert sum(x.rule_id == "PS001" for x in findings) == 1

def test_excludes_directories(tmp_path):
    folder = tmp_path / ".venv"
    folder.mkdir()
    (folder / "bad.py").write_text('api_key = "sk-1234567890abcdefghijklmnop"')
    assert scan_path(tmp_path, ScanConfig()) == []

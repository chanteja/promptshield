from promptshield.cli import main

def test_clean_file_returns_zero(tmp_path):
    file = tmp_path / "clean.py"
    file.write_text('print("hello")')
    assert main(["scan", str(file)]) == 0

def test_findings_return_one(tmp_path):
    file = tmp_path / "bad.py"
    file.write_text('api_key = "sk-1234567890abcdefghijklmnop"')
    assert main(["scan", str(file)]) == 1

def test_json_report(tmp_path):
    file = tmp_path / "bad.py"
    file.write_text('api_key = "sk-1234567890abcdefghijklmnop"')
    output = tmp_path / "report.json"
    assert main(["scan", str(file), "--format", "json", "--output", str(output)]) == 1
    assert '"rule_id": "PS001"' in output.read_text()

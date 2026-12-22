# PromptShield

**A lightweight static security scanner for LLM application repositories.**

PromptShield scans source files and prompt templates for risky patterns that can expose secrets, mix untrusted input into prompts, or weaken instruction boundaries. It runs locally and can be used in CI.

> Early-stage project: findings are heuristic signals, not proof of exploitability. Review every finding.

## Features
- Detects common hardcoded credential patterns and redacts matched secrets in output.
- Flags likely direct interpolation of user/request input into prompt construction.
- Flags prompt text that asks to ignore earlier instructions or reveal hidden prompts.
- Scans Python, JavaScript, TypeScript, Markdown, text and prompt-template files.
- Supports text/JSON reports, severity filtering, exclusions and CI-friendly exit codes.
- No network requests; scanned source stays local.

## Requirements
Python 3.10+; no third-party runtime dependencies.

## Install
```bash
git clone https://github.com/YOUR_USERNAME/promptshield.git
cd promptshield
python -m pip install -e .
```

## Usage
```bash
promptshield scan .
promptshield scan ./src --format json --output promptshield-report.json
promptshield scan . --min-severity high
```
Exit codes: `0` no findings at/above threshold; `1` findings; `2` scan or argument error.

## Rules
| Rule | Severity | Meaning |
|---|---|---|
| PS001 | High | Possible hardcoded credential or secret |
| PS002 | Medium | User/request input may be directly interpolated into prompt construction |
| PS003 | Medium | Prompt text asks to ignore/override earlier instructions |
| PS004 | Low | Prompt text appears to request hidden system/developer instructions |

These are heuristic checks and can produce false positives or miss vulnerabilities. They do not replace threat modeling or runtime controls.

## Configuration
Create `.promptshield.toml`:
```toml
[scan]
exclude = [".git", ".venv", "node_modules", "dist", "build"]
extensions = [".py", ".js", ".ts", ".md", ".txt", ".prompt"]
max_file_size_kb = 512
```
Pass `--config path/to/file.toml` to use it.

## Development
```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Roadmap
- [ ] SARIF output
- [ ] Reviewed-finding baseline / suppression file
- [ ] More language-aware prompt-flow analysis
- [ ] Editor integrations
- [ ] Community-reviewed detection rules

## License
MIT. See [LICENSE](LICENSE).
"# promptshield" 

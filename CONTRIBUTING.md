# Contributing

Thanks for helping improve PromptShield.

## Development setup
```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Checks
```bash
pytest
ruff check .
```

## Pull requests
1. Search existing issues first; open an issue for substantial changes.
2. Keep changes focused and add tests for new rules and edge cases.
3. Explain likely false positives and false negatives.
4. Update docs when behavior changes.
5. Never include real credentials or private data in examples.

Contributions are provided under the project's MIT license.

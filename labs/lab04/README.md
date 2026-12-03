# Lab 04 - NVD CVE API 2.0 Client (Variant 15)

- Environment: .venv (Python 3.13.7), dependencies in requirements.txt.
- Variant in shared/student.py: 15 (threshold = 8.0, field = attackComplexity, expected = HIGH).
- Optional API key: NVD_API_KEY environment variable.

## Commands

- Offline sample: python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
- Live NVD API: python -m labs.lab04.main --cve CVE-2021-44228
- Tests: python -m pytest -v labs/lab04/tests
- Lint: ruff check labs/lab04 shared/student.py

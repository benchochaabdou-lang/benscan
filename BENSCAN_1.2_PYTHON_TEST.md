# BenScan 1.2 — Python test build

This is an isolated test copy. It does not replace the Android app or the main branch.

## Requirements
- Python 3.10 or newer
- Install dependencies:

```bash
python -m pip install -r requirements-benscan-1.2-test.txt
```

## Run
From the repository root:

```bash
python app/src/main/python/benscan_1_2_python_test.py
```

Then open the local URL printed in the terminal (normally http://127.0.0.1:5000).

To use a different port:

```bash
BENSCAN_PORT=5050 python app/src/main/python/benscan_1_2_python_test.py
```

On Android, use a Python environment that supports Flask and installs the listed packages. Keep the test server running while opening the printed local URL in the phone browser.

Only scan systems and networks you own or are explicitly authorized to test.

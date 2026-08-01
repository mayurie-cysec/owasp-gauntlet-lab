#!/usr/bin/env bash
# Run the lab WITHOUT Docker (isolated localhost). Requires Python 3.10+.
set -e
cd "$(dirname "$0")"
python3 -m venv .venv 2>/dev/null || true
. .venv/bin/activate
pip install --quiet -r requirements.txt
python build.py           # provision fresh random flags
cd app
echo "-------------------------------------------------------------"
echo " NimbusOps lab -> http://127.0.0.1:5000   (Ctrl-C to stop)"
echo " Deliberately vulnerable. Keep it on localhost only."
echo "-------------------------------------------------------------"
python app.py

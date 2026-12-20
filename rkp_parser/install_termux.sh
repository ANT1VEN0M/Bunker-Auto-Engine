#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
pkg update -y
pkg install -y python curl
python -m pip install -r requirements.txt
python main.py --install-cores --engine both "$@"

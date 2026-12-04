#!/bin/bash
set -euo pipefail
tool_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$tool_dir"
python3 -c 'import sys; assert sys.version_info >= (3, 10), "Python 3.10 or newer is required"'
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
printf '\n安装完成。双击 Open ONT Tool.command 打开本机界面。\n'

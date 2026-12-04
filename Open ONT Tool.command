#!/bin/bash
set -euo pipefail
tool_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$tool_dir"
if [[ ! -x "$tool_dir/.venv/bin/python" ]]; then
    "$tool_dir/setup.command"
fi
exec "$tool_dir/.venv/bin/python" "$tool_dir/ui_server.py"

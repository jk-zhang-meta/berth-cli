#!/usr/bin/env bash
# Read-only workstation metadata helper reading /run/sys-state/workstation.json.
set -euo pipefail

STATE_FILE="/run/sys-state/workstation.json"
MODE="summary"
FIELD=""

usage() {
  cat <<'EOF'
Usage: workstation-info [--json | --field <name>] [--state-file <path>]

Reads workstation environment metadata (host_os, host_arch, mode, shell,
workspace, mounts) from /run/sys-state/workstation.json in read-only mode.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json)
      MODE="json"
      shift
      ;;
    --field)
      [[ $# -ge 2 ]] || { printf 'error: --field requires a key name\n' >&2; exit 2; }
      MODE="field"
      FIELD="$2"
      shift 2
      ;;
    --state-file)
      [[ $# -ge 2 ]] || { printf 'error: --state-file requires a path\n' >&2; exit 2; }
      STATE_FILE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'error: unknown option: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

if [[ ! -r "$STATE_FILE" ]]; then
  printf 'error: workstation state unavailable: %s\n' "$STATE_FILE" >&2
  exit 1
fi

if command -v jq >/dev/null 2>&1; then
  case "$MODE" in
    json)
      jq -c '.' "$STATE_FILE"
      ;;
    field)
      if ! jq -e --arg k "$FIELD" 'has($k)' "$STATE_FILE" >/dev/null 2>&1; then
        printf 'error: field not found: %s\n' "$FIELD" >&2
        exit 1
      fi
      jq -r --arg k "$FIELD" '.[$k] | if type == "string" then . else tojson end' "$STATE_FILE"
      ;;
    summary)
      jq -r '
        "host_os: " + (.host_os // .os // "unknown"),
        "host_arch: " + (.host_arch // "unknown"),
        "mode: " + (.mode // "unknown"),
        "shell: " + (.shell // "unknown"),
        "workspace: " + (.workspace // .workspace_path // "unknown"),
        "mounts: " + (
          if (.mounts | type) == "array" and (.mounts | length) > 0 then
            (.mounts | map(if type == "string" then . else (.mount_point // .target // .path // tojson) end) | join(", "))
          else
            "none"
          end
        )
      ' "$STATE_FILE"
      ;;
  esac
elif command -v python3 >/dev/null 2>&1; then
  python3 - "$STATE_FILE" "$MODE" "$FIELD" <<'PY'
import json, sys

path, mode, field = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, "r", encoding="utf-8") as fh:
    data = json.load(fh)
if not isinstance(data, dict):
    sys.stderr.write("error: invalid workstation state format\n")
    sys.exit(1)

if mode == "json":
    print(json.dumps(data, separators=(",", ":"), sort_keys=True))
elif mode == "field":
    if field not in data:
        sys.stderr.write(f"error: field not found: {field}\n")
        sys.exit(1)
    val = data[field]
    print(val if isinstance(val, str) else json.dumps(val, separators=(",", ":")))
else:
    host_os = data.get("host_os") or data.get("os") or "unknown"
    host_arch = data.get("host_arch") or "unknown"
    ws_mode = data.get("mode") or "unknown"
    shell = data.get("shell") or "unknown"
    workspace = data.get("workspace") or data.get("workspace_path") or "unknown"
    mounts = data.get("mounts")
    if isinstance(mounts, list) and mounts:
        rendered = []
        for item in mounts:
            if isinstance(item, str):
                rendered.append(item)
            elif isinstance(item, dict):
                rendered.append(str(item.get("mount_point") or item.get("target") or item.get("path") or json.dumps(item, separators=(",", ":"))))
            else:
                rendered.append(json.dumps(item, separators=(",", ":")))
        mounts_str = ", ".join(rendered)
    else:
        mounts_str = "none"
    print(f"host_os: {host_os}")
    print(f"host_arch: {host_arch}")
    print(f"mode: {ws_mode}")
    print(f"shell: {shell}")
    print(f"workspace: {workspace}")
    print(f"mounts: {mounts_str}")
PY
else
  printf 'error: jq or python3 is required to parse %s\n' "$STATE_FILE" >&2
  exit 1
fi

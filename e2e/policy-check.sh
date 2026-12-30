#!/usr/bin/env bash
# Runs the scenarios of one policy repo through the emulator, the plugin and the real agent, and says what its policies
# make of them.
#
#   e2e/policy-check.sh POLICY_REPO POLICIES RUN [SCENARIO...]
#
# POLICY_REPO is a folder of e2e/scenarios, POLICIES the folder policies/ of a checkout of that repo, and RUN a run of
# e2e/plugin.yaml. Without a SCENARIO all of the repo are checked. It needs Go, and harness with harness-policy in PATH:
# both are in the archive of the release that emulator/go.mod names.
#
# OUT names a new folder for the reports. It is kept, and a temporary one is not.
set -euo pipefail

if [ $# -lt 3 ]; then
  sed -n '2,/^set/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2
  exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
repo=$1 policies=$(cd "$2" && pwd) run=$3
shift 3
[ $# -gt 0 ] || set -- "$root/e2e/scenarios/$repo"/*/*.yaml

work=$(mktemp -d)
emulator=
# shellcheck disable=SC2329 # the trap calls it
clean() {
  [ -z "$emulator" ] || kill "$emulator" 2>/dev/null || true
  rm -rf "$work"
}
trap clean EXIT

agent=$(cd "$root" && go list -m -f '{{.Version}}' github.com/compliance-framework/agent)
GOBIN="$work" go install "github.com/compliance-framework/agent@$agent"
go build -C "$root" -o "$work/plugin" .
go build -C "$root/integration" -o "$work/emulator" ./emulator

"$work/emulator" --listen 127.0.0.1:0 --creds-out "$work/creds.json" >"$work/emulator.log" 2>&1 &
emulator=$!
address=
for _ in $(seq 100); do
  address=$(grep -oE 'http://127\.0\.0\.1:[0-9]+' "$work/emulator.log" | head -1 || true)
  [ -z "$address" ] || break
  sleep 0.1
done
if [ -z "$address" ]; then
  cat "$work/emulator.log" >&2
  exit 3
fi

harness policy check --contract "$root/emulator" --upstream "$address" --creds "$work/creds.json" \
  --checks "$root/e2e/scenarios/$repo/checks.json" --config "$root/e2e/plugin.yaml" --run "$run" \
  --agent "$work/agent" --plugin "$work/plugin" --policies "$policies" \
  --out "${OUT:-$work/reports}" "$@"

#!/usr/bin/env bash
set -euo pipefail
base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(git -C "$base" rev-parse --show-toplevel)
rev=$(git -C "$repo" rev-parse HEAD)
tree=$(git -C "$repo" rev-parse "$rev^{tree}")
if ! git -C "$repo" diff --quiet "$rev" --; then
  echo "Use a clean Git checkout to run this suite." >&2
  exit 2
fi
if (( $# > 1 )); then
  echo "Usage: $0 [new-evidence-directory]" >&2
  exit 2
fi
python=${PYTHON_BIN:-python3}
"$python" -I -c 'import sys; sys.exit(0 if sys.version_info[:2] == (3, 12) else "Python 3.12 is required")'
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir -- "$scratch/source" "$scratch/wheels"
git -C "$repo" archive --format=tar "$rev" > "$scratch/source.tar"
tar -xf "$scratch/source.tar" -C "$scratch/source"
read -r snapshot_digest _ < <(sha256sum "$scratch/source.tar")
wheel=agentcontainment-0.1.4-py3-none-any.whl
if [[ -n ${AC_WHEEL:-} ]]; then
  cp -- "$AC_WHEEL" "$scratch/wheels/$wheel"
else
  "$python" -I -m pip --isolated --disable-pip-version-check download \
    --index-url https://pypi.org/simple --only-binary=:all: --no-deps \
    -d "$scratch/wheels" agentcontainment==0.1.4
fi
(cd "$scratch/wheels"; printf '%s  %s\n' \
 '1884e684f0e4a18e36d00288b18b6b81bdacf5edd6b918607c726e0415b1323e' "$wheel" | sha256sum -c -)
"$python" -I -m venv "$scratch/venv"
"$scratch/venv/bin/python" -I -m pip --isolated --disable-pip-version-check install --no-index --no-deps "$scratch/wheels/$wheel"
"$scratch/venv/bin/python" -I -m pip --isolated --disable-pip-version-check check
output=${1:-"$(mktemp -d -t warrantkit-revocation-evidence.XXXXXX)/results"}
printf 'Evidence: %s\n' "$output"
"$scratch/venv/bin/python" -I "$scratch/source/qualification/revocation/runner.py" \
  "$scratch/source" "$output" "$rev" "$tree" "$snapshot_digest"

#!/usr/bin/env bash
set -euo pipefail

# Build canonical fairway-agent-<version>.tar.gz release tarball (also RPM Source0).
# Usage: bash agent/packaging/build-tarball.sh [VERSION] [OUT_DIR]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${AGENT_DIR}/.." && pwd)"

VERSION="${1:-}"
OUT_DIR="${2:-${REPO_ROOT}/dist}"

if [[ -z "${VERSION}" ]]; then
  VERSION="$(python3 -c "import pathlib, re; t = pathlib.Path('${AGENT_DIR}/fairway_agent/__init__.py').read_text(); print(re.search(r'__version__\s*=\s*\"([^\"]+)\"', t).group(1))")"
fi

# Strip optional leading 'v' from git tag versions
VERSION="${VERSION#v}"

if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.~+-][0-9A-Za-z._-]+)?$ ]]; then
  echo "Invalid version string: ${VERSION}" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
STAGE_PARENT="$(mktemp -d)"
trap 'rm -rf "${STAGE_PARENT}"' EXIT

TOP_DIR="fairway-agent-${VERSION}"
STAGE="${STAGE_PARENT}/${TOP_DIR}"
mkdir -p "${STAGE}"

cp "${AGENT_DIR}/pyproject.toml" "${STAGE}/pyproject.toml"
cp "${AGENT_DIR}/config.example.toml" "${STAGE}/config.example.toml"
cp -R "${AGENT_DIR}/fairway_agent" "${STAGE}/fairway_agent"
cp -R "${AGENT_DIR}/packaging" "${STAGE}/packaging"

if [[ -f "${REPO_ROOT}/README.md" ]]; then
  cp "${REPO_ROOT}/README.md" "${STAGE}/README.md"
fi
if [[ -f "${REPO_ROOT}/LICENSE" ]]; then
  cp "${REPO_ROOT}/LICENSE" "${STAGE}/LICENSE"
fi

# Clean any stray bytecode or caches from staged tree
find "${STAGE}" -name '__pycache__' -type d -exec rm -rf {} +
find "${STAGE}" -name '*.pyc' -delete

# Stamp canonical version into staged metadata (does not modify git working tree)
python3 - "${STAGE}" "${VERSION}" <<'PY'
import pathlib, re, sys
stage = pathlib.Path(sys.argv[1])
ver = sys.argv[2]

init_py = stage / "fairway_agent" / "__init__.py"
init_py.write_text(
    re.sub(r'__version__\s*=\s*"[^"]+"', f'__version__ = "{ver}"', init_py.read_text(encoding="utf-8")),
    encoding="utf-8",
)

pyproject = stage / "pyproject.toml"
pyproject.write_text(
    re.sub(r'(?m)^version\s*=\s*"[^"]+"', f'version = "{ver}"', pyproject.read_text(encoding="utf-8"), count=1),
    encoding="utf-8",
)
PY

TARBALL="${OUT_DIR}/${TOP_DIR}.tar.gz"
if tar --help 2>/dev/null | grep -q -- '--sort='; then
  tar --sort=name --owner=0 --group=0 --numeric-owner -czf "${TARBALL}" -C "${STAGE_PARENT}" "${TOP_DIR}"
else
  tar -czf "${TARBALL}" -C "${STAGE_PARENT}" "${TOP_DIR}"
fi

echo "${TARBALL}"

#!/usr/bin/env sh
# cooldeps bootstrap — point the JS, Python, and Go package managers at a
# cooldeps gating proxy (the "config only" use case).
#
# One script for macOS and Linux (both POSIX here). It detects which tools are
# installed and configures each, backs up any existing config, and drops a
# managed env-var block into your bash AND zsh profiles as a catch-all (CI and
# tools that only read env, e.g. uv). Idempotent — safe to re-run. Pass --revert
# to undo everything.
#
# Coverage:
#   JS      npm, pnpm, yarn (classic) via ~/.npmrc; yarn Berry via ~/.yarnrc.yml;
#           recent bun/deno also read ~/.npmrc.
#   Python  pip, pipenv via pip.conf; pdm via `pdm config`; uv via env
#           (UV_INDEX_URL); poetry is per-project (prints the command).
#   Go      the whole go toolchain via GOPROXY.
#   Shells  env-var block written to ~/.bashrc and ~/.zshrc (+ ~/.bash_profile /
#           ~/.zshenv when present).
#
# Usage:
#   COOLDEPS_HOST=https://my-proxy.example.com ./bootstrap.sh   # your instance
#   ./bootstrap.sh --revert        # undo (no COOLDEPS_HOST needed)
#
set -eu

HOST="${COOLDEPS_HOST:-}"        # the cooldeps proxy URL; required (except --revert)
NPM_REGISTRY="${HOST}/npm/"      # npm convention keeps the trailing slash
NPM_REGISTRY_BARE="${HOST}/npm"  # yarn Berry wants no trailing slash
PIP_INDEX="${HOST}/pypi/simple"
GO_PROXY="${HOST}/go"

NPMRC="${HOME}/.npmrc"
case "$(uname -s)" in
  Darwin) PIP_CONF="${HOME}/Library/Application Support/pip/pip.conf" ;;
  *)      PIP_CONF="${XDG_CONFIG_HOME:-$HOME/.config}/pip/pip.conf" ;;
esac

BEGIN_MARK="# >>> cooldeps >>>"
END_MARK="# <<< cooldeps <<<"

# profile_files lists the shell rc files that should carry the env block: always
# the interactive rc for bash and zsh, plus the login/env files when they exist.
profile_files() {
  set -- "$HOME/.bashrc" "$HOME/.zshrc"
  [ -f "$HOME/.bash_profile" ] && set -- "$@" "$HOME/.bash_profile"
  [ -f "$HOME/.zshenv" ] && set -- "$@" "$HOME/.zshenv"
  printf '%s\n' "$@"
}

# strip_block emits <file> with any existing cooldeps block removed.
strip_block() {
  awk -v b="$BEGIN_MARK" -v e="$END_MARK" '
    $0==b {insec=1; next} $0==e {insec=0; next} !insec {print}
  ' "$1" 2>/dev/null || true
}

# track records a file's pre-state EXACTLY ONCE so revert is precise and
# re-running never captures our own output: a pre-existing file is backed up to
# .cooldeps.bak (restored on revert); a file we create gets a .cooldeps.created
# marker (deleted on revert). The dir must exist before calling.
track() {
  f="$1"
  [ -f "${f}.cooldeps.bak" ] && return 0
  [ -f "${f}.cooldeps.created" ] && return 0
  if [ -f "$f" ]; then
    cp "$f" "${f}.cooldeps.bak"
  else
    : > "${f}.cooldeps.created"
  fi
}

# restore undoes track: bring back the original, or delete a file we created.
restore() {
  f="$1"
  if [ -f "${f}.cooldeps.bak" ]; then
    mv "${f}.cooldeps.bak" "$f"; echo "  restored $f"
  elif [ -f "${f}.cooldeps.created" ]; then
    rm -f "$f" "${f}.cooldeps.created"; echo "  removed $f (created by cooldeps)"
  elif [ -f "$f" ]; then
    echo "  (no backup for $f — edit it manually if needed)"
  fi
}

# yarn_major prints yarn's major version (0 if absent/unparseable).
yarn_major() {
  command -v yarn >/dev/null 2>&1 || { echo 0; return; }
  v="$(yarn --version 2>/dev/null || echo 0)"
  m="$(printf '%s' "$v" | sed 's/[^0-9].*//')"
  [ -n "$m" ] && echo "$m" || echo 0
}

# ----------------------------------------------------------------------------
# revert
# ----------------------------------------------------------------------------
if [ "${1:-}" = "--revert" ]; then
  echo "Reverting cooldeps client config…"
  restore "$NPMRC"
  restore "$PIP_CONF"
  if command -v go >/dev/null 2>&1; then
    go env -u GOPROXY 2>/dev/null || true
    echo "  go: unset GOPROXY"
  fi
  if [ "$(yarn_major)" -ge 2 ]; then
    yarn config unset npmRegistryServer -H >/dev/null 2>&1 || true
    echo "  yarn(berry): unset npmRegistryServer"
  fi
  if command -v pdm >/dev/null 2>&1; then
    pdm config --delete pypi.url >/dev/null 2>&1 || pdm config pypi.url "" >/dev/null 2>&1 || true
    echo "  pdm: cleared pypi.url"
  fi
  profile_files | while IFS= read -r f; do
    [ -f "$f" ] || continue
    tmp="$(mktemp)"; strip_block "$f" > "$tmp"; mv "$tmp" "$f"
    echo "  removed env block from $f"
  done
  echo "Done. Open a new shell to drop the env vars."
  exit 0
fi

if [ -z "$HOST" ]; then
  echo "error: set COOLDEPS_HOST to your cooldeps proxy URL, e.g." >&2
  echo "  COOLDEPS_HOST=https://cooldeps.example.com $0" >&2
  exit 2
fi

echo "Configuring package managers to use cooldeps at ${HOST}"

# ----------------------------------------------------------------------------
# JavaScript — ~/.npmrc covers npm, pnpm, yarn classic, recent bun/deno
# ----------------------------------------------------------------------------
track "$NPMRC"; touch "$NPMRC"
tmp="$(mktemp)"
grep -v '^registry=' "$NPMRC" > "$tmp" 2>/dev/null || true
printf 'registry=%s\n' "$NPM_REGISTRY" >> "$tmp"
mv "$tmp" "$NPMRC"
echo "  npm/pnpm/yarn1 -> registry=${NPM_REGISTRY}  (~/.npmrc)"
if [ "$(yarn_major)" -ge 2 ]; then
  if yarn config set npmRegistryServer "$NPM_REGISTRY_BARE" -H >/dev/null 2>&1; then
    echo "  yarn(berry)    -> npmRegistryServer=${NPM_REGISTRY_BARE}  (~/.yarnrc.yml)"
  else
    echo "  yarn(berry)    -> FAILED; run: yarn config set npmRegistryServer ${NPM_REGISTRY_BARE} -H"
  fi
fi

# ----------------------------------------------------------------------------
# Python — pip.conf (pip, pipenv); pdm via CLI; uv via env; poetry per-project
# ----------------------------------------------------------------------------
mkdir -p "$(dirname "$PIP_CONF")"; track "$PIP_CONF"
printf '[global]\nindex-url = %s\n' "$PIP_INDEX" > "$PIP_CONF"
echo "  pip/pipenv     -> index-url=${PIP_INDEX}  (${PIP_CONF})"
if command -v pdm >/dev/null 2>&1; then
  if pdm config pypi.url "$PIP_INDEX" >/dev/null 2>&1; then
    echo "  pdm            -> pypi.url=${PIP_INDEX}"
  else
    echo "  pdm            -> FAILED; run: pdm config pypi.url ${PIP_INDEX}"
  fi
fi
# uv reads UV_INDEX_URL (set in the env block below).
if command -v poetry >/dev/null 2>&1; then
  echo "  poetry         -> per-PROJECT only; inside each repo run:"
  echo "                    poetry source add --priority=primary cooldeps ${PIP_INDEX}/"
fi

# ----------------------------------------------------------------------------
# Go — the whole toolchain honours GOPROXY
# ----------------------------------------------------------------------------
if command -v go >/dev/null 2>&1; then
  go env -w "GOPROXY=${GO_PROXY},direct"
  echo "  go             -> GOPROXY=${GO_PROXY},direct"
else
  echo "  go             -> (not installed; the env block still sets GOPROXY)"
fi

# ----------------------------------------------------------------------------
# env-var catch-all written to bash + zsh profiles
# ----------------------------------------------------------------------------
BLOCK="$(cat <<EOF
${BEGIN_MARK}
# cooldeps gating proxy — catches CI and env-only tools (uv, etc.). Managed
# block: re-running bootstrap.sh updates it; --revert removes it.
export NPM_CONFIG_REGISTRY="${NPM_REGISTRY}"
export PIP_INDEX_URL="${PIP_INDEX}"
export UV_INDEX_URL="${PIP_INDEX}"
export GOPROXY="${GO_PROXY},direct"
${END_MARK}
EOF
)"
profile_files | while IFS= read -r f; do
  touch "$f"
  tmp="$(mktemp)"
  { strip_block "$f"; printf '%s\n' "$BLOCK"; } > "$tmp"
  mv "$tmp" "$f"
  echo "  env block      -> ${f}"
done

cat <<EOF

Done. Open a new shell (or source your rc) so the env vars take effect.
Test it:
  npm view left-pad            # resolves through the gate
  pip install requests         # only un-cooled, allowed versions are offered
  go get github.com/pkg/errors # module .zip fetch is gated

A blocked install fails with a readable reason (HTTP 403 body for npm; the
version simply isn't offered for pip).

To undo everything:  $0 --revert
EOF

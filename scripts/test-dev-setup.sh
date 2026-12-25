#!/usr/bin/env bash
# Tests how scripts/dev-setup.sh treats a cargo-deny or grype that is already installed (finding L3 of the architecture review of 2026-10-27, and the security review of bayan-server#26). The script must:
# - use an installed copy only if the file is the pinned program, byte for byte;
# - check that before it ever runs the copy;
# - replace a copy in its own folder that is not the pinned program;
# - never leave such a copy behind while it accepts another one and then puts its folder first on PATH.
# The test runs a copy of dev-setup.sh whose tool table holds one made-up "bin" tool, built here, with a stand-in for curl that serves the made-up archive and records each download, so it needs no network. Each case runs in a sandbox of its own, with its own HOME, tool folders, PATH and $GITHUB_PATH.
#
# Usage: scripts/test-dev-setup.sh   (CI runs it in the verification gate's job; it needs what dev-setup.sh needs: bash, coreutils, tar and gzip)
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cases=0

# Every case's PATH ends with these system folders, which must hold no cargo-deny of their own.
system_path=/usr/bin:/bin
if PATH="$system_path" command -v cargo-deny >/dev/null; then
  echo "test-dev-setup: $system_path holds a cargo-deny; this test needs system folders without one" >&2
  exit 1
fi

# The made-up tool: a program that prints the version it is pinned at, and the archive that holds it.
version=9.9.9
mkdir -p "$work/fixture/made-up"
printf '#!/bin/sh\necho "cargo-deny %s"\n' "$version" >"$work/fixture/made-up/cargo-deny"
chmod 0755 "$work/fixture/made-up/cargo-deny"
tar -czf "$work/fixture/made-up.tar.gz" -C "$work/fixture" made-up/cargo-deny
program="$work/fixture/made-up/cargo-deny"
program_sha256="$(sha256sum <"$program" | cut -d ' ' -f 1)"
archive_sha256="$(sha256sum <"$work/fixture/made-up.tar.gz" | cut -d ' ' -f 1)"

# Writes to `out` a copy of dev-setup.sh whose table holds only the made-up tool, with `sha256` as the SHA-256 of its program.
script_with() {
  local sha256="$1" out="$2"
  awk -v entry="  \"cargo-deny|$version|https://example.invalid/made-up.tar.gz|$archive_sha256|bin:made-up/cargo-deny|cargo-deny --version|$sha256\"" '
    /^tools=\($/ { print; print entry; skipping = 1; replaced++; next }
    skipping && /^\)$/ { skipping = 0 }
    !skipping { print }
    END { if (replaced != 1) exit 1 }
  ' "$here/dev-setup.sh" >"$out" || { echo "test-dev-setup: cannot find the tool table (tools=( … )) in dev-setup.sh" >&2; exit 1; }
  chmod 0755 "$out"
}
script_with "$program_sha256" "$work/dev-setup.sh"

# The stand-in for curl, first on every case's PATH: it records each download and writes the made-up archive where dev-setup.sh asks.
mkdir -p "$work/fake-curl"
cat >"$work/fake-curl/curl" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"\$SANDBOX/downloads"
while [ \$# -gt 0 ]; do
  if [ "\$1" = --output ]; then cp -- "$work/fixture/made-up.tar.gz" "\$2"; shift 2; else shift; fi
done
EOF
chmod 0755 "$work/fake-curl/curl"

# Starts a case: a sandbox of its own, with the folders that the cases use. bin/ is dev-setup.sh's folder ($BAYAN_TOOLS_BIN); elsewhere/ and opt/ stand for other folders.
start() {
  case_name="$1"
  sandbox="$work/case-$((++cases))"
  mkdir -p "$sandbox/home" "$sandbox/bin" "$sandbox/tools" "$sandbox/elsewhere" "$sandbox/opt"
  : >"$sandbox/downloads"
  : >"$sandbox/github_path"
}

# Writes at `path` a copy that prints the pinned version but is not the pinned program; it records each time it runs.
stand_in() {
  printf '#!/bin/sh\necho ran >>"%s/stand-in-ran"\necho "cargo-deny %s"\n' "$sandbox" "$version" >"$1"
  chmod 0755 "$1"
}

# Runs dev-setup.sh (or `script`) for cargo-deny in the sandbox, with PATH = the stand-in for curl, then `path`, then the system folders. With `ci`, $GITHUB_PATH is the sandbox's file, as in CI; without, it is empty.
run() {
  local path="$1" mode="${2:-local}" script="${3:-$work/dev-setup.sh}" github_path=""
  if [ "$mode" = ci ]; then github_path="$sandbox/github_path"; fi
  if SANDBOX="$sandbox" HOME="$sandbox/home" BAYAN_TOOLS_BIN="$sandbox/bin" BAYAN_TOOLS_DIR="$sandbox/tools" GITHUB_PATH="$github_path" \
    PATH="$work/fake-curl${path:+:$path}:$system_path" "$script" cargo-deny >"$sandbox/out" 2>&1; then
    status=0
  else
    status=$?
  fi
}

fail() {
  echo "test-dev-setup: FAILED: $case_name: $*" >&2
  echo "--- dev-setup.sh printed:" >&2
  cat "$sandbox/out" >&2
  exit 1
}
expect_status() { [ "$status" -eq "$1" ] || fail "exit status $status, expected $1"; }
expect_downloads() {
  local count
  count="$(grep -c '' "$sandbox/downloads" || true)"
  [ "$count" -eq "$1" ] || fail "$count downloads, expected $1"
}
expect_stand_in_never_ran() { [ ! -e "$sandbox/stand-in-ran" ] || fail "a copy that is not the pinned program was run"; }
expect_pinned_file() {
  [ -f "$1" ] && [ ! -L "$1" ] && [ "$(sha256sum <"$1" | cut -d ' ' -f 1)" = "$program_sha256" ] || fail "$1 is not the pinned program, as a file of its own"
}
expect_absent() { [ ! -e "$1" ] && [ ! -L "$1" ] || fail "$1 exists"; }
expect_output() { grep -qF -- "$1" "$sandbox/out" || fail "dev-setup.sh did not print: $1"; }
expect_github_path() { grep -qxF -- "$1" "$sandbox/github_path" || fail "\$GITHUB_PATH does not list $1"; }
pass() { echo "ok: $case_name"; }

start "the review's case: a stand-in in bin/, which is not on PATH, and the pinned program elsewhere on PATH, in CI"
stand_in "$sandbox/bin/cargo-deny"
cp -- "$program" "$sandbox/elsewhere/cargo-deny"
run "$sandbox/elsewhere" ci
expect_status 0
expect_stand_in_never_ran
expect_downloads 1
expect_pinned_file "$sandbox/bin/cargo-deny"
expect_github_path "$sandbox/bin"
pass

start "a stand-in first on PATH that prints the pinned version, and nothing in bin/"
stand_in "$sandbox/elsewhere/cargo-deny"
run "$sandbox/elsewhere"
expect_status 0
expect_stand_in_never_ran
expect_downloads 1
expect_pinned_file "$sandbox/bin/cargo-deny"
expect_output "$sandbox/elsewhere/cargo-deny comes first on your PATH and is not the pinned cargo-deny"
expect_output "add $sandbox/bin to your PATH"
pass

start "the cloud layout: nothing in bin/, and the pinned program linked into a folder on PATH"
cp -- "$program" "$sandbox/opt/cargo-deny"
ln -s "$sandbox/opt/cargo-deny" "$sandbox/elsewhere/cargo-deny"
run "$sandbox/elsewhere"
expect_status 0
expect_downloads 0
expect_absent "$sandbox/bin/cargo-deny"
expect_output "already installed ($sandbox/elsewhere/cargo-deny, the pinned program by its SHA-256)"
pass

start "the pinned program in bin/, first on PATH"
cp -- "$program" "$sandbox/bin/cargo-deny"
run "$sandbox/bin"
expect_status 0
expect_downloads 0
expect_output "already installed ($sandbox/bin/cargo-deny, the pinned program by its SHA-256)"
pass

start "a copy in bin/ that is the pinned program with one line added, first on PATH"
{ cat -- "$program"; printf 'echo ran >>"%s/stand-in-ran"\n' "$sandbox"; } >"$sandbox/bin/cargo-deny"
chmod 0755 "$sandbox/bin/cargo-deny"
run "$sandbox/bin"
expect_status 0
expect_stand_in_never_ran
expect_downloads 1
expect_pinned_file "$sandbox/bin/cargo-deny"
pass

start "a symbolic link in bin/ to a stand-in, while the pinned program is elsewhere on PATH"
stand_in "$sandbox/opt/cargo-deny"
stand_in_sha256="$(sha256sum <"$sandbox/opt/cargo-deny" | cut -d ' ' -f 1)"
ln -s "$sandbox/opt/cargo-deny" "$sandbox/bin/cargo-deny"
cp -- "$program" "$sandbox/elsewhere/cargo-deny"
run "$sandbox/elsewhere"
expect_status 0
expect_stand_in_never_ran
expect_downloads 1
expect_pinned_file "$sandbox/bin/cargo-deny"
# The install replaced the link: it did not write through it into the file that the link pointed at.
[ "$(sha256sum <"$sandbox/opt/cargo-deny" | cut -d ' ' -f 1)" = "$stand_in_sha256" ] || fail "the install wrote through the symbolic link"
pass

start "a symbolic link in bin/ that points nowhere, while the pinned program is elsewhere on PATH"
ln -s "$sandbox/opt/missing" "$sandbox/bin/cargo-deny"
cp -- "$program" "$sandbox/elsewhere/cargo-deny"
run "$sandbox/elsewhere"
expect_status 0
expect_downloads 1
expect_pinned_file "$sandbox/bin/cargo-deny"
pass

start "the pinned program in bin/, and a stand-in first on PATH, in CI"
cp -- "$program" "$sandbox/bin/cargo-deny"
stand_in "$sandbox/elsewhere/cargo-deny"
run "$sandbox/elsewhere:$sandbox/bin" ci
expect_status 0
expect_stand_in_never_ran
expect_downloads 0
expect_output "$sandbox/elsewhere/cargo-deny comes first on PATH and is not the pinned cargo-deny; $sandbox/bin goes first for the later steps of this job"
expect_github_path "$sandbox/bin"
pass

start "a wrong SHA-256 of the program in the table"
script_with 0000000000000000000000000000000000000000000000000000000000000000 "$sandbox/dev-setup.sh"
run "" local "$sandbox/dev-setup.sh"
expect_status 1
expect_absent "$sandbox/bin/cargo-deny"
expect_output "the program in cargo-deny's verified archive has the SHA-256 $program_sha256, not 0000000000000000000000000000000000000000000000000000000000000000"
pass

start "no SHA-256 of the program in the table"
script_with "" "$sandbox/dev-setup.sh"
run "" local "$sandbox/dev-setup.sh"
expect_status 1
expect_downloads 0
expect_output "no SHA-256 of cargo-deny's program in this script"
pass

echo "test-dev-setup: all $cases cases passed"

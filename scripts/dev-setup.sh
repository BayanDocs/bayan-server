#!/usr/bin/env bash
# Installs the tools bayan-server's checks need that are not part of the Rust toolchain, at exact versions verified against SHA-256 hashes (ADR-0017). Idempotent: a tool that is already installed is left alone, as follows. cargo-deny and grype: the candidate is the copy in $BAYAN_TOOLS_BIN when there is one (a file or a symbolic link of that name), and otherwise the first copy on PATH. It is used only if the file is the pinned program, byte for byte (its SHA-256 is written below), which is checked before the copy is ever run. A copy in $BAYAN_TOOLS_BIN that is not the pinned program is replaced by a verified install, and a copy that merely prints the pinned version is neither used nor run (scripts/test-dev-setup.sh tests these rules). The MLS spike's tools (wasm-bindgen, Node.js, chromedriver and Chromium's headless shell) are never taken from PATH. Each is reused from its own folder under $BAYAN_TOOLS_DIR when that folder is marked with the SHA-256 of the pinned archive it came from and its program prints the pinned version. The marker is the file .bayandocs-sha256, which this script writes once it has checked that archive and installed the folder. Their bytes are not checked again. CI runs this script too, so local runs and CI use the same versions.
#
# Usage: scripts/dev-setup.sh [tool ...]   installs the named tools (default: all)
#
# cargo-deny and grype go into $BAYAN_TOOLS_BIN (default ~/.local/bin). The tools that run the MLS spike's tests in WebAssembly (spikes/mls) go into their own folders under $BAYAN_TOOLS_DIR (default ~/.local/share/bayandocs/server-tools), not on PATH, so they never replace a Node.js, browser or wasm-bindgen you use elsewhere; `cargo xtask mls-spike-wasm` finds them there.
#
# Pins change only in the monthly dependency session (a new version of cargo-deny or grype also needs the SHA-256 of the program in its archive, the last field below, which this script prints when the archive's program has another); keep cargo-deny, grype and Node.js equal to docs/scripts/cloud-environment-setup.sh, Node.js and the Chromium headless shell equal to bayan-web's scripts/dev-setup.sh, and wasm-bindgen equal to the wasm-bindgen crate in spikes/mls/Cargo.lock (the test runner refuses other versions). Every version was at least 24 hours old when pinned.
#   cargo-deny 0.22.3               released 2026-12-03  dependency policy checks in `cargo xtask verify`
#   grype 0.124.0                   released 2026-12-17  container image vulnerability scanner (CI)
#   wasm-bindgen 0.2.130            released 2026-10-30  wasm-bindgen and wasm-bindgen-test-runner, for the MLS spike's WebAssembly tests and size measurement
#   node 24.24.0                    released 2026-12-07  Node.js (only its `node` program), runs the WebAssembly tests in Node.js; hash from nodejs.org's signed SHASUMS256.txt, as in bayan-web
#   chromedriver 161.0.8219.4       released 2026-12-15  drives the browser for the WebAssembly tests in Chromium
#   chrome-headless-shell 161.0.8219.4  released 2026-12-15  Chromium's headless shell (Chrome for Testing), the same build bayan-web tests with
# The two Chrome for Testing archives were hashed from Google's storage.googleapis.com and confirmed identical on npmmirror (cdn.npmmirror.com/binaries/chrome-for-testing/…), a mirror run by a different organization, on 2026-12-24.
# Also needed, from the system: curl, sha256sum, tar with xz support, unzip; python3 and psql for `cargo xtask sqlx-prepare`; Docker for the container build and smoke test; and for chromedriver and the headless shell the libraries that Chromium uses (present on GitHub's Ubuntu runners; on Ubuntu 24.04, browser_packages below lists the packages that contain them, and when either program cannot start, this script says why and prints the command that installs them).
set -euo pipefail

bin_dir="${BAYAN_TOOLS_BIN:-$HOME/.local/bin}"
tools_dir="${BAYAN_TOOLS_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/bayandocs/server-tools}"

# name | version | URL | SHA-256 of the archive | what to install | command (relative to the install location) that prints the version | for "bin" only: SHA-256 of that program in the archive
# What to install: "bin:<path>" copies that file from the archive into $bin_dir; "files:<path>,<path>,..." copies those files into $tools_dir/<name>/; "tree:<directory>" installs that directory of the archive as $tools_dir/<name>/.
# The SHA-256 of a "bin" program was taken from the program in its archive, after the archive's own SHA-256 had been checked (on 2026-12-25 for cargo-deny 0.22.3 and grype 0.124.0): it lets this script verify a copy that is already installed, without downloading the archive again.
tools=(
  "cargo-deny|0.22.3|https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz|f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c|bin:cargo-deny-0.22.3-x86_64-unknown-linux-musl/cargo-deny|cargo-deny --version|5e7b8eeebfd444dad8e949ca7ba2148091fd56e5a7e6464dc59c76a2225f81ad"
  "grype|0.124.0|https://github.com/anchore/grype/releases/download/v0.124.0/grype_0.124.0_linux_amd64.tar.gz|eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe|bin:grype|grype --version|57c793f2f08a564bee4d7f89744a799e94018e66eb1d9c4d140b39419ddddcc0"
  "wasm-bindgen|0.2.130|https://github.com/wasm-bindgen/wasm-bindgen/releases/download/0.2.130/wasm-bindgen-0.2.130-x86_64-unknown-linux-musl.tar.gz|9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f|files:wasm-bindgen-0.2.130-x86_64-unknown-linux-musl/wasm-bindgen,wasm-bindgen-0.2.130-x86_64-unknown-linux-musl/wasm-bindgen-test-runner|wasm-bindgen --version"
  "node|24.24.0|https://nodejs.org/dist/v24.24.0/node-v24.24.0-linux-x64.tar.xz|e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17|files:node-v24.24.0-linux-x64/bin/node|node --version"
  "chromedriver|161.0.8219.4|https://storage.googleapis.com/chrome-for-testing-public/161.0.8219.4/linux64/chromedriver-linux64.zip|0dcc579eb4934ce337f59ebb9c247f4b0235d6d3bfbd2c2d579e4028e62a0dbe|files:chromedriver-linux64/chromedriver|chromedriver --version"
  "chrome-headless-shell|161.0.8219.4|https://storage.googleapis.com/chrome-for-testing-public/161.0.8219.4/linux64/chrome-headless-shell-linux64.zip|5a72bbd73f9031eaca95a604d8e0c2a88286bf35109f2036928ca28c0152a430|tree:chrome-headless-shell-linux64|chrome-headless-shell --version"
)

# The Ubuntu 24.04 packages that contain the shared libraries chromedriver and the headless shell link and a bare Ubuntu 24.04 installation lacks; apt adds what those libraries need in turn. Without them neither program starts, so this script cannot check their versions: it then says why and prints the command that installs these packages, but never runs apt or sudo itself. Checked on 2026-12-24 in a bare Ubuntu 24.04 container, where with only these packages added both programs started and the MLS spike's tests passed in Chromium; check the list again with ldd when the two programs move to a new version.
browser_packages=(
  libasound2t64 libatk-bridge2.0-0t64 libatk1.0-0t64 libatspi2.0-0t64 libdbus-1-3 libexpat1 libgbm1 libglib2.0-0t64 libnspr4
  libnss3 libx11-6 libxcb1 libxcomposite1 libxdamage1 libxext6 libxfixes3 libxkbcommon0 libxrandr2
)

if [ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]; then
  echo "dev-setup: only Linux x86-64 is supported; install the versions listed in this script by other means" >&2
  exit 1
fi

wanted=("$@")
for name in "${wanted[@]}"; do
  printf '%s\n' "${tools[@]}" | grep -q "^$name|" || { echo "dev-setup: unknown tool $name" >&2; exit 1; }
done

# Prints whether `command` (a program and its arguments) prints `version` as a separate word, as in "cargo-deny 0.20.2", "v24.21.0" or "ChromeDriver 153.0.8010.12 (…)".
reports_version() {
  local version="$1"
  shift
  "$@" 2>/dev/null | grep -qE "(^| |v)${version//./\\.}( |$)"
}

# Prints the SHA-256 of the file `path`.
sha256_of() {
  sha256sum <"$1" | cut -d ' ' -f 1
}

# Whether `path` is the pinned program whose SHA-256 is `sha256`: an executable file with exactly those bytes. This is checked before a copy is ever run, so that this script runs no copy it has not verified.
is_pinned_program() {
  local path="$1" sha256="$2"
  [ -n "$path" ] && [ -f "$path" ] && [ -x "$path" ] && [ "$(sha256_of "$path")" = "$sha256" ]
}

# Says why chromedriver or the headless shell (`name`; `command` is the program and its arguments) did not report its version: what the program printed, the shared libraries it needs that ldd cannot find, and the command that installs the Ubuntu packages in browser_packages. ldd may run the program to list its libraries (see ldd(1)), which adds no risk: the program, from an archive whose SHA-256 was checked, has just been run anyway.
explain_browser_failure() {
  local name="$1"
  local -a printed missing
  shift
  mapfile -t printed < <("$@" 2>&1 | head -n 20)
  if [ "${#printed[@]}" -gt 0 ]; then
    echo "dev-setup: $name printed:" >&2
    printf '  %s\n' "${printed[@]}" >&2
  fi
  if command -v ldd >/dev/null; then
    mapfile -t missing < <(ldd "$1" 2>/dev/null | awk '/=> not found$/ { print $1 }')
    if [ "${#missing[@]}" -gt 0 ]; then
      echo "dev-setup: $name needs these shared libraries, which ldd cannot find: ${missing[*]}" >&2
    fi
  fi
  echo "dev-setup: chromedriver and the headless shell need the shared libraries that Chromium uses. On Ubuntu 24.04, browser_packages in scripts/dev-setup.sh lists the packages that contain them; install them with" >&2
  echo "  sudo apt install ${browser_packages[*]}" >&2
  echo "dev-setup: then run this script again. On another system, install the packages that contain the missing libraries." >&2
}

mkdir -p "$bin_dir" "$tools_dir"
# The "bin" tools that this run installed or found verified, as "name|SHA-256 of the program", for the check of PATH at the end.
verified_bins=()
for entry in "${tools[@]}"; do
  IFS='|' read -r name version url sha256 install version_command program_sha256 <<<"$entry"
  if [ "${#wanted[@]}" -gt 0 ] && ! printf '%s\n' "${wanted[@]}" | grep -qx "$name"; then
    continue
  fi
  kind="${install%%:*}"
  paths="${install#*:}"
  read -r -a version_args <<<"$version_command"
  if [ "$kind" = bin ]; then
    if ! [[ "$program_sha256" =~ ^[0-9a-f]{64}$ ]]; then
      echo "dev-setup: no SHA-256 of $name's program in this script" >&2
      exit 1
    fi
    # Already installed? The candidate is the copy in $bin_dir when there is one (a file or a symbolic link of that name), and only otherwise the first copy on PATH: a copy in $bin_dir that is not the pinned program must be replaced, never left there while this script accepts another copy and then puts $bin_dir first on PATH (the security review of bayan-server#26). Only a copy that is the pinned program, byte for byte, counts, and its bytes are checked before it is run: a copy that merely prints the pinned version (built from source, taken from another archive, or changed since) is neither used nor run, and the pinned program is installed into $bin_dir instead. scripts/test-dev-setup.sh tests these cases.
    if [ -e "$bin_dir/$name" ] || [ -L "$bin_dir/$name" ]; then
      candidate="$bin_dir/$name"
    else
      candidate="$(command -v "$name" || true)"
    fi
    if is_pinned_program "$candidate" "$program_sha256" && reports_version "$version" "$candidate" "${version_args[@]:1}"; then
      echo "dev-setup: $name $version already installed ($candidate, the pinned program by its SHA-256)"
      verified_bins+=("$name|$program_sha256")
      continue
    fi
  else
    # A folder of its own, marked with the hash of the archive it came from once it is complete.
    target="$tools_dir/$name"
    if [ "$(cat "$target/.bayandocs-sha256" 2>/dev/null)" = "$sha256" ] && reports_version "$version" "$target/${version_args[0]}" "${version_args[@]:1}"; then
      echo "dev-setup: $name $version already installed ($target)"
      continue
    fi
  fi
  tmp="$(mktemp -d)"
  trap 'rm -rf -- "$tmp"' EXIT
  echo "dev-setup: installing $name $version"
  archive="$tmp/$(basename "$url")"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 --output "$archive" "$url"
  echo "$sha256  $archive" | sha256sum --check --quiet - || { echo "dev-setup: checksum mismatch for $name" >&2; exit 1; }
  IFS=',' read -r -a members <<<"$paths"
  # unzip selects a directory's contents with a pattern; tar takes the directory's name.
  patterns=("${members[@]}")
  if [ "$kind" = tree ] && [[ "$archive" = *.zip ]]; then patterns=("${members[0]}/*"); fi
  mkdir "$tmp/x"
  case "$archive" in
    *.zip) unzip -q "$archive" "${patterns[@]}" -d "$tmp/x" ;;
    *.tar.gz) tar -xzf "$archive" -C "$tmp/x" --no-same-owner "${patterns[@]}" ;;
    *.tar.xz) tar -xJf "$archive" -C "$tmp/x" --no-same-owner "${patterns[@]}" ;;
    *) echo "dev-setup: unknown archive type for $name" >&2; exit 1 ;;
  esac
  case "$kind" in
    bin)
      # The archive's SHA-256 has been checked, so its program must have the SHA-256 written here; if it has another, that value is wrong.
      found_sha256="$(sha256_of "$tmp/x/${members[0]}")"
      if [ "$found_sha256" != "$program_sha256" ]; then
        echo "dev-setup: the program in $name's verified archive has the SHA-256 $found_sha256, not $program_sha256 as written in this script; correct the script" >&2
        exit 1
      fi
      install -m 0755 "$tmp/x/${members[0]}" "$bin_dir/$name"
      reports_version "$version" "$bin_dir/$name" "${version_args[@]:1}" || { echo "dev-setup: $name does not report version $version" >&2; exit 1; }
      verified_bins+=("$name|$program_sha256")
      where="$bin_dir"
      ;;
    files | tree)
      rm -rf -- "$tmp/new"
      if [ "$kind" = tree ]; then
        mv "$tmp/x/${members[0]}" "$tmp/new"
      else
        mkdir "$tmp/new"
        for member in "${members[@]}"; do install -m 0755 "$tmp/x/$member" "$tmp/new/$(basename "$member")"; done
      fi
      reports_version "$version" "$tmp/new/${version_args[0]}" "${version_args[@]:1}" || {
        echo "dev-setup: $name does not report version $version" >&2
        case "$name" in chromedriver | chrome-headless-shell) explain_browser_failure "$name" "$tmp/new/${version_args[0]}" "${version_args[@]:1}" ;; esac
        exit 1
      }
      echo "$sha256" >"$tmp/new/.bayandocs-sha256"
      rm -rf -- "$target"
      mv "$tmp/new" "$target"
      where="$target"
      ;;
    *) echo "dev-setup: unknown install kind for $name" >&2; exit 1 ;;
  esac
  rm -rf -- "$tmp"
  trap - EXIT
  echo "dev-setup: installed $name $version into $where"
done

# Later commands run the first copy of a tool on PATH, which must be the pinned program too. In CI, $bin_dir goes first for the job's later steps (GitHub puts the folders that $GITHUB_PATH lists before PATH); elsewhere this script says which copy is in the way. One gap remains, which only a check in the gate of the program it runs could close: when $CARGO_HOME/bin (normally ~/.cargo/bin) is not on PATH, `cargo deny` runs a cargo-deny there before any copy on PATH, and command -v here does not see it (CI and the BayanDocs cloud sessions have that folder on PATH).
put_bin_dir_first=false
case ":$PATH:" in
  *":$bin_dir:"*) ;;
  *) put_bin_dir_first=true ;;
esac
for verified in "${verified_bins[@]}"; do
  IFS='|' read -r name program_sha256 <<<"$verified"
  first="$(command -v "$name" || true)"
  if [ -n "$first" ] && ! is_pinned_program "$first" "$program_sha256"; then
    put_bin_dir_first=true
    if [ -n "${GITHUB_PATH:-}" ]; then
      echo "dev-setup: $first comes first on PATH and is not the pinned $name; $bin_dir goes first for the later steps of this job"
    else
      echo "dev-setup: $first comes first on your PATH and is not the pinned $name, which is in $bin_dir: put $bin_dir before $(dirname -- "$first") in your PATH, or remove that copy" >&2
    fi
  fi
done
if [ "$put_bin_dir_first" = true ]; then
  if [ -n "${GITHUB_PATH:-}" ]; then
    echo "$bin_dir" >>"$GITHUB_PATH"
  else
    case ":$PATH:" in
      *":$bin_dir:"*) ;;
      *) echo "dev-setup: add $bin_dir to your PATH" ;;
    esac
  fi
fi

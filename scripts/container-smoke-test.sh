#!/usr/bin/env bash
# Smoke test for the bayan-server container image (SRV-001). Usage: scripts/container-smoke-test.sh <image>
#
# First it checks that the image contains only the files the Dockerfile puts there. Then it runs the image the way operators should: read-only root filesystem, all capabilities dropped, no privilege escalation, a named volume at /data, and a folder with a small web page and a script file, mounted read-only. It checks that the container becomes healthy through its own HEALTHCHECK, answers /healthz, /readyz and /version, sends exactly the security headers that crates/bayan-server/tests/http.rs expects (the pinned Rust toolchain compiles that test), runs as the non-root user, stored its SQLite database on the volume, cannot write to its root filesystem, writes JSON logs, and stops cleanly on SIGTERM within Docker's default stop timeout even while a client holds a half-sent request open. It prints the image size at the end.
set -euo pipefail

image="${1:?usage: $0 <image>}"
name="bayan-smoke-$$"
volume="bayan-smoke-data-$$"
holder=""
saved="$(mktemp)"
web="$(mktemp -d)"

cleanup() {
  if [ -n "$holder" ]; then kill "$holder" 2>/dev/null || true; fi
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker volume rm "$volume" >/dev/null 2>&1 || true
  rm -rf "$saved" "$web"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  if docker container inspect "$name" >/dev/null 2>&1; then docker logs "$name" >&2 2>&1 || true; fi
  exit 1
}
pass() { echo "ok: $*"; }

# ADR-0017: every file in a container we distribute must have a license on the allowlist, so the image holds nothing but the server binary, the data directory and the user and group files, each with its intended owner and permissions. Adding a file (a CA bundle, for example) means checking its license and extending this list. The files are read from the image's layers, because `docker export` would add files Docker creates in every container. Directories other than /data are not listed: a file inside one is listed by itself, and an empty one holds nothing (the self-test leaves mount points such as /proc).
expected="data 0700 65532:65532
etc/group 0644 0:0
etc/passwd 0644 0:0
usr/local/bin/bayan-server 0755 0:0"
docker save --output "$saved" "$image"
contents="$(python3 -I - "$saved" <<'PY'
import json, sys, tarfile
entries = {}
with tarfile.open(sys.argv[1]) as image:
    for layer in json.load(image.extractfile("manifest.json"))[0]["Layers"]:
        with tarfile.open(fileobj=image.extractfile(layer), mode="r:*") as files:
            for entry in files:
                name = entry.name.removeprefix("./").rstrip("/")
                if not entry.isdir() or name == "data":
                    entries[name] = f"{name} {entry.mode:04o} {entry.uid}:{entry.gid}"
print("\n".join(entries[name] for name in sorted(entries)))
PY
)"
[ "$contents" = "$expected" ] || fail "the image's files are not the expected ones: $(echo "$contents" | tr '\n' ';')"
pass "the image contains only the server binary, /data (uid 65532, mode 0700), /etc/passwd and /etc/group"

# A small web page and a script file for the server to serve. The server's user must be able to read them, and mktemp makes a folder that only its owner can enter.
echo '<!doctype html><title>Smoke test</title>' >"$web/index.html"
echo 'export {};' >"$web/app.js"
chmod -R a+rX "$web"

docker volume create "$volume" >/dev/null
docker run --detach --name "$name" \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --volume "$volume:/data" --publish 127.0.0.1::8080 \
  --volume "$web:/web:ro" --env BAYAN_WEB_DIR=/web \
  "$image" >/dev/null

# Wait up to 60 seconds for the image's HEALTHCHECK (`bayan-server healthcheck`) to report healthy.
for _ in $(seq 1 60); do
  [ "$(docker inspect --format '{{.State.Running}}' "$name")" = true ] || fail "the container exited"
  status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$name")"
  [ "$status" = healthy ] && break
  sleep 1
done
[ "$status" = healthy ] || fail "the container did not become healthy (status: ${status:-none})"
pass "container health check reports healthy"

port="$(docker port "$name" 8080/tcp | head -n 1 | sed 's/.*://')"
base="http://127.0.0.1:${port}"
[ "$(curl --fail --silent --show-error "$base/healthz")" = ok ] || fail "/healthz"
pass "/healthz answers ok"
[ "$(curl --fail --silent --show-error "$base/readyz")" = ready ] || fail "/readyz"
pass "/readyz answers ready (SQLite database migrated)"
version="$(curl --fail --silent --show-error "$base/version")"
echo "$version" | grep -q '"name":"bayan-server"' || fail "/version returned: $version"
pass "/version answers $version"
# tests/http.rs holds the security headers that the server must send, and its test for a running server compares them with the container's, so that the list is not repeated here. `cargo test` also succeeds when no test has the given name, so its result must say that one passed.
headers="$(cd "$(dirname "$0")/.." && BAYAN_TEST_SERVER="127.0.0.1:${port}" \
  cargo test --locked --package bayan-server --test http -- --ignored --exact a_running_server_sends_the_security_headers)" \
  || fail "the test of the security headers failed: $headers"
grep -q '^test result: ok\. 1 passed;' <<<"$headers" || fail "the test of the security headers did not run: $headers"
pass "the web page, the script file, the endpoints and error responses carry exactly the security headers that tests/http.rs expects"

# AC-2: non-root user and read-only root filesystem.
[ "$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$name")" = true ] || fail "root filesystem is not read-only"
pass "root filesystem is mounted read-only"
[ "$(docker inspect --format '{{.Config.User}}' "$name")" = "65532:65532" ] || fail "image user is not 65532:65532"
uids="$(docker top "$name" -o pid,uid,gid,comm | tail -n +2)"
[ -n "$uids" ] || fail "no processes listed"
echo "$uids" | awk '{ if ($2 != 65532 || $3 != 65532) exit 1 }' || fail "a process runs as another user: $uids"
pass "every process runs as uid 65532, gid 65532 (nonroot): $(echo "$uids" | tr -s ' ' | tr '\n' ';')"
if docker cp "$0" "$name:/smoke-test-write" 2>/dev/null; then fail "wrote a file to the root filesystem"; fi
pass "writing to the root filesystem is refused"
docker cp "$name:/data/bayan.sqlite3" - >/dev/null || fail "no SQLite database on the /data volume"
pass "the SQLite database lives on the /data volume"

# Logs are JSON (the image sets BAYAN_LOG_FORMAT=json).
logs="$(docker logs "$name" 2>&1)"
printf '%s\n' "$logs" | python3 -I -c 'import json, sys; [json.loads(line) for line in sys.stdin if line.strip()]' \
  || fail "log lines are not JSON"
pass "logs are JSON lines"

# Graceful shutdown on SIGTERM, with Docker's default stop timeout (10 seconds), while a client holds half a request open: the server must still stop by itself instead of being killed (exit code 137).
python3 -I - "$port" <<'PY' &
import socket, sys, time
connection = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
connection.sendall(b"GET /healthz HTTP/1.1\r\nHost: smoke-test\r\n")
time.sleep(60)
PY
holder=$!
sleep 1
started=$(date +%s)
docker stop "$name" >/dev/null
seconds=$(( $(date +%s) - started ))
kill "$holder" 2>/dev/null || true
holder=""
exit_code="$(docker inspect --format '{{.State.ExitCode}}' "$name")"
[ "$exit_code" = 0 ] || fail "exit code $exit_code after SIGTERM (137 means Docker had to kill it)"
logs="$(docker logs "$name" 2>&1)"
grep -q '"message":"stopped"' <<<"$logs" || fail "no clean shutdown in the logs"
pass "stops cleanly on SIGTERM within Docker's default timeout, despite a half-sent request (exit code 0 after ${seconds} s)"

# Image size, measured the same way with either Docker image store: the total size of the files in the image's filesystem. (`docker image inspect` reports the unpacked size with Docker's classic store but the compressed size with the containerd store.)
sizer="$(docker create "$image")"
size="$(docker export "$sizer" | tar -tvf - | awk '{ total += $3 } END { print total }')"
binary="$(docker export "$sizer" | tar -tvf - usr/local/bin/bayan-server | awk '{ print $3 }')"
docker rm "$sizer" >/dev/null
echo "image size: $size bytes unpacked ($(( size / 1024 / 1024 )) MiB), of which the server binary is $binary bytes"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  printf '### Container image\n\n| Image | Unpacked size | Server binary |\n|---|---|---|\n| %s | %s bytes | %s bytes |\n' "$image" "$size" "$binary" >>"$GITHUB_STEP_SUMMARY"
fi

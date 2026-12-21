#!/usr/bin/env bash
# Optional Linux x86_64 smoke runner that replays the synthetic demo-invoices
# comparison inside a disposable local QEMU VM with no external network,
# no disks, no shared folders, and a strictly allowlisted temporary initramfs.
set -euo pipefail

SCRIPT_NAME="invoice-vm-smoke.sh"
INCLUDE_TENANT_WRITES=0
INCLUDE_TENANT_HTTP=0
VM_MEMORY_MB="${VM_MEMORY_MB:-1500}"
VM_CPUS="${VM_CPUS:-2}"
VM_TIMEOUT_SEC="${VM_TIMEOUT_SEC:-120}"
RESULT_MARKER="__LG_VM_SMOKE_RESULT__"
MAX_MEMORY_MB=1500
MAX_CPUS=2
MAX_TIMEOUT_SEC=300

usage() {
  cat <<'EOF'
Usage: scripts/invoice-vm-smoke.sh [--include-tenant-writes] [--include-tenant-http] [--help]

Replays the synthetic `luregate compare --demo invoices` workflow inside a
disposable local QEMU x86_64 VM with `-nic none`, `-nodefaults`, no disks,
no shared folders, and a strictly allowlisted temporary initramfs.

Options:
  --include-tenant-writes  Also copy only write-cases.mjs and write-cases.test.mjs
                           from examples/demo-tenants and run the four synthetic
                           PostgreSQL policy variants inside the isolated guest
  --include-tenant-http    Also copy only write-http.mjs and write-http.test.mjs
                           from examples/demo-tenants and run all 7 loopback HTTP
                           write-boundary tests (3 unit + 4 real-PG variants,
                           0 skipped, 0 failed) inside the isolated guest
  --help, -h               Show this help text

Prerequisites (no sudo, no downloads, no global installs):
  - Linux x86_64 host
  - Local kernel image under /usr/lib/modules/*/vmlinuz (or VM_KERNEL)
  - qemu-system-x86_64, cpio, gzip, node, bash, ldd, timeout, ip, mount, setpriv
  - Local PostgreSQL server binaries (initdb, pg_ctl, psql, postgres) via
    PG_BIN_DIR or PATH / /usr/lib/postgresql/*/bin
  - Built checkout (`npm ci --ignore-scripts --offline && npm run build`)

Optional environment variables:
  PG_BIN_DIR      Directory containing initdb, pg_ctl, psql, postgres
  VM_KERNEL       Explicit path to a local vmlinuz image
  VM_MEMORY_MB    Guest RAM in MiB (default: 1500, max: 1500)
  VM_CPUS         Guest vCPU count (default: 2, max: 2)
  VM_TIMEOUT_SEC  QEMU timeout in seconds (default: 120, max: 300)
EOF
}

die() {
  printf '%s: error: %s\n' "$SCRIPT_NAME" "$1" >&2
  exit 2
}

is_pos_int() {
  [[ "$1" =~ ^[1-9][0-9]{0,3}$ ]] && (( 10#$1 >= 1 ))
}

while (( $# > 0 )); do
  case "$1" in
    --include-tenant-writes)
      INCLUDE_TENANT_WRITES=1
      ;;
    --include-tenant-http)
      INCLUDE_TENANT_HTTP=1
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1 (try --help)"
      ;;
  esac
  shift
done

# 1. Host platform and resource limits
[[ "$(uname -s)" == "Linux" ]] || die "Linux host required"
[[ "$(uname -m)" == "x86_64" ]] || die "x86_64 host required"

is_pos_int "$VM_MEMORY_MB" || die "VM_MEMORY_MB must be a positive integer"
(( VM_MEMORY_MB <= MAX_MEMORY_MB )) || die "VM_MEMORY_MB exceeds limit (${MAX_MEMORY_MB})"

is_pos_int "$VM_CPUS" || die "VM_CPUS must be a positive integer"
(( VM_CPUS <= MAX_CPUS )) || die "VM_CPUS exceeds limit (${MAX_CPUS})"

is_pos_int "$VM_TIMEOUT_SEC" || die "VM_TIMEOUT_SEC must be a positive integer"
(( VM_TIMEOUT_SEC <= MAX_TIMEOUT_SEC )) || die "VM_TIMEOUT_SEC exceeds limit (${MAX_TIMEOUT_SEC})"

# 2. Checkout and build artifacts
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"

for rel in \
  package.json \
  packages/core/package.json \
  packages/core/dist/index.js \
  packages/catalog/package.json \
  packages/catalog/dist/index.js \
  packages/decoy/package.json \
  packages/decoy/dist/index.js \
  packages/cli/package.json \
  packages/cli/dist/bin.js \
  examples/demo-invoices/access-rule.json \
  examples/demo-invoices/read-api.mjs \
  examples/demo-invoices/read-postgres.mjs \
  examples/demo-invoices/verify-evidence.mjs \
  examples/demo-invoices/supabase/seed.sql; do
  [[ -f "$REPO_ROOT/$rel" ]] || die "missing checkout file: $rel (run npm ci --ignore-scripts --offline && npm run build)"
done

if (( INCLUDE_TENANT_WRITES == 1 )); then
  for rel in \
    examples/demo-tenants/write-cases.mjs \
    examples/demo-tenants/write-cases.test.mjs; do
    [[ -f "$REPO_ROOT/$rel" ]] || die "missing checkout file: $rel"
  done
fi

if (( INCLUDE_TENANT_HTTP == 1 )); then
  for rel in \
    examples/demo-tenants/write-http.mjs \
    examples/demo-tenants/write-http.test.mjs; do
    [[ -f "$REPO_ROOT/$rel" ]] || die "missing checkout file: $rel"
  done
fi

# 3. Required host tools
declare -A TOOL_PATHS=()
for tool in qemu-system-x86_64 cpio gzip node bash ldd timeout ip mount setpriv cat chmod chown cp env id mkdir rm sleep tr readlink find; do
  resolved="$(command -v "$tool" || true)"
  [[ -n "$resolved" ]] || die "missing required host tool: $tool"
  TOOL_PATHS["$tool"]="$resolved"
done

# 4. Local kernel image
select_kernel() {
  if [[ -n "${VM_KERNEL:-}" ]]; then
    [[ -f "$VM_KERNEL" && -r "$VM_KERNEL" ]] || die "VM_KERNEL is not a readable file"
    printf '%s\n' "$VM_KERNEL"
    return 0
  fi
  local running="/usr/lib/modules/$(uname -r)/vmlinuz"
  if [[ -f "$running" && -r "$running" ]]; then
    printf '%s\n' "$running"
    return 0
  fi
  local candidate
  candidate="$(find /usr/lib/modules -mindepth 2 -maxdepth 2 -name vmlinuz -type f -readable 2>/dev/null | sort -V | tail -n 1 || true)"
  [[ -n "$candidate" ]] || die "no readable local kernel image found under /usr/lib/modules/*/vmlinuz"
  printf '%s\n' "$candidate"
}

KERNEL_IMAGE="$(select_kernel)"

# 5. Local PostgreSQL server binaries (resolved via PG_BIN_DIR, PATH, or /usr/lib/postgresql/*/bin)
pg_dir_is_complete() {
  local dir="$1"
  local bin
  for bin in initdb pg_ctl psql postgres; do
    [[ -x "$dir/$bin" && ! -d "$dir/$bin" ]] || return 1
  done
}

resolve_pg_bin_dir() {
  if [[ -n "${PG_BIN_DIR:-}" ]]; then
    [[ -d "$PG_BIN_DIR" ]] || die "PG_BIN_DIR does not exist"
    pg_dir_is_complete "$PG_BIN_DIR" || die "PG_BIN_DIR must contain executable initdb, pg_ctl, psql, and postgres"
    (cd -- "$PG_BIN_DIR" && pwd -P)
    return 0
  fi
  local IFS=:
  local dir
  for dir in ${PATH:-}; do
    [[ -n "$dir" && -d "$dir" ]] || continue
    if pg_dir_is_complete "$dir"; then
      (cd -- "$dir" && pwd -P)
      return 0
    fi
  done
  if [[ -d /usr/lib/postgresql ]]; then
    while IFS= read -r dir; do
      if pg_dir_is_complete "$dir"; then
        (cd -- "$dir" && pwd -P)
        return 0
      fi
    done < <(find /usr/lib/postgresql -mindepth 2 -maxdepth 2 -name bin -type d 2>/dev/null | sort -rV)
  fi
  die "PostgreSQL server binaries (initdb, pg_ctl, psql, postgres) not found; set PG_BIN_DIR"
}

HOST_PG_BIN_DIR="$(resolve_pg_bin_dir)"
HOST_PG_PREFIX="$(dirname -- "$HOST_PG_BIN_DIR")"

# Detect Debian-style (/usr/lib/postgresql/<ver>/bin) vs standard (<prefix>/bin) layout.
PG_VERSION_DIR=""
HOST_PG_SHARE_DIR=""
HOST_PG_LIB_DIR=""
if [[ "$HOST_PG_BIN_DIR" =~ /lib/postgresql/([0-9]+)/bin$ ]]; then
  PG_VERSION_DIR="${BASH_REMATCH[1]}"
  GUEST_PG_BIN_DIR="/usr/lib/postgresql/${PG_VERSION_DIR}/bin"
  GUEST_PG_SHARE_DIR="/usr/share/postgresql/${PG_VERSION_DIR}"
  GUEST_PG_LIB_DIR="/usr/lib/postgresql/${PG_VERSION_DIR}/lib"
  [[ -d "/usr/share/postgresql/${PG_VERSION_DIR}" ]] && HOST_PG_SHARE_DIR="/usr/share/postgresql/${PG_VERSION_DIR}"
  [[ -d "/usr/lib/postgresql/${PG_VERSION_DIR}/lib" ]] && HOST_PG_LIB_DIR="/usr/lib/postgresql/${PG_VERSION_DIR}/lib"
else
  GUEST_PG_BIN_DIR="/usr/bin"
  GUEST_PG_SHARE_DIR="/usr/share/postgresql"
  GUEST_PG_LIB_DIR="/usr/lib/postgresql"
  for candidate in "$HOST_PG_PREFIX/share/postgresql" /usr/share/postgresql; do
    if [[ -d "$candidate" && -f "$candidate/postgres.bki" ]]; then
      HOST_PG_SHARE_DIR="$candidate"
      break
    fi
  done
  for candidate in "$HOST_PG_PREFIX/lib/postgresql" /usr/lib/postgresql; do
    if [[ -d "$candidate" && -f "$candidate/plpgsql.so" ]]; then
      HOST_PG_LIB_DIR="$candidate"
      break
    fi
  done
fi

[[ -n "$HOST_PG_SHARE_DIR" ]] || die "PostgreSQL share directory (postgres.bki) not found"
[[ -n "$HOST_PG_LIB_DIR" ]] || die "PostgreSQL module directory (plpgsql.so) not found"

# 6. Temporary staging directory (always cleaned up)
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/luregate-vm-smoke.XXXXXX")"
chmod 0700 "$WORKDIR"
cleanup() {
  rm -rf -- "$WORKDIR"
}
trap cleanup EXIT
trap "exit 130" INT
trap "exit 143" TERM

ROOTFS="$WORKDIR/rootfs"
INITRAMFS="$WORKDIR/initramfs.cpio.gz"
SERIAL_LOG="$WORKDIR/serial.log"

mkdir -p \
  "$ROOTFS/bin" \
  "$ROOTFS/dev/pts" \
  "$ROOTFS/dev/shm" \
  "$ROOTFS/etc" \
  "$ROOTFS/home/runner" \
  "$ROOTFS/lib" \
  "$ROOTFS/lib64" \
  "$ROOTFS/proc" \
  "$ROOTFS/root" \
  "$ROOTFS/run" \
  "$ROOTFS/sys" \
  "$ROOTFS/tmp" \
  "$ROOTFS/usr/bin" \
  "$ROOTFS/usr/lib" \
  "$ROOTFS/usr/local/bin" \
  "$ROOTFS/usr/share/zoneinfo" \
  "$ROOTFS/workspace/node_modules/@luregate"

chmod 1777 "$ROOTFS/tmp" "$ROOTFS/dev/shm"

# Helper: copy a file into ROOTFS preserving parent directories (no symlink chasing surprises).
declare -A COPIED_FILES=()
copy_file() {
  local src="$1"
  local dst_rel="$2"
  local mode="${3:-}"
  dst_rel="${dst_rel#/}"
  if [[ -n "${COPIED_FILES["$dst_rel"]+x}" ]]; then
    return 0
  fi
  local dst="$ROOTFS/$dst_rel"
  mkdir -p -- "$(dirname -- "$dst")"
  cp -L -- "$src" "$dst"
  if [[ -n "$mode" ]]; then
    chmod "$mode" "$dst"
  fi
  COPIED_FILES["$dst_rel"]=1
}

copy_elf_deps() {
  local real_src="$1"
  local line src_lib dst_lib
  while IFS= read -r line; do
    if [[ "$line" =~ ^[[:space:]]*(/[^[:space:]]+)[[:space:]]*=\>[[:space:]]*(/[^[:space:]]+) ]]; then
      dst_lib="${BASH_REMATCH[1]}"
      src_lib="${BASH_REMATCH[2]}"
      if [[ -f "$src_lib" ]]; then
        copy_file "$src_lib" "$src_lib" 0755
        [[ "$dst_lib" != "$src_lib" ]] && copy_file "$src_lib" "$dst_lib" 0755
      fi
    elif [[ "$line" =~ =\>[[:space:]](/[^[:space:]]+) ]]; then
      src_lib="${BASH_REMATCH[1]}"
      [[ -f "$src_lib" ]] && copy_file "$src_lib" "$src_lib" 0755
    elif [[ "$line" =~ ^[[:space:]]*(/[^[:space:]]+) ]]; then
      src_lib="${BASH_REMATCH[1]}"
      [[ -f "$src_lib" ]] && copy_file "$src_lib" "$src_lib" 0755
    fi
  done < <(ldd "$real_src" 2>/dev/null || true)
}

copy_bin_with_deps() {
  local src="$1"
  local dst_rel="$2"
  local real_src
  real_src="$(readlink -f -- "$src")"
  [[ -f "$real_src" ]] || die "cannot resolve binary: $src"
  copy_file "$real_src" "$dst_rel" 0755
  copy_elf_deps "$real_src"
}

# 7. Populate allowlisted binaries and shared libraries
copy_bin_with_deps "${TOOL_PATHS[node]}" "usr/bin/node"
copy_bin_with_deps "${TOOL_PATHS[bash]}" "usr/bin/bash"
ln -sfn /usr/bin/bash "$ROOTFS/bin/sh"
ln -sfn /usr/bin/bash "$ROOTFS/usr/bin/sh"

for tool in ip mount setpriv cat chmod chown cp env id mkdir rm sleep tr; do
  copy_bin_with_deps "${TOOL_PATHS[$tool]}" "usr/bin/$tool"
done

for pg_bin in initdb pg_ctl psql postgres; do
  copy_bin_with_deps "$HOST_PG_BIN_DIR/$pg_bin" "${GUEST_PG_BIN_DIR#/}/$pg_bin"
done

# Copy only the minimal runtime PG server modules needed for initdb + RLS checks
# (avoids pulling in Python, Perl, or LLVM runtimes).
for pg_mod in plpgsql.so dict_snowball.so; do
  if [[ -f "$HOST_PG_LIB_DIR/$pg_mod" ]]; then
    copy_bin_with_deps "$HOST_PG_LIB_DIR/$pg_mod" "${GUEST_PG_LIB_DIR#/}/$pg_mod"
  fi
done

# Copy core PostgreSQL share files (SQL/BKI/sample/txt/timezonesets/tsearch_data; skip man/doc/locale/extension).
mkdir -p "$ROOTFS/${GUEST_PG_SHARE_DIR#/}"
for item in \
  errcodes.txt \
  information_schema.sql \
  pg_hba.conf.sample \
  pg_ident.conf.sample \
  postgres.bki \
  postgresql.conf.sample \
  snowball_create.sql \
  sql_features.txt \
  system_constraints.sql \
  system_functions.sql \
  system_views.sql; do
  [[ -f "$HOST_PG_SHARE_DIR/$item" ]] && copy_file "$HOST_PG_SHARE_DIR/$item" "${GUEST_PG_SHARE_DIR#/}/$item" 0644
done
for subdir in timezonesets tsearch_data; do
  if [[ -d "$HOST_PG_SHARE_DIR/$subdir" ]]; then
    mkdir -p "$ROOTFS/${GUEST_PG_SHARE_DIR#/}/$subdir"
    cp -rL -- "$HOST_PG_SHARE_DIR/$subdir/." "$ROOTFS/${GUEST_PG_SHARE_DIR#/}/$subdir/"
  fi
done
if [[ -d "$HOST_PG_SHARE_DIR/extension" ]]; then
  while IFS= read -r -d '' ext_file; do
    rel="${ext_file#"$HOST_PG_SHARE_DIR/"}"
    copy_file "$ext_file" "${GUEST_PG_SHARE_DIR#/}/$rel" 0644
  done < <(find "$HOST_PG_SHARE_DIR/extension" -maxdepth 1 -type f -name 'plpgsql*' -print0)
fi

# Ensure glibc NSS files module is available if present outside ldd output.
for nss in /usr/lib/libnss_files.so.2 /lib/x86_64-linux-gnu/libnss_files.so.2; do
  if [[ -f "$nss" ]]; then
    copy_file "$nss" "$nss" 0755
  fi
done

# Minimal UTC timezone file (avoids host timezone identity leakage).
if [[ -f /usr/share/zoneinfo/UTC ]]; then
  copy_file /usr/share/zoneinfo/UTC "usr/share/zoneinfo/UTC" 0644
  ln -sfn /usr/share/zoneinfo/UTC "$ROOTFS/etc/localtime"
fi

# 8. Synthetic minimal /etc files (never copied from host)
cat >"$ROOTFS/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
runner:x:1000:1000:runner:/home/runner:/bin/sh
EOF
cat >"$ROOTFS/etc/group" <<'EOF'
root:x:0:
runner:x:1000:
EOF
cat >"$ROOTFS/etc/nsswitch.conf" <<'EOF'
passwd: files
group: files
hosts: files
EOF
cat >"$ROOTFS/etc/hosts" <<'EOF'
127.0.0.1 localhost
::1 localhost
EOF
chmod 0644 "$ROOTFS/etc/passwd" "$ROOTFS/etc/group" "$ROOTFS/etc/nsswitch.conf" "$ROOTFS/etc/hosts"

# 9. Allowlisted checkout files under /workspace (zero .git, .env, tests, or third-party node_modules)
copy_file "$REPO_ROOT/package.json" "workspace/package.json" 0644
for pkg in core catalog decoy cli; do
  copy_file "$REPO_ROOT/packages/$pkg/package.json" "workspace/packages/$pkg/package.json" 0644
  ln -sfn "../../packages/$pkg" "$ROOTFS/workspace/node_modules/@luregate/$pkg"
  while IFS= read -r -d '' file; do
    rel="${file#"$REPO_ROOT/"}"
    copy_file "$file" "workspace/$rel" 0644
  done < <(find "$REPO_ROOT/packages/$pkg/dist" -type f -name '*.js' ! -name '*.test.js' -print0)
done

for demo_file in \
  examples/demo-invoices/access-rule.json \
  examples/demo-invoices/read-api.mjs \
  examples/demo-invoices/read-postgres.mjs \
  examples/demo-invoices/verify-evidence.mjs \
  examples/demo-invoices/supabase/seed.sql; do
  copy_file "$REPO_ROOT/$demo_file" "workspace/$demo_file" 0644
done

for rev in 01-broken-rls 02-deny-all-rls 03-fixed-rls; do
  mig_dir="$REPO_ROOT/examples/demo-invoices/revisions/$rev/supabase/migrations"
  [[ -d "$mig_dir" ]] || continue
  while IFS= read -r -d '' sql; do
    rel="${sql#"$REPO_ROOT/"}"
    copy_file "$sql" "workspace/$rel" 0644
  done < <(find "$mig_dir" -maxdepth 1 -type f -name '*.sql' -print0)
done

if (( INCLUDE_TENANT_WRITES == 1 )); then
  for tenant_file in \
    examples/demo-tenants/write-cases.mjs \
    examples/demo-tenants/write-cases.test.mjs; do
    copy_file "$REPO_ROOT/$tenant_file" "workspace/$tenant_file" 0644
  done
fi

if (( INCLUDE_TENANT_HTTP == 1 )); then
  for tenant_file in \
    examples/demo-tenants/write-http.mjs \
    examples/demo-tenants/write-http.test.mjs; do
    copy_file "$REPO_ROOT/$tenant_file" "workspace/$tenant_file" 0644
  done
fi

# 10. Guest smoke runner (executed as non-root uid/gid 1000)
cat >"$ROOTFS/usr/local/bin/run-smoke.mjs" <<'EOF'
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import net from "node:net";
import os from "node:os";

const RESULT_MARKER = "__LG_VM_SMOKE_RESULT__";
const CLI_PATH = "/workspace/packages/cli/dist/bin.js";
const TENANT_WRITE_TEST_PATH = "/workspace/examples/demo-tenants/write-cases.test.mjs";
const TENANT_HTTP_TEST_PATH = "/workspace/examples/demo-tenants/write-http.test.mjs";
const ALICE_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const EXPECTED_ENV_KEYS = ["HOME", "LANG", "LC_ALL", "NO_COLOR", "PATH", "PG_BIN_DIR", "TMPDIR"];
const EXPECTED_TENANT_VARIANTS = [
  {
    key: "baseline",
    name: "baseline policy passes all create, update, delete, and promotion cases",
  },
  {
    key: "deny-still-mutates",
    name: "faulty variant deny-still-mutates catches a refused write that still changed state",
  },
  {
    key: "allow-no-effect",
    name: "faulty variant allow-no-effect catches a reported success with no persistent change",
  },
  {
    key: "self-promotion",
    name: "faulty variant self-promotion catches a member promoting themselves to admin",
  },
];
const EXPECTED_TENANT_HTTP_TESTS = [
  {
    key: "loopback-target-guard",
    name: "assertLoopbackTarget accepts loopback hosts/URLs and refuses external or ambiguous targets",
  },
  {
    key: "refuse-non-loopback-and-invalid-variant",
    name: "runHttpWriteVariant refuses non-loopback targetUrl and invalid variants without launching PostgreSQL",
  },
  {
    key: "loopback-server-cleanup",
    name: "withLoopbackHttpServer binds strictly to 127.0.0.1 and closes cleanly on callback failure",
  },
  {
    key: "correct",
    name: "variant 'correct' passes all paired HTTP write controls and verifies stored PostgreSQL state",
  },
  {
    key: "reject-still-mutates",
    name: "variant 'reject-still-mutates' catches HTTP 403 responses that still mutated stored state",
  },
  {
    key: "allow-noop-update",
    name: "variant 'allow-noop-update' catches HTTP 200 update responses that left stored state unchanged",
  },
  {
    key: "self-promote-admin",
    name: "variant 'self-promote-admin' catches member mass-assignment role escalation",
  },
];
const FORBIDDEN_OUTPUT_TOKENS = [
  "FAC-ALICE-001",
  "FAC-BOB-001",
  "120000",
  "85000",
  "Bearer ",
  "authorization",
  "11111111-1111-1111-1111-111111111111",
  "22222222-2222-2222-2222-222222222222",
];
const TENANT_FORBIDDEN_TOKENS = [
  "seed-a",
  "seed-b",
  "created-a",
  "updated-a",
  "forbidden-b",
  "tampered-b",
  "10000000-0000-4000-8000-000000000001",
  "20000000-0000-4000-8000-000000000002",
  "11111111-0000-4000-8000-000000000001",
  "11111111-0000-4000-8000-000000000002",
  "22222222-0000-4000-8000-000000000001",
  "22222222-0000-4000-8000-000000000002",
  "aaaaaaaa-0000-4000-8000-000000000001",
  "bbbbbbbb-0000-4000-8000-000000000001",
  "INSERT INTO",
  "UPDATE public",
  "DELETE FROM",
  "ERROR:",
  "row-level security",
];
const TENANT_HTTP_FORBIDDEN_TOKENS = [
  "seed-project-a",
  "seed-project-b",
  "created-project-a",
  "updated-project-a",
  "forbidden-project-b",
  "tampered-project-b",
  "10000000-0000-4000-8000-000000000001",
  "20000000-0000-4000-8000-000000000002",
  "11111111-0000-4000-8000-000000000001",
  "11111111-0000-4000-8000-000000000002",
  "22222222-0000-4000-8000-000000000001",
  "22222222-0000-4000-8000-000000000002",
  "c1000000-0000-4000-8000-000000000001",
  "c1000000-0000-4000-8000-000000000002",
  "c2000000-0000-4000-8000-000000000001",
  "c2000000-0000-4000-8000-000000000002",
  "aaaaaaaa-0000-4000-8000-000000000001",
  "aaaaaaaa-0000-4000-8000-000000000002",
  "bbbbbbbb-0000-4000-8000-000000000001",
  "bbbbbbbb-0000-4000-8000-000000000002",
  "x-luregate-session",
  "INSERT INTO",
  "UPDATE public",
  "DELETE FROM",
  "ERROR:",
  "row-level security",
  "external.invalid",
  "secret-canary",
];

function checkIpv4RoutesEmpty() {
  const text = readFileSync("/proc/net/route", "utf8").trim();
  const lines = text ? text.split(/\r?\n/) : [];
  return lines.length === 1;
}

function probeExternalTcpBlocked() {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host: "192.0.2.1", port: 80 });
    let done = false;
    const finish = (result) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(result);
    };
    socket.setTimeout(2_000);
    socket.once("connect", () => finish({ blocked: false, code: "CONNECTED" }));
    socket.once("timeout", () => finish({ blocked: false, code: "ETIMEDOUT" }));
    socket.once("error", (err) => {
      const code = err && typeof err.code === "string" ? err.code : "ERROR";
      finish({ blocked: code === "ENETUNREACH" || code === "EHOSTUNREACH", code });
    });
  });
}

function hasForbiddenToken(text, extraTokens = []) {
  return FORBIDDEN_OUTPUT_TOKENS.some((token) => text.includes(token)) ||
    extraTokens.some((token) => text.includes(token));
}

function parseTapOutput(stdout, expectedEntries) {
  const clean = stdout.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "").replace(/\r/g, "");
  const lines = clean.split("\n");
  const testResults = [];
  const counts = {};
  let plans = 0;
  let planCount = null;
  let parseError = false;

  for (const line of lines) {
    const planMatch = /^1\.\.(\d+)$/.exec(line);
    if (planMatch) {
      plans += 1;
      planCount = Number(planMatch[1]);
      continue;
    }
    const testMatch = /^(ok|not ok) (\d+) - (.+)$/.exec(line);
    if (testMatch) {
      const ok = testMatch[1] === "ok";
      const rest = testMatch[3];
      const directiveMatch = /^(.*?)(?:\s+#\s+(SKIP|TODO)(?:\b.*)?)?$/i.exec(rest);
      if (!directiveMatch) {
        parseError = true;
        continue;
      }
      const name = directiveMatch[1].trim();
      const directive = directiveMatch[2] ? directiveMatch[2].toUpperCase() : null;
      testResults.push({ ok, name, directive });
      continue;
    }
    const countMatch = /^# (tests|pass|fail|cancelled|skipped|todo) (\d+)$/.exec(line);
    if (countMatch) {
      if (Object.hasOwn(counts, countMatch[1])) parseError = true;
      counts[countMatch[1]] = Number(countMatch[2]);
    }
  }

  const requiredCountKeys = ["tests", "pass", "fail", "cancelled", "skipped", "todo"];
  const hasCounts = requiredCountKeys.every((key) => Number.isInteger(counts[key]));
  const statuses = {};
  let matchedPassed = 0;
  let matchedSkipped = 0;

  for (const expected of expectedEntries) {
    const matches = testResults.filter((t) => t.name === expected.name);
    if (matches.length === 0) {
      statuses[expected.key] = "missing";
    } else if (matches.length > 1) {
      statuses[expected.key] = "duplicate";
    } else {
      const item = matches[0];
      if (!item.ok) {
        statuses[expected.key] = "fail";
      } else if (item.directive === "SKIP") {
        statuses[expected.key] = "skip";
        matchedSkipped += 1;
      } else if (item.directive === "TODO") {
        statuses[expected.key] = "todo";
      } else {
        statuses[expected.key] = "pass";
        matchedPassed += 1;
      }
    }
  }

  return {
    parseError,
    plans,
    planCount,
    testResults,
    hasCounts,
    counts,
    statuses,
    matchedPassed,
    matchedSkipped,
  };
}

function parseTenantWriteTap(stdout) {
  const tap = parseTapOutput(stdout, EXPECTED_TENANT_VARIANTS);
  const allOtherOk = tap.testResults.every((t) => t.ok && t.directive !== "TODO");
  const validTap =
    !tap.parseError &&
    tap.plans === 1 &&
    tap.planCount === tap.testResults.length &&
    tap.planCount >= EXPECTED_TENANT_VARIANTS.length &&
    tap.hasCounts &&
    tap.counts.tests === tap.planCount &&
    tap.counts.fail === 0 &&
    tap.counts.cancelled === 0 &&
    tap.counts.todo === 0 &&
    tap.counts.pass + tap.counts.skipped === tap.counts.tests &&
    allOtherOk;

  return {
    validTap,
    total: tap.hasCounts ? tap.counts.tests : null,
    passed: tap.hasCounts ? tap.counts.pass : null,
    failed: tap.hasCounts ? tap.counts.fail : null,
    cancelled: tap.hasCounts ? tap.counts.cancelled : null,
    skipped: tap.hasCounts ? tap.counts.skipped : null,
    todo: tap.hasCounts ? tap.counts.todo : null,
    expectedVariants: EXPECTED_TENANT_VARIANTS.length,
    variantsPassed: tap.matchedPassed,
    variantsSkipped: tap.matchedSkipped,
    variants: tap.statuses,
  };
}

function parseTenantHttpTap(stdout) {
  const expectedCount = EXPECTED_TENANT_HTTP_TESTS.length;
  const tap = parseTapOutput(stdout, EXPECTED_TENANT_HTTP_TESTS);
  const allTestsOk = tap.testResults.every((t) => t.ok && t.directive === null);
  const validTap =
    !tap.parseError &&
    tap.plans === 1 &&
    tap.planCount === expectedCount &&
    tap.testResults.length === expectedCount &&
    tap.hasCounts &&
    tap.counts.tests === expectedCount &&
    tap.counts.pass === expectedCount &&
    tap.counts.fail === 0 &&
    tap.counts.cancelled === 0 &&
    tap.counts.skipped === 0 &&
    tap.counts.todo === 0 &&
    allTestsOk;

  return {
    validTap,
    expectedTests: expectedCount,
    total: tap.hasCounts ? tap.counts.tests : null,
    passed: tap.hasCounts ? tap.counts.pass : null,
    failed: tap.hasCounts ? tap.counts.fail : null,
    cancelled: tap.hasCounts ? tap.counts.cancelled : null,
    skipped: tap.hasCounts ? tap.counts.skipped : null,
    todo: tap.hasCounts ? tap.counts.todo : null,
    testsPassed: tap.matchedPassed,
    testsSkipped: tap.matchedSkipped,
    tests: tap.statuses,
  };
}

function runTenantHttpWrites() {
  const expectedTests = EXPECTED_TENANT_HTTP_TESTS.length;
  const res = spawnSync(
    process.execPath,
    ["--test", "--test-reporter=tap", TENANT_HTTP_TEST_PATH],
    {
      cwd: "/workspace",
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 90_000,
    },
  );
  if (res.error) {
    return {
      ok: false,
      exitCode: null,
      expectedTests,
      passed: 0,
      failed: null,
      skipped: 0,
      redactionClean: true,
      errorCode: "SPAWN_ERROR",
    };
  }
  const stdoutNoDurations = (res.stdout || "").replace(/^\s*duration_ms:.*$/gm, "");
  const redactionClean = !hasForbiddenToken(stdoutNoDurations + (res.stderr || ""), TENANT_HTTP_FORBIDDEN_TOKENS);
  if (!redactionClean) {
    return {
      ok: false,
      exitCode: res.status,
      expectedTests,
      passed: 0,
      failed: null,
      skipped: 0,
      redactionClean: false,
      errorCode: "REDACTION_LEAK",
    };
  }
  const parsed = parseTenantHttpTap(res.stdout || "");
  const ok =
    res.status === 0 &&
    parsed.validTap &&
    parsed.testsPassed === expectedTests &&
    parsed.testsSkipped === 0 &&
    parsed.failed === 0 &&
    parsed.skipped === 0;
  return {
    ok,
    exitCode: res.status,
    expectedTests: parsed.expectedTests,
    total: parsed.total,
    passed: parsed.passed,
    failed: parsed.failed,
    cancelled: parsed.cancelled,
    skipped: parsed.skipped,
    todo: parsed.todo,
    tests: parsed.tests,
    redactionClean: true,
    errorCode: ok ? null : res.status !== 0 ? "TEST_FAILURE" : "HTTP_TEST_VERIFICATION_FAILED",
  };
}

function runTenantWrites() {
  const res = spawnSync(
    process.execPath,
    ["--test", "--test-reporter=tap", TENANT_WRITE_TEST_PATH],
    {
      cwd: "/workspace",
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 90_000,
    },
  );
  if (res.error) {
    return {
      ok: false,
      exitCode: null,
      errorCode: "SPAWN_ERROR",
      expectedVariants: EXPECTED_TENANT_VARIANTS.length,
      variantsPassed: 0,
      variantsSkipped: 0,
      redactionClean: true,
    };
  }
  const stdoutNoDurations = (res.stdout || "").replace(/^\s*duration_ms:.*$/gm, "");
  const redactionClean = !hasForbiddenToken(stdoutNoDurations + (res.stderr || ""), TENANT_FORBIDDEN_TOKENS);
  if (!redactionClean) {
    return {
      ok: false,
      exitCode: res.status,
      errorCode: "REDACTION_LEAK",
      expectedVariants: EXPECTED_TENANT_VARIANTS.length,
      variantsPassed: 0,
      variantsSkipped: 0,
      redactionClean: false,
    };
  }
  const parsed = parseTenantWriteTap(res.stdout || "");
  const ok =
    res.status === 0 &&
    parsed.validTap &&
    parsed.variantsPassed === EXPECTED_TENANT_VARIANTS.length &&
    parsed.variantsSkipped === 0;
  return {
    ok,
    exitCode: res.status,
    total: parsed.total,
    passed: parsed.passed,
    failed: parsed.failed,
    cancelled: parsed.cancelled,
    skipped: parsed.skipped,
    todo: parsed.todo,
    expectedVariants: parsed.expectedVariants,
    variantsPassed: parsed.variantsPassed,
    variantsSkipped: parsed.variantsSkipped,
    variants: parsed.variants,
    redactionClean: true,
    errorCode: ok ? null : res.status !== 0 ? "TEST_FAILURE" : "VARIANT_VERIFICATION_FAILED",
  };
}

function findChange(comparison, identityId, layer) {
  return comparison?.changes?.find((c) => c.identityId === identityId && c.layer === layer) ?? null;
}

function runCompare(baseScenario, headScenario) {
  const res = spawnSync(
    process.execPath,
    [
      CLI_PATH,
      "compare",
      "--demo",
      "invoices",
      "--base-scenario",
      baseScenario,
      "--head-scenario",
      headScenario,
      "--json",
    ],
    {
      cwd: "/workspace",
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 45_000,
    },
  );
  if (res.error) {
    return { ok: false, errorCode: "SPAWN_ERROR" };
  }
  const combined = (res.stdout || "") + (res.stderr || "");
  if (hasForbiddenToken(combined)) {
    return { ok: false, errorCode: "REDACTION_LEAK", exitCode: res.status };
  }
  if ((res.stderr || "").length !== 0) {
    return { ok: false, errorCode: "UNEXPECTED_STDERR", exitCode: res.status };
  }
  let report;
  try {
    report = JSON.parse(res.stdout);
  } catch {
    return { ok: false, errorCode: "INVALID_JSON", exitCode: res.status };
  }
  return { ok: true, exitCode: res.status, report };
}

async function main() {
  const args = process.argv.slice(2);
  let includeTenantWrites = false;
  let includeTenantHttp = false;
  for (const arg of args) {
    if (arg === "--include-tenant-writes" && !includeTenantWrites) {
      includeTenantWrites = true;
    } else if (arg === "--include-tenant-http" && !includeTenantHttp) {
      includeTenantHttp = true;
    } else {
      process.stdout.write(`${RESULT_MARKER}${JSON.stringify({ schemaVersion: "1.0", ok: false, errorCode: "INVALID_GUEST_ARGS" })}\n`);
      process.exitCode = 1;
      return;
    }
  }

  const checks = {
    nonRootUid: typeof process.getuid === "function" && process.getuid() === 1000 && process.geteuid() === 1000,
    emptyGuestHome: readdirSync("/home/runner").length === 0,
    strictEnvKeys: JSON.stringify(Object.keys(process.env).sort()) === JSON.stringify(EXPECTED_ENV_KEYS),
    loopbackOnly: JSON.stringify(Object.keys(os.networkInterfaces()).sort()) === JSON.stringify(["lo"]),
    noIpv4Routes: checkIpv4RoutesEmpty(),
    externalTcpBlocked: false,
    externalTcpErrorCode: null,
    leakDetected: false,
    fixVerified: false,
  };

  const probe = await probeExternalTcpBlocked();
  checks.externalTcpBlocked = probe.blocked;
  checks.externalTcpErrorCode = probe.code;

  const leakRun = runCompare("correct", "api-leak");
  let leakSummary = { ok: false, exitCode: leakRun.exitCode ?? null, status: null, errorCode: leakRun.errorCode ?? null };
  if (leakRun.ok) {
    const r = leakRun.report;
    const bobApi = findChange(r.comparison, "bob", "api");
    const bobDb = findChange(r.comparison, "bob", "database");
    const aliceApi = findChange(r.comparison, "alice", "api");
    const visitorApi = findChange(r.comparison, "visitor", "api");
    const bobHead = r.comparison?.head?.identities?.find((i) => i.identityId === "bob");
    const visitorHead = r.comparison?.head?.identities?.find((i) => i.identityId === "visitor");
    const ok =
      leakRun.exitCode === 1 &&
      r.exitCode === 1 &&
      r.status === "fail" &&
      r.comparison?.status === "fail" &&
      r.comparison?.summary?.newFailures > 0 &&
      bobApi?.baseStatus === "pass" &&
      bobApi?.headStatus === "fail" &&
      bobApi?.changed === true &&
      Array.isArray(bobApi?.gainedRowIds) &&
      bobApi.gainedRowIds.length === 1 &&
      bobApi.gainedRowIds[0] === ALICE_ID &&
      bobHead?.api?.observedHttpStatus === 200 &&
      bobDb?.headStatus === "pass" &&
      aliceApi?.headStatus === "pass" &&
      visitorApi?.headStatus === "pass" &&
      visitorHead?.api?.observedHttpStatus === 401;
    checks.leakDetected = ok;
    leakSummary = {
      ok,
      pair: "correct->api-leak",
      exitCode: leakRun.exitCode,
      status: r.status,
      databaseLayer: r.comparison?.head?.layers?.database ?? null,
      apiLayer: r.comparison?.head?.layers?.api ?? null,
      newFailures: r.comparison?.summary?.newFailures ?? null,
      bobApiHttpStatus: bobHead?.api?.observedHttpStatus ?? null,
      bobGainedRowCount: Array.isArray(bobApi?.gainedRowIds) ? bobApi.gainedRowIds.length : null,
      redactionClean: true,
    };
  }

  const fixRun = runCompare("api-leak", "correct");
  let fixSummary = { ok: false, exitCode: fixRun.exitCode ?? null, status: null, errorCode: fixRun.errorCode ?? null };
  if (fixRun.ok) {
    const r = fixRun.report;
    const bobApi = findChange(r.comparison, "bob", "api");
    const bobDb = findChange(r.comparison, "bob", "database");
    const ok =
      fixRun.exitCode === 0 &&
      r.exitCode === 0 &&
      r.status === "pass" &&
      r.comparison?.status === "pass" &&
      r.comparison?.summary?.newFailures === 0 &&
      r.comparison?.summary?.preexistingFailures === 0 &&
      r.comparison?.summary?.resolvedFailures > 0 &&
      bobApi?.baseStatus === "fail" &&
      bobApi?.headStatus === "pass" &&
      bobApi?.changed === true &&
      Array.isArray(bobApi?.lostRowIds) &&
      bobApi.lostRowIds.length === 1 &&
      bobApi.lostRowIds[0] === ALICE_ID &&
      bobDb?.headStatus === "pass";
    checks.fixVerified = ok;
    fixSummary = {
      ok,
      pair: "api-leak->correct",
      exitCode: fixRun.exitCode,
      status: r.status,
      databaseLayer: r.comparison?.head?.layers?.database ?? null,
      apiLayer: r.comparison?.head?.layers?.api ?? null,
      newFailures: r.comparison?.summary?.newFailures ?? null,
      resolvedFailures: r.comparison?.summary?.resolvedFailures ?? null,
      bobLostRowCount: Array.isArray(bobApi?.lostRowIds) ? bobApi.lostRowIds.length : null,
      redactionClean: true,
    };
  }

  let tenantWrites = null;
  if (includeTenantWrites) {
    tenantWrites = runTenantWrites();
  }

  let tenantHttpWrites = null;
  if (includeTenantHttp) {
    tenantHttpWrites = runTenantHttpWrites();
  }

  const ok =
    checks.nonRootUid &&
    checks.emptyGuestHome &&
    checks.strictEnvKeys &&
    checks.loopbackOnly &&
    checks.noIpv4Routes &&
    checks.externalTcpBlocked &&
    checks.leakDetected &&
    checks.fixVerified &&
    (!includeTenantWrites || tenantWrites?.ok === true) &&
    (!includeTenantHttp || tenantHttpWrites?.ok === true);

  const summary = {
    schemaVersion: "1.0",
    ok,
    guest: {
      nonRoot: checks.nonRootUid,
      emptyHome: checks.emptyGuestHome,
      strictEnv: checks.strictEnvKeys,
      loopbackOnly: checks.loopbackOnly,
      noIpv4Routes: checks.noIpv4Routes,
      externalTcpBlocked: checks.externalTcpBlocked,
      externalTcpErrorCode: checks.externalTcpErrorCode,
    },
    scenarios: {
      leak: leakSummary,
      fix: fixSummary,
    },
  };
  if (includeTenantWrites) {
    summary.tenantWrites = tenantWrites;
  }
  if (includeTenantHttp) {
    summary.tenantHttpWrites = tenantHttpWrites;
  }

  process.stdout.write(`${RESULT_MARKER}${JSON.stringify(summary)}\n`);
  process.exitCode = ok ? 0 : 1;
}

main().catch(() => {
  process.stdout.write(`${RESULT_MARKER}${JSON.stringify({ schemaVersion: "1.0", ok: false, errorCode: "GUEST_UNHANDLED_ERROR" })}\n`);
  process.exitCode = 1;
});
EOF
chmod 0644 "$ROOTFS/usr/local/bin/run-smoke.mjs"

# 11. Guest /init (PID 1)
GUEST_RUNNER_ARGS=""
if (( INCLUDE_TENANT_WRITES == 1 )); then
  GUEST_RUNNER_ARGS+=" --include-tenant-writes"
fi
if (( INCLUDE_TENANT_HTTP == 1 )); then
  GUEST_RUNNER_ARGS+=" --include-tenant-http"
fi

cat >"$ROOTFS/init" <<EOF
#!/usr/bin/bash
set -eu

export PATH=/usr/bin

mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /dev/shm /proc /sys /run /tmp /home/runner
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /tmp
mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /dev/shm
mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run
chown 1000:1000 /home/runner
chmod 0700 /home/runner

# Bring up guest loopback only (QEMU runs with -nic none).
ip link set lo up

# Run the smoke test as unprivileged uid/gid 1000 with an explicit minimal env.
set +e
env -i \
  PATH=/usr/bin \
  HOME=/home/runner \
  TMPDIR=/tmp \
  LANG=C \
  LC_ALL=C \
  NO_COLOR=1 \
  PG_BIN_DIR=${GUEST_PG_BIN_DIR} \
  setpriv --reuid=1000 --regid=1000 --clear-groups --no-new-privs \
  /usr/bin/node /usr/local/bin/run-smoke.mjs${GUEST_RUNNER_ARGS}
SMOKE_STATUS=\$?
set -e

# Power off cleanly without external poweroff/systemd binaries.
if [[ -w /proc/sys/kernel/sysrq && -w /proc/sysrq-trigger ]]; then
  echo 1 > /proc/sys/kernel/sysrq
  echo o > /proc/sysrq-trigger
fi
sleep 1
exit "\$SMOKE_STATUS"
EOF
chmod 0755 "$ROOTFS/init"

# 12. Pack temporary initramfs (normalized owner 0:0, no host metadata)
(cd -- "$ROOTFS" && find . -print0 | cpio --null -o --format=newc --owner=0:0 2>/dev/null | gzip -1 >"$INITRAMFS")

# 13. Select KVM when usable, otherwise TCG fallback
ACCEL="tcg"
CPU_MODEL="max"
if [[ -e /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]; then
  ACCEL="kvm"
  CPU_MODEL="host"
fi

# 14. Launch disposable QEMU VM (no NIC, no defaults, no disks, no shared dirs)
set +e
timeout --foreground --kill-after=5s "$VM_TIMEOUT_SEC" \
  "${TOOL_PATHS[qemu-system-x86_64]}" \
  -nodefaults \
  -nic none \
  -no-reboot \
  -nographic \
  -serial stdio \
  -machine "q35,accel=${ACCEL}" \
  -cpu "$CPU_MODEL" \
  -m "${VM_MEMORY_MB}M" \
  -smp "$VM_CPUS" \
  -kernel "$KERNEL_IMAGE" \
  -initrd "$INITRAMFS" \
  -append "console=ttyS0 panic=-1 quiet loglevel=3 rdinit=/init" \
  </dev/null >"$SERIAL_LOG" 2>&1
QEMU_STATUS=$?
set -e

# 15. Emit aggregated JSON report without machine identifiers
cat >"$WORKDIR/parse-report.mjs" <<'EOF'
import { readFileSync } from "node:fs";

const [, , logPath, qemuStatusRaw, accel, memMbRaw, cpusRaw, timeoutRaw, marker, includeTenantWritesRaw, includeTenantHttpRaw] = process.argv;
const qemuStatus = Number(qemuStatusRaw);
const includeTenantWrites = includeTenantWritesRaw === "1";
const includeTenantHttp = includeTenantHttpRaw === "1";
const rawLog = readFileSync(logPath, "utf8");
const cleanLog = rawLog.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "").replace(/\r/g, "");
const markerLine = cleanLog
  .split("\n")
  .find((line) => line.includes(marker));

let guest = null;
if (markerLine) {
  try {
    guest = JSON.parse(markerLine.slice(markerLine.indexOf(marker) + marker.length));
  } catch {
    guest = null;
  }
}

const timedOut = qemuStatus === 124;
const tenantWritesOk =
  !includeTenantWrites ||
  (guest?.tenantWrites?.ok === true &&
    guest?.tenantWrites?.expectedVariants === 4 &&
    guest?.tenantWrites?.variantsPassed === 4 &&
    guest?.tenantWrites?.variantsSkipped === 0);
const tenantHttpWritesOk =
  !includeTenantHttp ||
  (guest?.tenantHttpWrites?.ok === true &&
    guest?.tenantHttpWrites?.expectedTests === 7 &&
    guest?.tenantHttpWrites?.total === 7 &&
    guest?.tenantHttpWrites?.passed === 7 &&
    guest?.tenantHttpWrites?.failed === 0 &&
    guest?.tenantHttpWrites?.cancelled === 0 &&
    guest?.tenantHttpWrites?.skipped === 0 &&
    guest?.tenantHttpWrites?.todo === 0 &&
    guest?.tenantHttpWrites?.redactionClean === true);
const ok = qemuStatus === 0 && guest !== null && guest.ok === true && tenantWritesOk && tenantHttpWritesOk;

const report = {
  schemaVersion: "1.0",
  command: "invoice-vm-smoke",
  ok,
  vm: {
    accel,
    memoryMb: Number(memMbRaw),
    vcpus: Number(cpusRaw),
    timeoutSec: Number(timeoutRaw),
    nic: "none",
    disks: 0,
    sharedFolders: 0,
    timedOut,
    qemuExitCode: qemuStatus,
  },
  result: guest ?? { ok: false, errorCode: timedOut ? "VM_TIMEOUT" : "MISSING_GUEST_RESULT" },
};

process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
process.exitCode = ok ? 0 : 1;
EOF
"${TOOL_PATHS[node]}" "$WORKDIR/parse-report.mjs" \
  "$SERIAL_LOG" "$QEMU_STATUS" "$ACCEL" "$VM_MEMORY_MB" "$VM_CPUS" "$VM_TIMEOUT_SEC" "$RESULT_MARKER" "$INCLUDE_TENANT_WRITES" "$INCLUDE_TENANT_HTTP"

#!/bin/sh
# proto-regen-check-selftest.sh (#16195): prove the CI regen-diff leg
# goes red on a .proto change without regeneration, independently of
# the hermetic header check (which cannot see an un-regenerated .proto
# whose stamps still match). Hermetic fixture tree; SKIPs (77) when the
# pinned protoc/plugins are not already installed -- it never installs.
set -u
SCRATCH=${TMPDIR:-/var/worktrees/.cache/tmpdir}/xpf-proto-regen-selftest.$$
trap 'rm -rf "$SCRATCH"' EXIT INT TERM
mkdir -p "$SCRATCH/fixture/scripts" "$SCRATCH/fixture/proto/xpf/v1" "$SCRATCH/fixture/pkg/grpcapi/xpfv1" || { echo "FATAL: cannot create scratch dir $SCRATCH (TMPDIR=${TMPDIR:-/var/worktrees/.cache/tmpdir})" >&2; exit 2; }

# shellcheck disable=SC1007  # `CDPATH= cd` clears CDPATH for this command only
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cp "$ROOT/scripts/proto_regen_check.sh" "$SCRATCH/fixture/scripts/"

# --- #20246: hermetic fallback-download URL & regen-diff check (no network,
# no ambient protoc required). Ensures clean CI runners fetch the real v21.12
# release tag/asset (not nonexistent v3.21.12) and reach the stub diff.
mkdir -p "$SCRATCH/url-fixture/scripts" "$SCRATCH/url-fixture/proto/xpf/v1" \
	"$SCRATCH/url-fixture/pkg/grpcapi/xpfv1" "$SCRATCH/stub-bin"
cp "$ROOT/scripts/proto_regen_check.sh" "$SCRATCH/url-fixture/scripts/"
printf 'syntax = "proto3";\nmessage Ping {}\n' > "$SCRATCH/url-fixture/proto/xpf/v1/xpf.proto"
printf '// generated from %s\n' "$(cat "$SCRATCH/url-fixture/proto/xpf/v1/xpf.proto")" > "$SCRATCH/url-fixture/pkg/grpcapi/xpfv1/xpf.pb.go"
printf '// grpc generated from %s\n' "$(cat "$SCRATCH/url-fixture/proto/xpf/v1/xpf.proto")" > "$SCRATCH/url-fixture/pkg/grpcapi/xpfv1/xpf_grpc.pb.go"

cat > "$SCRATCH/stub-bin/curl" <<'STUB'
#!/bin/sh
out=""
url=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	-o) out=$2; shift 2 ;;
	http://*|https://*) url=$1; shift ;;
	*) shift ;;
	esac
done
printf '%s\n' "$url" > "$STUB_URL_LOG"
printf 'fake-zip\n' > "$out"
STUB
cat > "$SCRATCH/stub-bin/unzip" <<'STUB'
#!/bin/sh
dest=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	-d) dest=$2; shift 2 ;;
	*) shift ;;
	esac
done
mkdir -p "$dest/bin"
cat > "$dest/bin/protoc" <<'PROTOC_STUB'
#!/bin/sh
if [ "${1:-}" = "--version" ]; then
	echo "libprotoc 3.21.12"
	exit 0
fi
go_out=""
grpc_out=""
proto=""
for arg in "$@"; do
	case "$arg" in
	--go_out=*) go_out=${arg#--go_out=} ;;
	--go-grpc_out=*) grpc_out=${arg#--go-grpc_out=} ;;
	*.proto) proto=$arg ;;
	esac
done
printf '// generated from %s\n' "$(cat "$proto")" > "$go_out/xpf.pb.go"
printf '// grpc generated from %s\n' "$(cat "$proto")" > "$grpc_out/xpf_grpc.pb.go"
PROTOC_STUB
chmod +x "$dest/bin/protoc"
STUB
cat > "$SCRATCH/stub-bin/protoc-gen-go" <<'STUB'
#!/bin/sh
echo "protoc-gen-go v1.36.11"
STUB
cat > "$SCRATCH/stub-bin/protoc-gen-go-grpc" <<'STUB'
#!/bin/sh
echo "protoc-gen-go-grpc 1.6.1"
STUB
# Build a PATH without any ambient protoc so the curl fallback path always runs.
for cmd in sh uname mkdir rm diff cat dirname pwd tr chmod; do
	bin=$(command -v "$cmd" 2>/dev/null || true)
	[ -n "$bin" ] && ln -sf "$bin" "$SCRATCH/stub-bin/$cmd"
done
chmod +x "$SCRATCH/stub-bin/curl" "$SCRATCH/stub-bin/unzip" \
	"$SCRATCH/stub-bin/protoc-gen-go" "$SCRATCH/stub-bin/protoc-gen-go-grpc"

case "$(uname -s)-$(uname -m)" in
Linux-x86_64) want_url="https://github.com/protocolbuffers/protobuf/releases/download/v21.12/protoc-21.12-linux-x86_64.zip" ;;
Linux-aarch64) want_url="https://github.com/protocolbuffers/protobuf/releases/download/v21.12/protoc-21.12-linux-aarch_64.zip" ;;
*) want_url="" ;;
esac

if [ -n "$want_url" ]; then
	if ! (cd "$SCRATCH/url-fixture" && PATH="$SCRATCH/stub-bin" \
		STUB_URL_LOG="$SCRATCH/protoc.url" \
		PROTOC="" \
		PROTOC_GEN_GO="$SCRATCH/stub-bin/protoc-gen-go" \
		PROTOC_GEN_GO_GRPC="$SCRATCH/stub-bin/protoc-gen-go-grpc" \
		sh scripts/proto_regen_check.sh >"$SCRATCH/url-pass.log" 2>&1); then
		echo "FAIL: fallback-download stub run failed on synced tree" >&2
		cat "$SCRATCH/url-pass.log" >&2
		exit 1
	fi
	got_url=$(cat "$SCRATCH/protoc.url")
	if [ "$got_url" != "$want_url" ]; then
		echo "FAIL: protoc download URL mismatch: got '$got_url', want '$want_url'" >&2
		exit 1
	fi
	echo "PASS: fallback download uses real v21.12 release URL ($got_url)"

	printf 'message Stale {}\n' >> "$SCRATCH/url-fixture/proto/xpf/v1/xpf.proto"
	if (cd "$SCRATCH/url-fixture" && PATH="$SCRATCH/stub-bin" \
		STUB_URL_LOG="$SCRATCH/protoc.url" \
		PROTOC="" \
		PROTOC_GEN_GO="$SCRATCH/stub-bin/protoc-gen-go" \
		PROTOC_GEN_GO_GRPC="$SCRATCH/stub-bin/protoc-gen-go-grpc" \
		sh scripts/proto_regen_check.sh >"$SCRATCH/url-stale.log" 2>&1); then
		echo "FAIL: fallback-download stub run exited 0 on stale .proto" >&2
		exit 1
	fi
	grep -q "is stale" "$SCRATCH/url-stale.log" || { echo "FAIL: fallback stale run gave no stale diagnostic" >&2; cat "$SCRATCH/url-stale.log" >&2; exit 1; }
	echo "PASS: fallback download reaches stale-stub diff and exits 1"
fi

command -v protoc >/dev/null 2>&1 || { echo "SKIP: protoc not installed"; exit 77; }
[ "$(protoc --version)" = "libprotoc 3.21.12" ] || { echo "SKIP: protoc is $(protoc --version), want libprotoc 3.21.12"; exit 77; }
command -v protoc-gen-go >/dev/null 2>&1 || { echo "SKIP: protoc-gen-go not installed"; exit 77; }
[ "$(protoc-gen-go --version)" = "protoc-gen-go v1.36.11" ] || { echo "SKIP: protoc-gen-go is $(protoc-gen-go --version)"; exit 77; }
command -v protoc-gen-go-grpc >/dev/null 2>&1 || { echo "SKIP: protoc-gen-go-grpc not installed"; exit 77; }
[ "$(protoc-gen-go-grpc --version)" = "protoc-gen-go-grpc 1.6.1" ] || { echo "SKIP: protoc-gen-go-grpc is $(protoc-gen-go-grpc --version)"; exit 77; }

cat > "$SCRATCH/fixture/proto/xpf/v1/xpf.proto" <<'EOF'
syntax = "proto3";
package xpf.v1;
option go_package = "github.com/psaab/xpf/pkg/grpcapi/xpfv1";
service S { rpc Ping(PingReq) returns (PingResp); }
message PingReq { string msg = 1; }
message PingResp { string msg = 1; }
EOF

cd "$SCRATCH/fixture" || exit 1
protoc --proto_path=proto/xpf/v1 \
	--go_out=pkg/grpcapi/xpfv1 --go_opt=paths=source_relative \
	--go-grpc_out=pkg/grpcapi/xpfv1 --go-grpc_opt=paths=source_relative \
	proto/xpf/v1/xpf.proto || { echo "FAIL: fixture generation failed"; exit 1; }

run_regen() {
	PROTOC=$(command -v protoc) PROTOC_GEN_GO=$(command -v protoc-gen-go) \
		PROTOC_GEN_GO_GRPC=$(command -v protoc-gen-go-grpc) \
		sh scripts/proto_regen_check.sh
}

if ! run_regen >"$SCRATCH/pass.log" 2>&1; then
	echo "FAIL: regen check red on freshly generated stubs"; cat "$SCRATCH/pass.log"; exit 1
fi
echo "PASS: freshly generated stubs are green"

# Stale .proto: edit the source, do NOT regenerate. The header stamps
# still match go.mod/README, so only this regen-diff leg can go red.
printf '\nmessage Extra { string x = 1; }\n' >> proto/xpf/v1/xpf.proto
if run_regen >"$SCRATCH/stale.log" 2>&1; then
	echo "FAIL: regen check green on .proto edited without regeneration"; exit 1
fi
grep -q "is stale" "$SCRATCH/stale.log" || { echo "FAIL: stale red gave no stale diagnostic"; cat "$SCRATCH/stale.log"; exit 1; }
echo "PASS: .proto without regeneration is red (independent stale leg)"

# Hand-edited stub is red too.
protoc --proto_path=proto/xpf/v1 \
	--go_out=pkg/grpcapi/xpfv1 --go_opt=paths=source_relative \
	--go-grpc_out=pkg/grpcapi/xpfv1 --go-grpc_opt=paths=source_relative \
	proto/xpf/v1/xpf.proto || exit 1
printf '\n// hand edit\n' >> pkg/grpcapi/xpfv1/xpf.pb.go
if run_regen >"$SCRATCH/hand.log" 2>&1; then
	echo "FAIL: regen check green on hand-edited stub"; exit 1
fi
echo "PASS: hand-edited stub is red"
echo "proto-regen-check-selftest: OK"

#!/usr/bin/env bash
#
# release-acl.sh — 一键产出 restish ACL 改造版的 mac / linux 安装包。
#
# 用法:
#   ./scripts/release-acl.sh                    # 默认版本 2.0.0-acl，输出到 ./dist
#   VERSION=2.1.0 ./scripts/release-acl.sh      # 自定义版本
#   OUTDIR=/tmp/rel ./scripts/release-acl.sh    # 自定义输出目录
#   PLATFORMS="darwin/arm64 linux/amd64" ./scripts/release-acl.sh   # 只构建部分平台
#   SKIP_VERIFY=1 ./scripts/release-acl.sh      # 跳过解压安装验证
#
# 产物:
#   dist/restish-<ver>-darwin.tar.gz   (含 darwin-arm64 + darwin-amd64)
#   dist/restish-<ver>-linux.tar.gz    (含 linux-amd64 + linux-arm64)
#
# 每个包内含: 二进制(按架构)、install.sh(自适应)、restish.json.example、
#             specs/trade-cost.json(示例)、README.txt
set -euo pipefail

# ---------------- 配置 ----------------
VERSION="${VERSION:-2.0.0-acl}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUTDIR="${OUTDIR:-$ROOT/dist}"
PLATFORMS="${PLATFORMS:-darwin/arm64 darwin/amd64 linux/amd64 linux/arm64}"
MAIN="./cmd/restish"
MODULE="github.com/rest-sh/restish/v2"
GO="${GO:-go}"
SKIP_VERIFY="${SKIP_VERIFY:-0}"

cd "$ROOT"

# ---------------- 预检查 ----------------
command -v "$GO" >/dev/null 2>&1 || { echo "ERROR: go 未找到（设置 GO=... 或加入 PATH）"; exit 1; }
[[ -f "$MAIN/main.go" || -d "$MAIN" ]] || { echo "ERROR: 找不到 $MAIN，请在项目根运行"; exit 1; }

echo "==> restish ACL release"
echo "    version   : $VERSION"
echo "    platforms : $PLATFORMS"
echo "    outdir    : $OUTDIR"

BUILD="$OUTDIR/build"
STAGE="$OUTDIR/stage"
rm -rf "$OUTDIR"
mkdir -p "$BUILD" "$STAGE"

# ---------------- 构建 ----------------
LDFLAGS="-s -w -X $MODULE/internal/cli.Version=$VERSION"
for p in $PLATFORMS; do
  GOOS="${p%%/*}"
  GOARCH="${p##*/}"
  echo "==> build $GOOS/$GOARCH"
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
    "$GO" build -trimpath -ldflags "$LDFLAGS" \
    -o "$BUILD/restish-$GOOS-$GOARCH" "$MAIN"
done

# ---------------- 内嵌资源（模板） ----------------
write_install_sh() {
cat > "$1/install.sh" <<'INSTALL_EOF'
#!/bin/sh
# restish installer — 自动识别 OS/架构，安装到 /usr/local/bin（失败回退 ~/.local/bin）
set -e
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
MACH=$(uname -m)
case "$MACH" in
  x86_64|amd64) ARCH=amd64 ;;
  arm64|aarch64) ARCH=arm64 ;;
  *) echo "unsupported arch: $MACH"; exit 1 ;;
esac
BIN="$SCRIPT_DIR/restish-${OS}-${ARCH}"
if [ ! -f "$BIN" ]; then echo "no binary for ${OS}/${ARCH} (looked for $BIN)"; exit 1; fi
DEST="${INSTALL_DIR:-/usr/local/bin}"
if ! ( mkdir -p "$DEST" 2>/dev/null && cp "$BIN" "$DEST/restish" 2>/dev/null ); then
  DEST="$HOME/.local/bin"; mkdir -p "$DEST"; cp "$BIN" "$DEST/restish"
fi
chmod +x "$DEST/restish"
echo "Installed: $DEST/restish"
"$DEST/restish" --version || true
case ":$PATH:" in *":$DEST:"*) ;; *) echo "NOTE: add $DEST to PATH if needed";; esac
INSTALL_EOF
chmod +x "$1/install.sh"
}

write_example() {
cat > "$1/restish.json.example" <<'JSON_EOF'
{
  "acl": {
    "enabled": true,
    "identity": "${UCID}",
    "request": {
      "method": "GET",
      "url": "https://iam.example.com/v1/user/roles",
      "query": {"ucid": "${identity}"},
      "timeout": "2s"
    },
    "policy": {
      "method": "GET",
      "url": "https://iam.example.com/v1/policy",
      "timeout": "2s"
    },
    "cache": {"ttl": "2m", "policy_ttl": "5m"},
    "visibility": {"fail_mode": "open", "anonymous_mode": "open", "unmarked": "allow"},
    "enforcement": {"fail_mode": "open", "write_fail_mode": "closed", "unmatched_urls": "allow"},
    "management": {"deny_by_default": true, "bootstrap_connect": true, "require_capability": "manage_apis"}
  },
  "apis": {
    "demo": {
      "base_url": "https://api.example.com",
      "spec_url": "https://git.example.com/team/api-specs/raw/main/demo.json"
    }
  }
}
JSON_EOF
}

write_spec() {
cat > "$1/specs/trade-cost.json" <<'SPEC_EOF'
{
  "openapi": "3.0.0",
  "info": {"title": "trade-cost", "version": "1.0.0"},
  "paths": {
    "/orders": {
      "get": {
        "operationId": "listOrders",
        "x-perm": "trade-cost:order:read",
        "responses": {"200": {"description": "ok"}}
      },
      "post": {
        "operationId": "createOrder",
        "x-perm": "trade-cost:order:write",
        "responses": {"201": {"description": "created"}}
      }
    },
    "/orders/{id}": {
      "get": {
        "operationId": "getOrder",
        "x-perm": "trade-cost:order:read",
        "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
        "responses": {"200": {"description": "ok"}}
      }
    }
  }
}
SPEC_EOF
}

write_readme() {
cat > "$1/README.txt" <<TXT_EOF
restish ACL build $VERSION
=====================

安装（自动识别 OS/架构）:
  tar xzf restish-$VERSION-$2.tar.gz
  cd $2
  ./install.sh                       # 默认 /usr/local/bin，失败回退 ~/.local/bin
  # 自定义目录: INSTALL_DIR=~/bin ./install.sh

包含二进制:
$(ls "$BUILD" | grep -- "-$2-" | sed 's/^/  - /')

快速配置:
  mkdir -p ~/.config/restish
  cp restish.json.example ~/.config/restish/restish.json
  chmod 600 ~/.config/restish/restish.json     # 必须 600，否则 restish 拒绝加载
  编辑 acl.request.url / acl.policy.url / apis
  export UCID=<用户ID>
  restish api sync <api名> --yes
  restish api list

注意: 二进制按 OS/架构区分，mac 的不能跑在 linux，反之亦然。
TXT_EOF
}

# ---------------- 组装 + 打包 ----------------
OS_LIST=$(printf '%s\n' $PLATFORMS | cut -d/ -f1 | awk '!seen[$0]++')
for os in $OS_LIST; do
  stage="$STAGE/$os"
  mkdir -p "$stage/specs"
  shopt -s nullglob
  bins=("$BUILD"/restish-"$os"-*)
  shopt -u nullglob
  if [ ${#bins[@]} -eq 0 ]; then echo "WARN: no $os binary, skip"; continue; fi
  cp "${bins[@]}" "$stage/"
  write_install_sh "$stage"
  write_example "$stage"
  write_spec "$stage"
  write_readme "$stage" "$os"
  echo "==> package $os: $(basename "$stage")"
  tar czf "$OUTDIR/restish-$VERSION-$os.tar.gz" -C "$STAGE" "$os"
done

# ---------------- 清理中间产物 ----------------
rm -rf "$BUILD" "$STAGE"

# ---------------- 产物 ----------------
echo ""
echo "==> 产物:"
ls -lh "$OUTDIR"/*.tar.gz

# ---------------- 可选：安装验证（仅本机平台） ----------------
if [ "$SKIP_VERIFY" != "1" ]; then
  host_os=$(uname -s | tr '[:upper:]' '[:lower:]')
  pkg="$OUTDIR/restish-$VERSION-$host_os.tar.gz"
  if [ -f "$pkg" ]; then
    echo ""
    echo "==> 本机安装验证 ($host_os)"
    tmp=$(mktemp -d)
    tar xzf "$pkg" -C "$tmp"
    ( cd "$tmp" && INSTALL_DIR="$tmp/bin" "./$host_os/install.sh" )
    "$tmp/bin/restish" --version
    rm -rf "$tmp"
    echo "==> 验证通过"
  fi
fi

echo ""
echo "==> 完成: $OUTDIR"
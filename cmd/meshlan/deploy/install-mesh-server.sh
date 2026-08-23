#!/usr/bin/env bash
# MeshLAN 主服务器一键部署脚本。
#
# 负责安装 Nebula、安装 MeshLAN 二进制、初始化控制面、写入 systemd 单元、
# 放行防火墙端口，并在启动后校验控制面与 Nebula overlay 是否都真正就绪。
#
# 用法: sudo bash install-mesh-server.sh [选项]
set -euo pipefail

endpoint=""
subnet="10.77.0.0/24"
nebula_port="4242"
pairing_port="8443"
state_dir="/etc/meshlan-nebula"
binary=""
source_dir=""
nebula_bin=""
nebula_cert_bin=""
nebula_version="1.11.0"
service_name="meshlan-nebula"
skip_firewall="0"
skip_service="0"
dry_run="0"

script_path="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<'USAGE'
用法: sudo bash install-mesh-server.sh [选项]

  --endpoint <host[:port]>  公网 IP 或域名；省略时自动探测公网 IP
  --subnet <cidr>           Nebula 虚拟网段，默认 10.77.0.0/24
  --nebula-port <port>      Nebula UDP 端口，默认 4242
  --pairing-port <port>     配对/管理 HTTPS 端口，默认 8443
  --state-dir <dir>         状态目录，默认 /etc/meshlan-nebula
  --binary <path>           使用现成的 MeshLAN 二进制，跳过编译
  --source <dir>            源码目录，默认自动定位本脚本所属仓库
  --nebula <path>           指定 nebula 可执行文件
  --nebula-cert <path>      指定 nebula-cert 可执行文件
  --nebula-version <ver>    需要自动下载时的 Nebula 版本，默认 1.11.0
  --service-name <name>     systemd 服务名，默认 meshlan-nebula
  --skip-firewall           不自动放行防火墙端口
  --skip-service            只完成初始化，不安装/启动 systemd 服务
  --dry-run                 只检查环境并打印将要执行的操作
  -h, --help                显示本帮助
USAGE
}

log()  { printf '\033[1;36m[%s]\033[0m %s\n' "$1" "$2"; }
info() { printf '       %s\n' "$1"; }
warn() { printf '\033[1;33m[警告]\033[0m %s\n' "$1" >&2; }
die()  { printf '\033[1;31m[错误]\033[0m %s\n' "$1" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --endpoint) endpoint="$2"; shift 2 ;;
    --subnet) subnet="$2"; shift 2 ;;
    --nebula-port) nebula_port="$2"; shift 2 ;;
    --pairing-port) pairing_port="$2"; shift 2 ;;
    --state-dir) state_dir="$2"; shift 2 ;;
    --binary) binary="$2"; shift 2 ;;
    --source) source_dir="$2"; shift 2 ;;
    --nebula) nebula_bin="$2"; shift 2 ;;
    --nebula-cert) nebula_cert_bin="$2"; shift 2 ;;
    --nebula-version) nebula_version="$2"; shift 2 ;;
    --service-name) service_name="$2"; shift 2 ;;
    --skip-firewall) skip_firewall="1"; shift ;;
    --skip-service) skip_service="1"; shift ;;
    --dry-run) dry_run="1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage >&2; exit 2 ;;
  esac
done

state_path="$state_dir/server-state.json"
install_prefix="/usr/local/bin"
unit_path="/etc/systemd/system/$service_name.service"
pid_path="/run/$service_name.pid"
log_path="/var/log/$service_name.log"

# ---------------------------------------------------------------- 环境检查
log "1/8" "检查运行环境"

[[ "$(uname -s)" == "Linux" ]] || die "只支持 Linux 主机"
if [[ ${EUID} -ne 0 ]]; then
  die "请使用 sudo 运行此脚本"
fi

case "$(uname -m)" in
  x86_64|amd64) host_arch="amd64" ;;
  aarch64|arm64) host_arch="arm64" ;;
  *) die "仅支持 Linux AMD64 和 ARM64，当前架构 $(uname -m)" ;;
esac

for tool in curl tar sha256sum install; do
  command -v "$tool" >/dev/null 2>&1 || die "缺少必需命令: $tool"
done

for port in "$nebula_port" "$pairing_port"; do
  [[ "$port" =~ ^[0-9]+$ ]] && (( port >= 1 && port <= 65535 )) || die "端口无效: $port"
done
[[ "$nebula_port" != "$pairing_port" ]] || die "Nebula 端口与配对端口不能相同（server init 的默认值都是 8080，必须分开指定）"
[[ "$subnet" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]] || die "subnet 必须是 IPv4 CIDR，例如 10.77.0.0/24"

info "架构: linux/$host_arch"

# Nebula 会按主机 IPv6 支持情况绑定 "::" 或 "0.0.0.0"，这里只做提示。
if [[ -e /proc/net/if_inet6 ]]; then
  info "IPv6: 可用（Nebula 将双栈监听 ::）"
else
  warn "本机内核未启用 IPv6，Nebula 将仅监听 0.0.0.0；客户端只能通过 IPv4 连接本服务器。"
fi

if [[ -e /dev/net/tun ]]; then
  info "TUN 设备: /dev/net/tun 可用"
else
  warn "未找到 /dev/net/tun，Nebula 可能无法创建虚拟网卡（LXC/容器需宿主机放行）。"
fi

init_system="$(cat /proc/1/comm 2>/dev/null || echo unknown)"
use_systemd="0"
if [[ "$skip_service" == "0" ]]; then
  if [[ "$init_system" == "systemd" ]] && command -v systemctl >/dev/null 2>&1; then
    use_systemd="1"
    info "init 系统: systemd"
  else
    warn "当前 init 系统为 '$init_system'，不是 systemd；将回退为前台托管进程启动（无开机自启和自动重启）。"
  fi
fi

# ---------------------------------------------------------------- 公网端点
log "2/8" "确定公网端点"

if [[ -z "$endpoint" ]]; then
  for probe in "https://api.ipify.org" "https://ifconfig.me/ip" "https://icanhazip.com"; do
    detected="$(curl -fsS --max-time 8 "$probe" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "$detected" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      endpoint="$detected"
      info "自动探测到公网 IP: $endpoint"
      break
    fi
  done
fi
[[ -n "$endpoint" ]] || die "无法自动探测公网 IP，请用 --endpoint <公网IP或域名> 指定"

# 归一化为 host:nebula_port，IPv6 字面量补方括号。
endpoint_host="$endpoint"
if [[ "$endpoint" == \[*\]:* ]]; then
  endpoint_host="${endpoint%]:*}]"
elif [[ "$endpoint" == \[*\] ]]; then
  endpoint_host="$endpoint"
elif [[ "$endpoint" == *:*:* ]]; then
  endpoint_host="[$endpoint]"
elif [[ "$endpoint" == *:* ]]; then
  endpoint_host="${endpoint%:*}"
fi
public_endpoint="$endpoint_host:$nebula_port"
admin_host="${endpoint_host#[}"
admin_host="${admin_host%]}"
info "Lighthouse 公网端点: $public_endpoint"

# ---------------------------------------------------------------- Nebula
log "3/8" "准备 Nebula $nebula_version"

[[ -n "$nebula_bin" ]] || nebula_bin="$(command -v nebula || true)"
[[ -n "$nebula_cert_bin" ]] || nebula_cert_bin="$(command -v nebula-cert || true)"

temporary_root="$(mktemp -d)"
trap 'rm -rf -- "$temporary_root"' EXIT

if [[ -x "$nebula_bin" && -x "$nebula_cert_bin" ]]; then
  info "复用已安装的 Nebula: $nebula_bin"
elif [[ "$dry_run" == "1" ]]; then
  info "[dry-run] 将从 GitHub 下载 nebula-linux-$host_arch.tar.gz 并校验 SHA-256"
  nebula_bin="$install_prefix/nebula"
  nebula_cert_bin="$install_prefix/nebula-cert"
else
  archive="nebula-linux-$host_arch.tar.gz"
  base="https://github.com/slackhq/nebula/releases/download/v$nebula_version"
  info "下载 $base/$archive"
  curl -fsSL --retry 3 --retry-delay 2 -o "$temporary_root/$archive" "$base/$archive" \
    || die "下载 Nebula 失败，请检查到 github.com 的网络连通性"
  curl -fsSL --retry 3 --retry-delay 2 -o "$temporary_root/SHASUM256.txt" "$base/SHASUM256.txt" \
    || die "下载 Nebula 校验文件失败"
  ( cd "$temporary_root" && grep "  $archive\$" SHASUM256.txt | sha256sum -c - >/dev/null ) \
    || die "Nebula 压缩包 SHA-256 校验失败"
  tar -xzf "$temporary_root/$archive" -C "$temporary_root"
  install -m 0755 "$temporary_root/nebula" "$install_prefix/nebula"
  install -m 0755 "$temporary_root/nebula-cert" "$install_prefix/nebula-cert"
  nebula_bin="$install_prefix/nebula"
  nebula_cert_bin="$install_prefix/nebula-cert"
  info "已安装到 $nebula_bin 和 $nebula_cert_bin（SHA-256 已校验）"
fi

# ---------------------------------------------------------------- MeshLAN 二进制
log "4/8" "准备 MeshLAN 二进制"

target_binary="$install_prefix/meshlan-nebula"

if [[ -n "$binary" ]]; then
  [[ -f "$binary" ]] || die "找不到指定的二进制: $binary"
  info "使用现成二进制: $binary"
else
  if [[ -z "$source_dir" ]]; then
    candidate="$(cd "$script_path/../../.." && pwd)"
    if [[ -f "$candidate/go.mod" && -d "$candidate/cmd/meshlan" ]]; then
      source_dir="$candidate"
    fi
  fi
  [[ -n "$source_dir" ]] || die "未指定 --binary，且未能定位源码目录，请使用 --source <仓库根目录>"
  [[ -f "$source_dir/go.mod" && -d "$source_dir/cmd/meshlan" ]] || die "源码目录无效: $source_dir"
  command -v go >/dev/null 2>&1 || die "未安装 Go，无法从源码编译；请改用 --binary 指定预编译二进制"

  version="1.0.0"
  [[ -f "$source_dir/VERSION" ]] && version="$(tr -d '[:space:]' < "$source_dir/VERSION")"
  binary="$temporary_root/meshlan-nebula"
  info "从源码编译: $source_dir (版本 $version, go $(go env GOVERSION))"
  if [[ "$dry_run" == "1" ]]; then
    info "[dry-run] 将执行 go build -o $binary ./cmd/meshlan"
  else
    ( cd "$source_dir" && CGO_ENABLED=0 GOOS=linux GOARCH="$host_arch" \
        go build -trimpath -ldflags "-s -w -X main.clientVersion=meshlan-nebula/$version" \
        -o "$binary" ./cmd/meshlan ) || die "编译失败"
    info "编译完成: $(du -h "$binary" | cut -f1)"
  fi
fi

if [[ "$dry_run" == "0" ]]; then
  install -d -m 0700 "$state_dir"
  install -m 0755 "$binary" "$target_binary"
  info "已安装到 $target_binary"
fi

# ---------------------------------------------------------------- 初始化
log "5/8" "初始化控制面"

init_output=""
already_initialized="0"
if [[ -f "$state_path" ]]; then
  already_initialized="1"
  warn "$state_path 已存在，跳过初始化（保留现有 CA、证书和设备）。"
  info "如需新配对码: $target_binary server pairing -state $state_path -label <名称>"
elif [[ "$dry_run" == "1" ]]; then
  info "[dry-run] 将执行 server init -endpoint $public_endpoint -subnet $subnet -nebula-port $nebula_port -pairing-port $pairing_port"
else
  init_output="$("$target_binary" server init \
    -state "$state_path" \
    -endpoint "$public_endpoint" \
    -subnet "$subnet" \
    -nebula-port "$nebula_port" \
    -pairing-port "$pairing_port" \
    -nebula "$nebula_bin" \
    -nebula-cert "$nebula_cert_bin" 2>&1)" || die "初始化失败:\n$init_output"
  info "控制面初始化完成（CA、Lighthouse 证书、配对码、管理令牌已生成）"
fi

# ---------------------------------------------------------------- systemd
log "6/8" "配置服务"

if [[ "$skip_service" == "1" ]]; then
  info "已指定 --skip-service，跳过服务安装"
elif [[ "$dry_run" == "1" ]]; then
  info "[dry-run] 将写入 $unit_path 并启动 $service_name"
elif [[ "$use_systemd" == "1" ]]; then
  cat >"$unit_path" <<EOF
[Unit]
Description=MeshLAN Main Server (Lighthouse + Relay + Enrollment)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=$target_binary server serve -state $state_path -bind 0.0.0.0 -nebula $nebula_bin
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=$state_dir

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$unit_path"
  systemctl daemon-reload
  systemctl enable "$service_name.service" >/dev/null 2>&1 || true
  systemctl restart "$service_name.service"
  info "systemd 服务已启动: $service_name.service"
else
  # 无 systemd 回退：直接托管进程，便于容器/WSL 环境验证部署结果。
  #
  # 注意必须先结束 Nebula 子进程再结束父进程：父进程收到 SIGTERM 会直接退出，
  # 不会执行 defer 里的 Nebula 清理，残留的 Nebula 会一直占住 TUN 设备和 UDP
  # 端口，导致下次启动报 "device or resource busy"。systemd 模式由 cgroup 统一
  # 回收，没有这个问题。
  if [[ -f "$pid_path" ]]; then
    old_pid="$(cat "$pid_path" 2>/dev/null || true)"
    if [[ -n "$old_pid" ]] && kill -0 "$old_pid" 2>/dev/null; then
      info "停止旧实例 (PID $old_pid)"
      pkill -TERM -P "$old_pid" 2>/dev/null || true
      kill -TERM "$old_pid" 2>/dev/null || true
      for _ in $(seq 1 10); do
        kill -0 "$old_pid" 2>/dev/null || break
        sleep 1
      done
      kill -KILL "$old_pid" 2>/dev/null || true
    fi
    rm -f "$pid_path"
  fi
  # 兜底清掉此前崩溃残留、仍持有本配置 TUN 设备的孤儿 Nebula 进程。
  # 用 pgrep -x 精确匹配进程名再核对 cmdline，不能用 pkill -f：后者会误杀任何
  # 命令行里恰好出现该配置路径的无关进程（例如管理员自己的 grep 或编辑器）。
  while read -r candidate; do
    [[ -n "$candidate" ]] || continue
    if tr '\0' ' ' <"/proc/$candidate/cmdline" 2>/dev/null \
      | grep -qF -- "-config $state_dir/lighthouse.yml"; then
      info "清理残留 Nebula 进程 (PID $candidate)"
      kill -TERM "$candidate" 2>/dev/null || true
    fi
  done < <(pgrep -x nebula 2>/dev/null || true)
  sleep 1
  : >"$log_path"
  nohup "$target_binary" server serve -state "$state_path" -bind 0.0.0.0 -nebula "$nebula_bin" \
    >>"$log_path" 2>&1 &
  echo $! >"$pid_path"
  info "已以托管进程启动，PID $(cat "$pid_path")，日志: $log_path"
fi

# ---------------------------------------------------------------- 防火墙
log "7/8" "放行防火墙端口"

if [[ "$skip_firewall" == "1" ]]; then
  info "已指定 --skip-firewall，跳过"
elif [[ "$dry_run" == "1" ]]; then
  info "[dry-run] 将放行 $nebula_port/udp 与 $pairing_port/tcp"
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "^Status: active"; then
  ufw allow "$nebula_port/udp" >/dev/null && ufw allow "$pairing_port/tcp" >/dev/null
  info "ufw 已放行 $nebula_port/udp 与 $pairing_port/tcp"
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port="$nebula_port/udp" >/dev/null
  firewall-cmd --permanent --add-port="$pairing_port/tcp" >/dev/null
  firewall-cmd --reload >/dev/null
  info "firewalld 已放行 $nebula_port/udp 与 $pairing_port/tcp"
else
  info "未检测到活跃的 ufw/firewalld；请自行确认放行 $nebula_port/udp 与 $pairing_port/tcp"
  info "云服务器还需要在控制台安全组中放行这两个端口。"
fi

# ---------------------------------------------------------------- 健康检查
log "8/8" "校验部署结果"

if [[ "$dry_run" == "1" ]]; then
  echo
  info "dry-run 完成，未对系统做任何修改。"
  exit 0
fi

if [[ "$skip_service" == "1" ]]; then
  echo
  info "已跳过服务安装，未做运行时校验。"
  info "手动启动: $target_binary server serve -state $state_path -bind 0.0.0.0 -nebula $nebula_bin"
  exit 0
fi

control_ok="0"
for _ in $(seq 1 30); do
  sleep 1
  code="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 3 \
    "https://127.0.0.1:$pairing_port/admin" 2>/dev/null || true)"
  if [[ "$code" == "200" ]]; then
    control_ok="1"
    break
  fi
done

if [[ "$control_ok" == "1" ]]; then
  info "控制面: 就绪（https://127.0.0.1:$pairing_port/admin 返回 200）"
else
  warn "控制面未在 30 秒内就绪。"
fi

# server serve 在 Nebula 子进程退出后仍会继续提供 HTTP 服务，因此必须单独确认
# overlay 是否真的活着，否则会把"控制面 200"误判成部署成功。
main_pid=""
if [[ "$use_systemd" == "1" ]]; then
  main_pid="$(systemctl show -p MainPID --value "$service_name.service" 2>/dev/null || true)"
elif [[ -f "$pid_path" ]]; then
  main_pid="$(cat "$pid_path")"
fi

nebula_ok="0"
if [[ -n "$main_pid" && "$main_pid" != "0" ]] && kill -0 "$main_pid" 2>/dev/null; then
  if pgrep -P "$main_pid" >/dev/null 2>&1; then
    nebula_ok="1"
  fi
fi

if [[ "$nebula_ok" == "1" ]]; then
  info "Nebula overlay: 运行中（$service_name 主进程 $main_pid 的子进程存活）"
else
  warn "Nebula 子进程未存活，虚拟局域网无法工作（控制面可能仍返回 200）。"
  if [[ "$use_systemd" == "1" ]]; then
    warn "排查: journalctl -u $service_name -n 50 --no-pager"
  else
    warn "排查: tail -n 50 $log_path"
  fi
fi

# ---------------------------------------------------------------- 结果
echo
if [[ "$control_ok" == "1" && "$nebula_ok" == "1" ]]; then
  printf '\033[1;32m✅ MeshLAN 主服务器部署成功\033[0m\n'
else
  printf '\033[1;31m❌ 部署未完全就绪，请按上面的提示排查\033[0m\n'
fi
echo
info "管理台:     https://$admin_host:$pairing_port/admin"
info "状态文件:   $state_path"
info "Nebula 端口: $nebula_port/udp     配对/管理端口: $pairing_port/tcp"
if [[ "$use_systemd" == "1" ]]; then
  info "服务管理:   systemctl {status,restart,stop} $service_name"
fi

if [[ -n "$init_output" ]]; then
  echo
  printf '\033[1;33m====== 以下密钥只显示这一次，请立刻存入密码管理器 ======\033[0m\n'
  echo "$init_output"
  printf '\033[1;33m=========================================================\033[0m\n'
  echo
  info "备份提醒: $state_path 与同目录的 *.master.key 必须一起离线备份，缺一不可解密。"
elif [[ "$already_initialized" == "1" ]]; then
  echo
  info "复用已有控制面，未生成新的配对码或管理令牌。"
fi

echo
info "下一步："
info "  1. 浏览器打开管理台（自签证书，会有安全警告，属正常）"
info "  2. 发放设备配对码: $target_binary server pairing -state $state_path -label <设备名>"
info "  3. Windows 客户端填写「设备名 + 本服务器地址 + MLN1... 配对码」"
echo
warn "不要在配对端口前面放 TLS 终止型反向代理：客户端固定校验服务端自签证书指纹，"
warn "Nginx/Caddy 常规反代会替换证书并导致配对与心跳全部失败；如需反代请使用 TCP 透传。"

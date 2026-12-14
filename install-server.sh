#!/usr/bin/env bash
# Veil 服务端一键部署与运维脚本 (Ubuntu / Debian / Rocky / Alma / CentOS)
# 支持四种运行方式：
#   1. 海外 VPS 在线一行安装：bash -c "$(curl -sSL https://raw.githubusercontent.com/MuY-DG/veil-server-releases/main/install-server.sh)"
#   2. 国内 VPS 加速一行安装：bash -c "$(curl -fsSL https://edgeone.gh-proxy.org/https://raw.githubusercontent.com/MuY-DG/veil-server-releases/main/install-server.sh)" -- --cn
#   3. 本地推送安装：        sudo bash install-server.sh --binary ./veil-server-linux-amd64
#   4. 纯离线安装：          sudo bash install-server.sh --offline（使用离线整包内的 veil-server 与 caddy，全程零外网依赖）
#
# 功能：
#   - 中文交互问答：域名模式（Caddy 自动 Let's Encrypt HTTPS）、免域名测试模式（自签名 + SHA-256 指纹固定）、自定义证书模式
#   - 支持自定义对外 HTTPS 端口（--port 或交互输入，默认 443），自动检测端口冲突并校验启动健康状态
#   - 自动开启 Linux BBR + fq 拥塞控制加速，并为 veil 服务组按需配置 ICMP 回显权限（ping_group_range）
#   - 自动安装配置 Caddy + 静态伪装站（防主动探测，非法访问返回 404）
#   - 自动生成高强度 32 字节 PSK 与随机隐藏 WSS 路径
#   - 自动注册 systemd 守护进程并配置防火墙仅开放 SSH / 80 / 443
#   - 终端输出 veil:// 加密导入链接、二维码，并安装 veil-ctl 快捷管理命令

set -euo pipefail

VEIL_RELEASE_REPO="${VEIL_RELEASE_REPO:-MuY-DG/veil-server-releases}"
VEIL_RELEASE_VERSION="${VEIL_RELEASE_VERSION:-latest}"
VEIL_GH_PROXY="${VEIL_GH_PROXY:-}"
VEIL_CN_MODE="${VEIL_CN_MODE:-false}"
CADDY_FALLBACK_VERSION="${CADDY_FALLBACK_VERSION:-2.11.9}"
DEFAULT_GH_PROXIES=(
  "https://edgeone.gh-proxy.org/"
  "https://gh-proxy.org/"
  "https://gh-proxy.com/"
  "https://ghfast.top/"
  "https://githubproxy.cc/"
)

VEIL_BIN="/usr/local/bin/veil-server"
VEIL_CTL="/usr/local/bin/veil-ctl"
VEIL_ETC="/etc/veil"
VEIL_CFG="${VEIL_ETC}/server.json"
VEIL_DECOY_DIR="/var/www/veil-decoy"
VEIL_PING_SYSCTL="/etc/sysctl.d/99-veil-ping.conf"
VEIL_LISTEN="127.0.0.1:8443"
CADDYFILE="/etc/caddy/Caddyfile"

SCRIPT_PATH="${BASH_SOURCE[0]:-}"
if [[ -n "${SCRIPT_PATH}" && -f "${SCRIPT_PATH}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${SCRIPT_PATH}")" && pwd)"
  REPO_ROOT="$(cd "${SCRIPT_DIR}/.." 2>/dev/null && pwd || true)"
else
  SCRIPT_DIR="$(pwd)"
  REPO_ROOT=""
fi

# 终端颜色
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

info()  { echo -e "${CYAN}[INFO]${NC} $*"; }
ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()   { echo -e "${RED}[ERROR]${NC} $*" >&2; }
die()   { err "$*"; exit 1; }

prompt_read() {
  local var_name="$1"
  local prompt_text="$2"
  local val=""
  if [[ -t 0 ]]; then
    read -r -p "${prompt_text}" val
  elif [[ -r /dev/tty ]]; then
    read -r -p "${prompt_text}" val </dev/tty
  fi
  printf -v "${var_name}" '%s' "${val}"
}

require_root() {
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    die "请使用 root 权限运行此脚本（例如：sudo bash install-server.sh）"
  fi
}

has_systemd() {
  command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]
}

is_valid_port() {
  local p="${1:-}"
  [[ "${p}" =~ ^[0-9]+$ ]] && (( p >= 1 && p <= 65535 ))
}

# 列出正在监听指定 TCP 端口的进程（格式: "<进程名> <PID>"）
list_tcp_port_holders() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tlnp 2>/dev/null | awk -v p="${port}" '
      NR > 1 && $4 ~ (":" p "$") {
        line = $0
        found = 0
        while (match(line, /\("[^"]+",pid=[0-9]+/)) {
          seg = substr(line, RSTART, RLENGTH)
          sub(/^\("/, "", seg)
          split(seg, parts, "\",pid=")
          print parts[1] " " parts[2]
          line = substr(line, RSTART + RLENGTH)
          found = 1
        }
        if (!found) print "unknown -"
      }
    ' | sort -u
  elif command -v netstat >/dev/null 2>&1; then
    netstat -tlnp 2>/dev/null | awk -v p="${port}" '
      $1 ~ /^tcp/ && $4 ~ (":" p "$") {
        pidprog = $7
        if (pidprog == "" || pidprog == "-") {
          print "unknown -"
        } else {
          split(pidprog, parts, "/")
          print (parts[2] != "" ? parts[2] : "unknown") " " parts[1]
        }
      }
    ' | sort -u
  elif command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"${port}" -sTCP:LISTEN 2>/dev/null | awk 'NR > 1 {print $1 " " $2}' | sort -u
  fi
}

# 若存在非 $2（可选允许进程名）的进程占用 TCP 端口 $1，输出占用者摘要并返回 0；否则返回 1
port_conflict_summary() {
  local port="$1"
  local allowed_proc="${2:-}"
  local holders=()
  local proc pid
  while read -r proc pid; do
    [[ -n "${proc}" ]] || continue
    if [[ -n "${allowed_proc}" && "${proc}" == "${allowed_proc}" ]]; then
      continue
    fi
    if [[ -n "${pid}" && "${pid}" != "-" ]]; then
      holders+=("${proc} (pid=${pid})")
    else
      holders+=("${proc}")
    fi
  done < <(list_tcp_port_holders "${port}")

  if [[ ${#holders[@]} -gt 0 ]]; then
    local out="${holders[0]}"
    local i
    for (( i = 1; i < ${#holders[@]}; i++ )); do
      out="${out}, ${holders[${i}]}"
    done
    echo "${out}"
    return 0
  fi
  return 1
}

# 校验预期进程 $2 是否正在监听 TCP 端口 $1（若系统缺少 ss/netstat/lsof 则跳过返回 0）
port_listening_by_proc() {
  local port="$1"
  local expected_proc="$2"
  if ! command -v ss >/dev/null 2>&1 && ! command -v netstat >/dev/null 2>&1 && ! command -v lsof >/dev/null 2>&1; then
    return 0
  fi
  local proc pid
  while read -r proc pid; do
    [[ -n "${proc}" ]] || continue
    if [[ "${proc}" == "${expected_proc}" || "${proc}" == "unknown" ]]; then
      return 0
    fi
  done < <(list_tcp_port_holders "${port}")
  return 1
}

suggest_free_port() {
  local p
  for p in 8443 2053 2083 2096 9443 10443; do
    if ! port_conflict_summary "${p}" "caddy" >/dev/null; then
      echo "${p}"
      return 0
    fi
  done
  echo "8443"
}

select_internal_veil_listen() {
  local public_port="$1"
  local p
  for p in 8443 18443 28443 38443 48443; do
    if [[ "${p}" == "${public_port}" ]]; then
      continue
    fi
    if ! port_conflict_summary "${p}" "veil-server" >/dev/null; then
      VEIL_LISTEN="127.0.0.1:${p}"
      return 0
    fi
  done
  VEIL_LISTEN="127.0.0.1:18443"
}

detect_os() {
  if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release
    OS_ID="${ID:-unknown}"
    OS_LIKE="${ID_LIKE:-}"
  else
    die "无法识别当前 Linux 发行版（缺少 /etc/os-release）"
  fi

  ARCH="$(uname -m)"
  case "${ARCH}" in
    x86_64|amd64)  GO_ARCH="amd64" ;;
    aarch64|arm64) GO_ARCH="arm64" ;;
    *) die "暂不支持的 CPU 架构: ${ARCH}" ;;
  esac
}

detect_public_ip() {
  local offline="${1:-false}"
  local cn_mode="${2:-false}"
  local ip=""
  local urls=()
  if [[ "${cn_mode}" == "true" ]]; then
    urls=("https://api-ipv4.ip.sb/ip" "https://4.ipw.cn" "https://api.ipify.org" "https://ifconfig.me/ip")
  else
    urls=("https://api.ipify.org" "https://ifconfig.me/ip" "https://ipv4.icanhazip.com" "https://api-ipv4.ip.sb/ip")
  fi
  if [[ "${offline}" != "true" ]] && command -v curl >/dev/null 2>&1; then
    for url in "${urls[@]}"; do
      ip="$(curl -4fsS --connect-timeout 3 --max-time 4 "${url}" 2>/dev/null | tr -d '[:space:]' || true)"
      if [[ "${ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "${ip}"
        return 0
      fi
    done
  fi
  hostname -I 2>/dev/null | awk '{print $1}' || echo "127.0.0.1"
}

normalize_gh_proxy() {
  local p="${1:-}"
  p="${p#"${p%%[![:space:]]*}"}"
  p="${p%"${p##*[![:space:]]}"}"
  if [[ -z "${p}" || "${p}" == "none" || "${p}" == "off" ]]; then
    echo ""
    return 0
  fi
  [[ "${p}" == */ ]] || p="${p}/"
  echo "${p}"
}

is_github_direct_url() {
  [[ "${1:-}" =~ ^https://(github\.com|raw\.githubusercontent\.com|api\.github\.com)/ ]]
}

is_elf_binary() {
  local file="${1:-}"
  [[ -s "${file}" ]] || return 1
  local magic
  magic="$(head -c 4 "${file}" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d '[:space:]' || true)"
  [[ "${magic}" == "7f454c46" ]]
}

github_download_prefixes() {
  local raw_proxy="${1:-}"
  local cn_mode="${2:-false}"
  local allow_proxy="${3:-true}"
  local norm_proxy
  norm_proxy="$(normalize_gh_proxy "${raw_proxy}")"

  if [[ "${raw_proxy}" == "none" || "${raw_proxy}" == "off" || "${allow_proxy}" != "true" ]]; then
    echo "DIRECT"
    return 0
  fi

  local m
  if [[ -n "${norm_proxy}" ]]; then
    echo "${norm_proxy}"
    for m in "${DEFAULT_GH_PROXIES[@]}"; do
      [[ "${m}" == "${norm_proxy}" ]] || echo "${m}"
    done
    echo "DIRECT"
  elif [[ "${cn_mode}" == "true" ]]; then
    for m in "${DEFAULT_GH_PROXIES[@]}"; do
      echo "${m}"
    done
    echo "DIRECT"
  else
    echo "DIRECT"
    for m in "${DEFAULT_GH_PROXIES[@]}"; do
      echo "${m}"
    done
  fi
}

apply_github_prefix() {
  local prefix="$1"
  local url="$2"
  if [[ "${prefix}" == "DIRECT" || -z "${prefix}" ]]; then
    echo "${url}"
  else
    echo "${prefix}${url}"
  fi
}

curl_download_file() {
  local url="$1"
  local out_file="$2"
  local mode="${3:-binary}"
  local use_token="${4:-false}"
  local curl_opts=(-fsSL)

  if [[ "${mode}" == "meta" ]]; then
    curl_opts+=(--connect-timeout 8 --max-time 20)
  else
    curl_opts+=(--connect-timeout 10 --speed-time 15 --speed-limit 4096 --max-time 240)
  fi

  if [[ "${use_token}" == "true" && -n "${GITHUB_TOKEN:-}" ]] && is_github_direct_url "${url}"; then
    curl "${curl_opts[@]}" -H "Authorization: Bearer ${GITHUB_TOKEN}" "${url}" -o "${out_file}"
  else
    curl "${curl_opts[@]}" "${url}" -o "${out_file}"
  fi
}

enable_bbr() {
  info "正在配置 Linux BBR + fq 网络加速..."
  mkdir -p /etc/sysctl.d
  cat > /etc/sysctl.d/99-veil-bbr.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_fastopen = 3
EOF
  if command -v sysctl >/dev/null 2>&1 && sysctl --system >/dev/null 2>&1; then
    local cc
    cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo unknown)"
    ok "网络加速已生效 (tcp_congestion_control=${cc})"
  else
    warn "当前容器/内核环境限制了 sysctl 写入，跳过 BBR 应用"
  fi
}

install_packages() {
  local offline="${1:-false}"
  if [[ "${offline}" == "true" ]]; then
    info "纯离线模式：跳过 apt/dnf 联网依赖安装"
    return 0
  fi

  info "正在安装基础依赖 (curl, ca-certificates, tar)..."
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq curl ca-certificates gnupg debian-keyring debian-archive-keyring apt-transport-https tar
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q curl ca-certificates tar
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q curl ca-certificates tar
  else
    warn "未检测到 apt/dnf/yum，请确保系统已安装 curl 与 Caddy"
  fi
}

install_caddy_systemd_unit() {
  if ! id -u caddy >/dev/null 2>&1; then
    groupadd --system caddy 2>/dev/null || true
    useradd --system --gid caddy --create-home --home-dir /var/lib/caddy --shell /usr/sbin/nologin --comment "Caddy web server" caddy 2>/dev/null || true
  fi
  mkdir -p /etc/caddy /var/lib/caddy
  chown -R caddy:caddy /var/lib/caddy 2>/dev/null || true

  if [[ ! -f /etc/systemd/system/caddy.service && ! -f /lib/systemd/system/caddy.service && ! -f /usr/lib/systemd/system/caddy.service ]]; then
    cat > /etc/systemd/system/caddy.service <<'EOF'
[Unit]
Description=Caddy
Documentation=https://caddyserver.com/docs/
After=network.target network-online.target
Requires=network-online.target

[Service]
Type=notify
User=caddy
Group=caddy
ExecStart=/usr/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=/usr/bin/caddy reload --config /etc/caddy/Caddyfile --force
TimeoutStopSec=5s
LimitNOFILE=1048576
PrivateTmp=true
ProtectSystem=full
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
    if has_systemd; then
      systemctl daemon-reload
    fi
  fi
}

install_caddy_via_pkgmgr() {
  if command -v apt-get >/dev/null 2>&1; then
    local keyring="/usr/share/keyrings/caddy-stable-archive-keyring.gpg"
    local repo_list="/etc/apt/sources.list.d/caddy-stable.list"
    local key_tmp list_tmp
    key_tmp="$(mktemp)"
    list_tmp="$(mktemp)"
    if curl -1fsSL --connect-timeout 10 --max-time 30 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' -o "${key_tmp}" \
      && gpg --batch --yes --dearmor -o "${keyring}" "${key_tmp}" \
      && chmod 0644 "${keyring}" \
      && curl -1fsSL --connect-timeout 10 --max-time 30 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' -o "${list_tmp}" \
      && install -m 0644 "${list_tmp}" "${repo_list}" \
      && apt-get -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 -o Acquire::Retries=1 update -qq \
      && apt-get -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 -o Acquire::Retries=1 install -y -qq caddy; then
      rm -f "${key_tmp}" "${list_tmp}"
      return 0
    fi
    rm -f "${key_tmp}" "${list_tmp}" "${repo_list}"
    return 1
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q 'dnf-command(copr)' || true
    dnf copr enable -y @caddy/caddy || true
    dnf install -y -q caddy && return 0
    return 1
  fi
  return 1
}

install_caddy_from_github() {
  local gh_proxy="${1:-}"
  local cn_mode="${2:-false}"
  local ver="${CADDY_FALLBACK_VERSION}"
  local tar_name="caddy_${ver}_linux_${GO_ARCH}.tar.gz"
  local tar_url="https://github.com/caddyserver/caddy/releases/download/v${ver}/${tar_name}"
  local sums_url="https://github.com/caddyserver/caddy/releases/download/v${ver}/caddy_${ver}_checksums.txt"
  local tmp_dir
  tmp_dir="$(mktemp -d)"

  local prefix eff_url eff_sums sums_tmp expected_hash actual_hash
  while IFS= read -r prefix; do
    [[ -n "${prefix}" ]] || continue
    eff_url="$(apply_github_prefix "${prefix}" "${tar_url}")"
    if [[ "${prefix}" == "DIRECT" ]]; then
      info "正在从 GitHub Release 直连下载官方静态 Caddy v${ver} (${GO_ARCH})..."
    else
      info "正在通过加速镜像 (${prefix}) 下载官方静态 Caddy v${ver} (${GO_ARCH})..."
    fi

    rm -f "${tmp_dir}/${tar_name}" "${tmp_dir}/caddy"
    if ! curl_download_file "${eff_url}" "${tmp_dir}/${tar_name}" "binary" "false"; then
      warn "下载 Caddy 失败 (${eff_url})，尝试下一个源..."
      continue
    fi

    if command -v sha512sum >/dev/null 2>&1; then
      sums_tmp="${tmp_dir}/checksums.txt"
      eff_sums="$(apply_github_prefix "${prefix}" "${sums_url}")"
      if curl_download_file "${eff_sums}" "${sums_tmp}" "meta" "false" 2>/dev/null; then
        expected_hash="$(awk -v f="${tar_name}" '$2 == f || $2 == ("*" f) || $2 == ("./" f) {print $1; exit}' "${sums_tmp}")"
        if [[ -n "${expected_hash}" ]]; then
          actual_hash="$(sha512sum "${tmp_dir}/${tar_name}" | awk '{print $1}')"
          if [[ "${actual_hash}" != "${expected_hash}" ]]; then
            warn "Caddy SHA-512 校验不匹配（源: ${prefix}），跳过该源"
            continue
          fi
          ok "Caddy SHA-512 完整性校验通过 (${tar_name})"
        fi
      fi
    fi

    if tar -xzf "${tmp_dir}/${tar_name}" -C "${tmp_dir}" caddy 2>/dev/null && is_elf_binary "${tmp_dir}/caddy"; then
      install -m 0755 "${tmp_dir}/caddy" /usr/bin/caddy
      rm -rf "${tmp_dir}"
      install_caddy_systemd_unit
      return 0
    fi
    warn "解压 Caddy 失败或文件无效（源: ${prefix}），尝试下一个源..."
  done < <(github_download_prefixes "${gh_proxy}" "${cn_mode}" "true")

  rm -rf "${tmp_dir}"
  return 1
}

install_caddy() {
  local offline="${1:-false}"
  local caddy_src="${2:-}"
  local gh_proxy="${3:-${VEIL_GH_PROXY}}"
  local cn_mode="${4:-${VEIL_CN_MODE}}"

  if command -v caddy >/dev/null 2>&1; then
    ok "Caddy 已安装: $(caddy version)"
    install_caddy_systemd_unit
    return 0
  fi

  # 离线模式或显式传入离线 Caddy 二进制
  if [[ -z "${caddy_src}" ]]; then
    for candidate in "${SCRIPT_DIR}/caddy" "${SCRIPT_DIR}/caddy-linux-${GO_ARCH}" "${SCRIPT_DIR}/bin/caddy"; do
      if [[ -f "${candidate}" ]]; then
        caddy_src="${candidate}"
        break
      fi
    done
  fi

  if [[ -n "${caddy_src}" && -f "${caddy_src}" ]]; then
    info "正在从本地离线文件安装 Caddy: ${caddy_src}..."
    install -m 0755 "${caddy_src}" /usr/bin/caddy
    install_caddy_systemd_unit
    ok "离线 Caddy 安装完成: $(/usr/bin/caddy version)"
    return 0
  fi

  if [[ "${offline}" == "true" ]]; then
    die "纯离线模式未找到 Caddy 二进制！请确保离线包目录包含 ./caddy，或通过 --caddy-binary /path/to/caddy 指定。"
  fi

  info "正在在线安装 Caddy Web 服务器（用于 443 伪装站与自动 HTTPS）..."
  if ! install_caddy_via_pkgmgr; then
    warn "官方软件源安装 Caddy 失败或超时，自动切换为 GitHub 静态二进制安装..."
    install_caddy_from_github "${gh_proxy}" "${cn_mode}" \
      || die "无法自动安装 Caddy，请先手动安装 Caddy、指定 --gh-proxy，或使用离线整包重跑脚本"
  fi
  ok "Caddy 安装完成: $(caddy version)"
}

verify_sha256() {
  local file="$1"
  local checksums_url="$2"
  local expected_name="$3"
  local use_token="${4:-false}"

  if ! command -v sha256sum >/dev/null 2>&1 || [[ -z "${checksums_url}" ]]; then
    return 0
  fi

  local sums_tmp
  sums_tmp="$(mktemp)"
  if curl_download_file "${checksums_url}" "${sums_tmp}" "meta" "${use_token}" 2>/dev/null; then
    local expected_hash actual_hash
    expected_hash="$(awk -v f="${expected_name}" '$2 == f || $2 == ("*" f) || $2 == ("./" f) {print $1; exit}' "${sums_tmp}")"
    rm -f "${sums_tmp}"
    if [[ -n "${expected_hash}" ]]; then
      actual_hash="$(sha256sum "${file}" | awk '{print $1}')"
      if [[ "${actual_hash}" != "${expected_hash}" ]]; then
        rm -f "${file}"
        err "SHA-256 校验失败！预期=${expected_hash}，实际=${actual_hash}"
        return 1
      fi
      ok "SHA-256 完整性校验通过 (${expected_name})"
      return 0
    fi
  else
    rm -f "${sums_tmp}"
    warn "未获取到 SHA256SUMS.txt，跳过哈希校验"
  fi
  return 0
}

install_veil_binary() {
  local binary_src="${1:-}"
  local download_url="${2:-}"
  local offline="${3:-false}"
  local release_repo="${4:-${VEIL_RELEASE_REPO}}"
  local release_ver="${5:-${VEIL_RELEASE_VERSION}}"
  local gh_proxy="${6:-${VEIL_GH_PROXY}}"
  local cn_mode="${7:-${VEIL_CN_MODE}}"

  # 1. 显式指定本地二进制
  if [[ -n "${binary_src}" ]]; then
    [[ -f "${binary_src}" ]] || die "指定的二进制文件不存在: ${binary_src}"
    install -m 0755 "${binary_src}" "${VEIL_BIN}"
    ok "已从本地文件安装 veil-server: ${VEIL_BIN}"
    return 0
  fi

  # 2. 自动检测同目录离线/预上传二进制
  for candidate in "${SCRIPT_DIR}/veil-server" "${SCRIPT_DIR}/veil-server-linux-${GO_ARCH}" "${SCRIPT_DIR}/bin/veil-server"; do
    if [[ -f "${candidate}" ]]; then
      install -m 0755 "${candidate}" "${VEIL_BIN}"
      ok "已从本地目录自动发现并安装 veil-server: ${candidate}"
      return 0
    fi
  done

  # 3. 显式指定下载 URL
  if [[ -n "${download_url}" ]]; then
    [[ "${offline}" != "true" ]] || die "纯离线模式无法从 URL 下载二进制: ${download_url}"
    info "正在从 ${download_url} 下载 veil-server..."
    if ! curl_download_file "${download_url}" "${VEIL_BIN}.tmp" "binary" "true"; then
      rm -f "${VEIL_BIN}.tmp"
      die "从 ${download_url} 下载 veil-server 失败"
    fi
    if ! is_elf_binary "${VEIL_BIN}.tmp"; then
      rm -f "${VEIL_BIN}.tmp"
      die "下载的文件不是有效的 Linux ELF 可执行文件: ${download_url}"
    fi
    install -m 0755 "${VEIL_BIN}.tmp" "${VEIL_BIN}"
    rm -f "${VEIL_BIN}.tmp"
    ok "已下载安装 veil-server: ${VEIL_BIN}"
    return 0
  fi

  # 4. 源码目录本机编译（存在 go.mod 与 go 工具链时）
  if [[ -n "${REPO_ROOT}" && -f "${REPO_ROOT}/go.mod" && -d "${REPO_ROOT}/cmd/veil-server" ]]; then
    if command -v go >/dev/null 2>&1; then
      info "检测到项目源码与 Go 环境，正在编译 veil-server..."
      (cd "${REPO_ROOT}" && CGO_ENABLED=0 GOOS=linux GOARCH="${GO_ARCH}" go build -ldflags="-s -w" -o "${VEIL_BIN}.tmp" ./cmd/veil-server)
      install -m 0755 "${VEIL_BIN}.tmp" "${VEIL_BIN}"
      rm -f "${VEIL_BIN}.tmp"
      ok "源码编译并安装完成: ${VEIL_BIN}"
      return 0
    fi
  fi

  # 5. 默认公网在线下载（GitHub Releases，支持超时自动回退国内加速镜像并校验 ELF 与 SHA-256）
  if [[ "${offline}" != "true" && -n "${release_repo}" ]]; then
    local asset_name="veil-server-linux-${GO_ARCH}"
    local base_url
    if [[ "${release_ver}" == "latest" ]]; then
      base_url="https://github.com/${release_repo}/releases/latest/download"
    else
      base_url="https://github.com/${release_repo}/releases/download/${release_ver}"
    fi
    local asset_url="${base_url}/${asset_name}"
    local sums_url="${base_url}/SHA256SUMS.txt"

    # 若设置了 GITHUB_TOKEN 且未显式指定代理，仅直连 GitHub（避免私有仓鉴权令牌暴露给第三方镜像）
    local allow_proxy="true"
    if [[ -n "${GITHUB_TOKEN:-}" && -z "${gh_proxy}" && "${cn_mode}" != "true" ]]; then
      allow_proxy="false"
    fi

    local prefix eff_asset_url eff_sums_url use_tok
    while IFS= read -r prefix; do
      [[ -n "${prefix}" ]] || continue
      eff_asset_url="$(apply_github_prefix "${prefix}" "${asset_url}")"
      eff_sums_url="$(apply_github_prefix "${prefix}" "${sums_url}")"
      use_tok="false"
      if [[ "${prefix}" == "DIRECT" ]]; then
        use_tok="true"
        info "正在从 GitHub Release (${release_repo}@${release_ver}) 直连下载 ${asset_name}..."
      else
        info "正在通过 GitHub 加速镜像 (${prefix}) 下载 ${asset_name}..."
      fi

      rm -f "${VEIL_BIN}.tmp"
      if ! curl_download_file "${eff_asset_url}" "${VEIL_BIN}.tmp" "binary" "${use_tok}"; then
        rm -f "${VEIL_BIN}.tmp"
        warn "下载失败或超时 (${eff_asset_url})，尝试下一个源..."
        continue
      fi

      if ! is_elf_binary "${VEIL_BIN}.tmp"; then
        rm -f "${VEIL_BIN}.tmp"
        warn "下载结果不是有效的 Linux ELF 二进制（源: ${prefix}），尝试下一个源..."
        continue
      fi

      if ! verify_sha256 "${VEIL_BIN}.tmp" "${eff_sums_url}" "${asset_name}" "${use_tok}"; then
        rm -f "${VEIL_BIN}.tmp"
        warn "该下载源 SHA-256 校验未通过（源: ${prefix}），尝试下一个源..."
        continue
      fi

      install -m 0755 "${VEIL_BIN}.tmp" "${VEIL_BIN}"
      rm -f "${VEIL_BIN}.tmp"
      ok "已在线下载并安装 veil-server: ${VEIL_BIN}"
      return 0
    done < <(github_download_prefixes "${gh_proxy}" "${cn_mode}" "${allow_proxy}")
  fi

  if [[ -x "${VEIL_BIN}" ]]; then
    ok "复用已存在的 ${VEIL_BIN}"
    return 0
  fi

  die "未找到 veil-server 二进制文件。可尝试 --cn、--gh-proxy https://edgeone.gh-proxy.org/、--binary /path/to/veil-server、--download-url <URL>，或使用离线整包。"
}

deploy_decoy_site() {
  info "正在部署静态伪装站点到 ${VEIL_DECOY_DIR}..."
  mkdir -p "${VEIL_DECOY_DIR}"

  if [[ -f "${SCRIPT_DIR}/decoy-site/index.html" ]]; then
    cp -f "${SCRIPT_DIR}/decoy-site/index.html" "${VEIL_DECOY_DIR}/index.html"
    [[ -f "${SCRIPT_DIR}/decoy-site/style.css" ]] && cp -f "${SCRIPT_DIR}/decoy-site/style.css" "${VEIL_DECOY_DIR}/style.css"
  else
    # 独立 curl | bash 在线运行时的内置静态伪装页
    cat > "${VEIL_DECOY_DIR}/index.html" <<'EOF'
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Northstar Field Notes</title>
  <style>body{font-family:system-ui,-apple-system,sans-serif;max-width:720px;margin:4rem auto;padding:0 1.25rem;color:#18181b;line-height:1.65;background:#fafafa}h1{font-size:1.75rem;margin-bottom:.5rem}.meta{color:#64748b;font-size:.9rem}hr{border:0;border-top:1px solid #e4e4e7;margin:1.75rem 0}</style>
</head>
<body>
  <h1>Northstar Field Notes</h1>
  <p class="meta">Static archive of Linux storage and networking observations.</p>
  <hr>
  <p>Static build online. No interactive API endpoints are hosted on this server.</p>
</body>
</html>
EOF
  fi
  chmod -R a+rX "${VEIL_DECOY_DIR}"
  ok "伪装网站部署完成"
}

render_caddyfile() {
  local mode="$1"        # domain | nodomain | customcert
  local host="$2"        # domain name or IP
  local ws_path="$3"     # /ws/v1/...
  local cert_file="${4:-}"
  local key_file="${5:-}"
  local listen_port="${6:-443}"

  if [[ "${mode}" == "domain" && -z "${cert_file}" ]]; then
    local site_addr="${host}"
    if [[ "${listen_port}" != "443" ]]; then
      site_addr="${host}:${listen_port}"
    fi
    cat <<EOF
${site_addr} {
    encode gzip zstd

    @veil_ws {
        path ${ws_path}
        header Connection *Upgrade*
        header Upgrade websocket
    }
    handle @veil_ws {
        reverse_proxy ${VEIL_LISTEN} {
            flush_interval -1
        }
    }

    @veil path ${ws_path}
    handle @veil {
        reverse_proxy ${VEIL_LISTEN} {
            flush_interval -1
            transport http {
                versions h2c 1.1
            }
        }
    }

    handle {
        root * ${VEIL_DECOY_DIR}
        file_server
    }
}
EOF
  elif [[ "${mode}" == "domain" && -n "${cert_file}" ]]; then
    local site_addr="https://${host}"
    if [[ "${listen_port}" != "443" ]]; then
      site_addr="https://${host}:${listen_port}"
    fi
    cat <<EOF
{
    auto_https off
}

${site_addr} {
    tls ${cert_file} ${key_file}
    encode gzip zstd

    @veil_ws {
        path ${ws_path}
        header Connection *Upgrade*
        header Upgrade websocket
    }
    handle @veil_ws {
        reverse_proxy ${VEIL_LISTEN} {
            flush_interval -1
        }
    }

    @veil path ${ws_path}
    handle @veil {
        reverse_proxy ${VEIL_LISTEN} {
            flush_interval -1
            transport http {
                versions h2c 1.1
            }
        }
    }

    handle {
        root * ${VEIL_DECOY_DIR}
        file_server
    }
}
EOF
  else
    cat <<EOF
{
    auto_https off
}

:${listen_port} {
    tls ${cert_file} ${key_file}
    encode gzip zstd

    @veil_ws {
        path ${ws_path}
        header Connection *Upgrade*
        header Upgrade websocket
    }
    handle @veil_ws {
        reverse_proxy ${VEIL_LISTEN} {
            flush_interval -1
        }
    }

    @veil path ${ws_path}
    handle @veil {
        reverse_proxy ${VEIL_LISTEN} {
            flush_interval -1
            transport http {
                versions h2c 1.1
            }
        }
    }

    handle {
        root * ${VEIL_DECOY_DIR}
        file_server
    }
}
EOF
  fi
}

# 计算包含 veil 服务组 GID 的最小 net.ipv4.ping_group_range：
# - 若当前范围已覆盖 veil_gid，返回状态 1（无需修改，避免收窄发行版默认范围）
# - 若当前范围有效但未覆盖 veil_gid，按最小区间扩展以保留已有授权组
# - 若当前为禁用状态（min > max，如 Ubuntu 默认 1 0）或无法读取，仅授权 veil_gid 单个组
compute_ping_group_range() {
  local veil_gid="$1"
  local cur_min="${2:-}"
  local cur_max="${3:-}"

  if [[ "${cur_min}" =~ ^[0-9]+$ && "${cur_max}" =~ ^[0-9]+$ ]] && (( cur_min <= cur_max )); then
    if (( veil_gid >= cur_min && veil_gid <= cur_max )); then
      return 1
    fi
    local new_min="${cur_min}"
    local new_max="${cur_max}"
    if (( veil_gid < new_min )); then
      new_min="${veil_gid}"
    fi
    if (( veil_gid > new_max )); then
      new_max="${veil_gid}"
    fi
    echo "${new_min} ${new_max}"
    return 0
  fi

  echo "${veil_gid} ${veil_gid}"
  return 0
}

read_ping_group_range() {
  if command -v sysctl >/dev/null 2>&1; then
    sysctl -n net.ipv4.ping_group_range 2>/dev/null || true
  elif [[ -r /proc/sys/net/ipv4/ping_group_range ]]; then
    cat /proc/sys/net/ipv4/ping_group_range 2>/dev/null || true
  fi
}

configure_icmp_ping_range() {
  local veil_gid=""
  if command -v getent >/dev/null 2>&1; then
    veil_gid="$(getent group veil 2>/dev/null | cut -d: -f3 || true)"
  fi
  if [[ ! "${veil_gid}" =~ ^[0-9]+$ ]]; then
    veil_gid="$(id -g veil 2>/dev/null || true)"
  fi
  if [[ ! "${veil_gid}" =~ ^[0-9]+$ ]]; then
    warn "未能获取 veil 用户组 GID，跳过 ICMP 回显权限配置"
    return 0
  fi

  local cur_range="" cur_min="" cur_max="" target_range=""
  cur_range="$(read_ping_group_range)"
  read -r cur_min cur_max <<< "${cur_range}" || true

  if ! target_range="$(compute_ping_group_range "${veil_gid}" "${cur_min}" "${cur_max}")"; then
    ok "ICMP 回显权限已就绪 (veil gid=${veil_gid} 已在 net.ipv4.ping_group_range=${cur_min} ${cur_max} 范围内)"
    return 0
  fi

  info "正在为 veil 用户组 (gid=${veil_gid}) 配置非特权 ICMP 回显权限..."
  mkdir -p /etc/sysctl.d
  cat > "${VEIL_PING_SYSCTL}" <<EOF
# Allow unprivileged ICMP/ICMPv6 datagram echo sockets for veil-server (group: veil)
net.ipv4.ping_group_range = ${target_range}
EOF
  chmod 0644 "${VEIL_PING_SYSCTL}"

  local applied="false"
  if command -v sysctl >/dev/null 2>&1; then
    if sysctl -p "${VEIL_PING_SYSCTL}" >/dev/null 2>&1 \
      || sysctl -w "net.ipv4.ping_group_range=${target_range}" >/dev/null 2>&1; then
      applied="true"
    fi
  elif [[ -w /proc/sys/net/ipv4/ping_group_range ]]; then
    if printf '%s\n' "${target_range}" > /proc/sys/net/ipv4/ping_group_range 2>/dev/null; then
      applied="true"
    fi
  fi

  local live_range="" live_min="" live_max=""
  live_range="$(read_ping_group_range)"
  read -r live_min live_max <<< "${live_range}" || true
  if [[ "${applied}" == "true" && "${live_min}" =~ ^[0-9]+$ && "${live_max}" =~ ^[0-9]+$ ]] \
    && (( live_min <= live_max && veil_gid >= live_min && veil_gid <= live_max )); then
    ok "ICMP 回显权限已生效 (veil gid=${veil_gid}, net.ipv4.ping_group_range=${live_min} ${live_max})"
  else
    warn "当前容器/内核环境限制了 sysctl 写入，跳过 net.ipv4.ping_group_range 应用（客户端 ping 回显可能受限）"
  fi
}

configure_systemd() {
  info "正在注册 systemd 系统服务 (veil-server.service)..."
  if ! id -u veil >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin veil
  fi
  chown -R veil:veil "${VEIL_ETC}"
  chmod 0700 "${VEIL_ETC}"
  chmod 0600 "${VEIL_CFG}"
  configure_icmp_ping_range

  mkdir -p /etc/systemd/system
  cat > /etc/systemd/system/veil-server.service <<EOF
[Unit]
Description=Veil Private Encrypted Tunnel Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=veil
Group=veil
ExecStart=${VEIL_BIN} serve -c ${VEIL_CFG}
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyPaths=${VEIL_ETC}

[Install]
WantedBy=multi-user.target
EOF

  if has_systemd; then
    systemctl daemon-reload
    systemctl enable veil-server.service >/dev/null 2>&1 || true
    systemctl reset-failed veil-server.service >/dev/null 2>&1 || true
    if ! systemctl restart veil-server.service; then
      err "veil-server.service 启动失败！最近日志如下："
      journalctl -u veil-server.service -n 20 --no-pager >&2 || true
      die "部署失败：veil-server 无法启动"
    fi
    ok "veil-server 服务已启动并设为开机自启"
  else
    warn "当前环境未运行 systemd（如容器环境），已写入 service 文件但跳过 systemctl 启动"
  fi
}

configure_firewall() {
  local listen_port="${1:-443}"
  local need_port_80="${2:-true}"
  local port_desc="${listen_port}/tcp"
  if [[ "${need_port_80}" == "true" ]]; then
    port_desc="80/tcp, ${listen_port}/tcp"
  fi

  info "正在配置系统防火墙（放行 SSH、${port_desc}）..."
  local ssh_port="22"
  if [[ -f /etc/ssh/sshd_config ]]; then
    local detected
    detected="$(grep -E '^[[:space:]]*Port[[:space:]]+[0-9]+' /etc/ssh/sshd_config | head -n1 | awk '{print $2}' || true)"
    [[ -n "${detected}" ]] && ssh_port="${detected}"
  fi

  if command -v ufw >/dev/null 2>&1; then
    ufw allow "${ssh_port}/tcp" >/dev/null 2>&1 || true
    if [[ "${need_port_80}" == "true" ]]; then
      ufw allow 80/tcp >/dev/null 2>&1 || true
    fi
    ufw allow "${listen_port}/tcp" >/dev/null 2>&1 || true
    if ufw status | grep -qi "Status: active"; then
      ok "UFW 规则已更新 (放行 ${ssh_port}/tcp, ${port_desc})"
    else
      ufw --force enable >/dev/null 2>&1 || true
      ok "UFW 防火墙已启用 (放行 ${ssh_port}/tcp, ${port_desc})"
    fi
  elif command -v firewall-cmd >/dev/null 2>&1 && has_systemd && systemctl is-active --quiet firewalld; then
    firewall-cmd --permanent --add-port="${ssh_port}/tcp" >/dev/null 2>&1 || true
    if [[ "${need_port_80}" == "true" ]]; then
      firewall-cmd --permanent --add-service=http >/dev/null 2>&1 || true
    fi
    firewall-cmd --permanent --add-port="${listen_port}/tcp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
    ok "firewalld 规则已更新 (放行 ${ssh_port}/tcp, ${port_desc})"
  else
    warn "未检测到启用的 UFW 或 firewalld，请在云厂商安全组中确认放行 SSH(${ssh_port})、${port_desc} 端口"
  fi
}

verify_services_healthy() {
  local listen_port="$1"
  local veil_port="${VEIL_LISTEN##*:}"

  if ! has_systemd; then
    return 0
  fi

  # 等待 1.5s，避免 systemd Type=notify 就绪后数毫秒内因端口冲突崩溃导致的假成功
  sleep 1.5

  if ! systemctl is-active --quiet veil-server.service; then
    err "veil-server.service 启动后异常退出！最近日志如下："
    journalctl -u veil-server.service -n 20 --no-pager >&2 || true
    die "部署失败：veil-server 未处于运行状态，已中止输出导入链接与二维码。"
  fi

  if ! systemctl is-active --quiet caddy.service; then
    err "caddy.service 启动后异常退出！最近日志如下："
    journalctl -u caddy.service -n 25 --no-pager >&2 || true
    die "部署失败：Caddy 未能保持运行（常见原因：端口 ${listen_port} 已被占用或证书加载失败），已中止输出导入链接与二维码。"
  fi

  if ! port_listening_by_proc "${veil_port}" "veil-server"; then
    err "未检测到 veil-server 正在监听本地回环端口 ${veil_port}！"
    journalctl -u veil-server.service -n 20 --no-pager >&2 || true
    die "部署失败：veil-server 端口监听自检未通过，已中止输出导入链接与二维码。"
  fi

  if ! port_listening_by_proc "${listen_port}" "caddy"; then
    local holder=""
    holder="$(port_conflict_summary "${listen_port}" "" || true)"
    err "未检测到 Caddy 正在监听对外端口 ${listen_port}（当前端口占用者: ${holder:-无}）！"
    journalctl -u caddy.service -n 25 --no-pager >&2 || true
    die "部署失败：Caddy 端口监听自检未通过，已中止输出导入链接与二维码。"
  fi

  ok "服务健康检查通过：veil-server (127.0.0.1:${veil_port}) 与 Caddy (:${listen_port}) 均正常运行"
}

install_ctl_helper() {
  cat > "${VEIL_CTL}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

VEIL_BIN="/usr/local/bin/veil-server"
VEIL_CFG="/etc/veil/server.json"
CADDYFILE="/etc/caddy/Caddyfile"

cmd="${1:-help}"
case "${cmd}" in
  status)
    echo "=== veil-server 状态 ==="
    systemctl --no-pager status veil-server.service || true
    echo ""
    echo "=== caddy 状态 ==="
    systemctl --no-pager status caddy.service || true
    ;;
  link)
    shift || true
    echo "导入链接:"
    "${VEIL_BIN}" link -c "${VEIL_CFG}" "$@"
    echo ""
    echo "手机扫码导入:"
    "${VEIL_BIN}" qr -c "${VEIL_CFG}" "$@"
    ;;
  add-device)
    shift || true
    if [[ $# -lt 1 ]]; then
      echo "用法: veil-ctl add-device <设备名> [--max-sessions N] [--handshake-rate R] [--password 密码] [--ttl 15m] [--transport h2|wss|quic|reality]"
      exit 1
    fi
    if [[ "${1}" == --* ]]; then
      "${VEIL_BIN}" add-device -c "${VEIL_CFG}" "$@"
    else
      dev_name="$1"
      shift
      "${VEIL_BIN}" add-device -c "${VEIL_CFG}" --name "${dev_name}" "$@"
    fi
    chown veil:veil "${VEIL_CFG}"
    chmod 0600 "${VEIL_CFG}"
    systemctl reload veil-server.service 2>/dev/null || systemctl restart veil-server.service
    echo "已热重载 veil-server，新设备凭证已立即生效（其他设备零中断）。"
    ;;
  list-devices)
    shift || true
    "${VEIL_BIN}" list-devices -c "${VEIL_CFG}" "$@"
    ;;
  revoke-device)
    shift || true
    if [[ $# -lt 1 ]]; then
      echo "用法: veil-ctl revoke-device <设备ID或名称>"
      exit 1
    fi
    "${VEIL_BIN}" revoke-device -c "${VEIL_CFG}" "$@"
    chown veil:veil "${VEIL_CFG}"
    chmod 0600 "${VEIL_CFG}"
    systemctl reload veil-server.service 2>/dev/null || systemctl restart veil-server.service
    echo "已热重载 veil-server，该设备的存量与新建会话已立即终止，其他设备不受影响。"
    ;;
  rotate)
    shift || true
    echo "正在轮换默认 PSK 密钥..."
    "${VEIL_BIN}" rotate-psk -c "${VEIL_CFG}" "$@"
    chown veil:veil "${VEIL_CFG}"
    chmod 0600 "${VEIL_CFG}"
    systemctl reload veil-server.service 2>/dev/null || systemctl restart veil-server.service
    echo "已完成密钥轮换并热重载 veil-server，请使用上方新链接/二维码更新客户端！"
    ;;
  logs)
    journalctl -u veil-server.service -n 100 -f
    ;;
  upgrade)
    src="${2:-}"
    if [[ -z "${src}" || ! -f "${src}" ]]; then
      echo "用法: veil-ctl upgrade /path/to/new-veil-server"
      exit 1
    fi
    install -m 0755 "${src}" "${VEIL_BIN}"
    systemctl restart veil-server.service
    echo "已升级并重启: $("${VEIL_BIN}" version)"
    ;;
  uninstall)
    read -r -p "确认彻底卸载 Veil 服务端并删除配置？(输入 yes 确认): " ans
    if [[ "${ans}" != "yes" ]]; then
      echo "已取消卸载。"
      exit 0
    fi
    systemctl disable --now veil-server.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/veil-server.service
    systemctl daemon-reload
    rm -rf /etc/veil /var/www/veil-decoy /etc/caddy/veil-cert.pem /etc/caddy/veil-key.pem /etc/sysctl.d/99-veil-bbr.conf /etc/sysctl.d/99-veil-ping.conf
    rm -f "${VEIL_BIN}" /usr/local/bin/veil-ctl
    echo "Veil 已卸载完成（Caddy 保留以免影响其他站点，如需卸载请执行 apt remove caddy）。"
    ;;
  *)
    cat <<'USAGE'
Veil 服务端运维工具 (veil-ctl)

常用命令：
  veil-ctl status                         查看 veil-server 与 Caddy 运行状态
  veil-ctl link [--device ..] [--password ..]  重新显示 veil:// / veil-enc:// 导入链接和二维码
  veil-ctl add-device <设备名> [选项]     新增独立多设备凭证并热重载（不中断其他设备）
  veil-ctl list-devices                   查看所有设备凭证状态与限流策略
  veil-ctl revoke-device <ID或名称>       立即吊销单个设备并踢下线其存量会话
  veil-ctl rotate                         一键轮换默认 PSK 主密钥并热重载服务
  veil-ctl logs                           查看 veil-server 实时运行日志
  veil-ctl upgrade <binary_path>          替换二进制并平滑重启
  veil-ctl uninstall                      一键卸载 Veil 服务端
USAGE
    ;;
esac
EOF
  chmod 0755 "${VEIL_CTL}"
}

print_summary() {
  local uri
  uri="$("${VEIL_BIN}" link -c "${VEIL_CFG}")"

  echo ""
  echo -e "${GREEN}${BOLD}============================================================${NC}"
  echo -e "${GREEN}${BOLD}  Veil 服务端部署成功！${NC}"
  echo -e "${GREEN}${BOLD}============================================================${NC}"
  echo ""
  echo -e "${BOLD}1. 客户端导入链接（电脑端直接复制导入）：${NC}"
  echo -e "${CYAN}${uri}${NC}"
  echo ""
  echo -e "${BOLD}2. 终端二维码（手机端一扫即导入）：${NC}"
  "${VEIL_BIN}" qr -c "${VEIL_CFG}"
  echo ""
  echo -e "${BOLD}3. 常用运维命令：${NC}"
  echo "   查看状态：     veil-ctl status"
  echo "   重新看码：     veil-ctl link"
  echo "   新增设备凭证： veil-ctl add-device iPhone"
  echo "   查看设备列表： veil-ctl list-devices"
  echo "   吊销单个设备： veil-ctl revoke-device iPhone"
  echo "   一键换密钥：   veil-ctl rotate"
  echo "   查看日志：     veil-ctl logs"
  echo "   一键卸载：     veil-ctl uninstall"
  echo ""
}

usage() {
  cat <<EOF
Veil VPS 服务端一键部署脚本

1) 海外 VPS 在线一行安装（推荐，直连 GitHub）：
   bash -c "\$(curl -sSL https://raw.githubusercontent.com/${VEIL_RELEASE_REPO}/main/install-server.sh)"

2) 国内服务器 / GitHub 受限网络加速一行安装（自动走加速镜像 + 切换国内 DoH DNS）：
   bash -c "\$(curl -fsSL https://edgeone.gh-proxy.org/https://raw.githubusercontent.com/${VEIL_RELEASE_REPO}/main/install-server.sh)" -- --cn

3) 本地推送 / 离线整包安装：
   sudo bash install-server.sh --offline [--mode nodomain --address <VPS_IP> --name "离线节点"]

4) 非交互参数模式：
   sudo bash install-server.sh \\
     --mode domain|nodomain \\
     --address us1.example.com \\
     --name "US-Pure-1" \\
     [--port 443] \\
     [--cn] \\
     [--gh-proxy https://edgeone.gh-proxy.org/|none] \\
     [--binary /path/to/veil-server] \\
     [--caddy-binary /path/to/caddy] \\
     [--download-url https://...] \\
     [--release-repo ${VEIL_RELEASE_REPO}] \\
     [--version latest|v1.0.1] \\
     [--offline] \\
     [--cert /path/to/fullchain.pem --key /path/to/privkey.pem] \\
     [--dns https://1.1.1.1/dns-query]

5) 本地测试/模板校验：
   bash install-server.sh --render-caddyfile domain us1.example.com /ws/v1/demo
EOF
}

main() {
  local mode=""
  local address=""
  local node_name=""
  local listen_port=""
  local binary_src=""
  local caddy_src=""
  local download_url=""
  local release_repo="${VEIL_RELEASE_REPO}"
  local release_ver="${VEIL_RELEASE_VERSION}"
  local gh_proxy="${VEIL_GH_PROXY}"
  local cn_mode="${VEIL_CN_MODE}"
  local offline="false"
  local custom_cert=""
  local custom_key=""
  local dns_upstream="https://1.1.1.1/dns-query"
  local dns_explicit="false"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --mode)         mode="${2:-}"; shift 2 ;;
      --address)      address="${2:-}"; shift 2 ;;
      --name)         node_name="${2:-}"; shift 2 ;;
      --port)         listen_port="${2:-}"; shift 2 ;;
      --binary)       binary_src="${2:-}"; shift 2 ;;
      --caddy-binary) caddy_src="${2:-}"; shift 2 ;;
      --download-url) download_url="${2:-}"; shift 2 ;;
      --release-repo) release_repo="${2:-}"; shift 2 ;;
      --version)      release_ver="${2:-}"; shift 2 ;;
      --gh-proxy)     gh_proxy="${2:-}"; shift 2 ;;
      --cn)           cn_mode="true"; shift 1 ;;
      --offline)      offline="true"; shift 1 ;;
      --cert)         custom_cert="${2:-}"; shift 2 ;;
      --key)          custom_key="${2:-}"; shift 2 ;;
      --dns)          dns_upstream="${2:-}"; dns_explicit="true"; shift 2 ;;
      --render-caddyfile)
        render_caddyfile "${2:-domain}" "${3:-example.com}" "${4:-/ws/v1/demo}" "${5:-}" "${6:-}" "${7:-443}"
        exit 0
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "未知参数: $1（使用 --help 查看用法）"
        ;;
    esac
  done

  if [[ "${cn_mode}" == "true" && "${dns_explicit}" != "true" ]]; then
    dns_upstream="https://223.5.5.5/dns-query"
  fi

  if [[ -n "${custom_cert}" || -n "${custom_key}" ]]; then
    [[ -f "${custom_cert}" && -f "${custom_key}" ]] || die "使用自定义证书时必须同时提供有效的 --cert 与 --key 文件"
  fi

  require_root
  detect_os

  echo -e "${BOLD}${CYAN}"
  echo "  __     __   _ _ "
  echo "  \\ \\   / /__(_) |"
  echo "   \\ \\ / / _ \\ | |"
  echo "    \\ V /  __/ | |"
  echo "     \\_/ \\___|_|_|  VPS 服务端一键安装向导"
  echo -e "${NC}"

  # 1. 交互式问答（若未通过参数传入）
  local port_443_holder=""
  port_443_holder="$(port_conflict_summary 443 "caddy" || true)"
  if [[ -n "${port_443_holder}" && -z "${mode}" ]]; then
    warn "检测到本机 443 端口已被其他服务占用: ${port_443_holder}"
    info "提示：若需保留现有网站，推荐选择「2) 免域名自签名模式」并改用自定义端口（如 8443 / 2053），或参考 openresty-veil.conf.example 共用现有 Nginx 443。"
    echo ""
  fi

  if [[ -z "${mode}" ]]; then
    echo "请选择部署模式："
    if [[ "${offline}" == "true" ]]; then
      echo "  1) 域名模式（离线模式需配合 --cert / --key 提供已有 HTTPS 证书）"
      echo "  2) 免域名自签名模式（推荐用于纯离线环境：IP + 自签名证书 + SHA-256 指纹固定）"
      local choice=""
      prompt_read choice "请输入选项 [1/2，默认 2]: "
      case "${choice:-2}" in
        1) mode="domain" ;;
        *) mode="nodomain" ;;
      esac
    else
      echo "  1) 域名模式（推荐：Caddy 自动签发免费 Let's Encrypt 正式 HTTPS 证书）"
      echo "  2) 免域名测试模式（直接使用 VPS IP + 自签名证书 + SHA-256 指纹固定）"
      local choice=""
      if [[ -n "${port_443_holder}" ]]; then
        prompt_read choice "请输入选项 [1/2，443 已被占用默认 2]: "
        case "${choice:-2}" in
          1) mode="domain" ;;
          *) mode="nodomain" ;;
        esac
      else
        prompt_read choice "请输入选项 [1/2，默认 1]: "
        case "${choice:-1}" in
          2) mode="nodomain" ;;
          *) mode="domain" ;;
        esac
      fi
    fi
  fi

  if [[ "${mode}" == "domain" ]]; then
    while [[ -z "${address}" ]]; do
      prompt_read address "请输入已解析到本机的域名（例如 us1.example.com）: "
      address="$(echo "${address}" | tr -d '[:space:]')"
    done
  else
    local detected_ip
    detected_ip="$(detect_public_ip "${offline}" "${cn_mode}")"
    if [[ -z "${address}" ]]; then
      prompt_read address "请输入 VPS 公网 IP [默认 ${detected_ip}]: "
      address="${address:-${detected_ip}}"
      address="$(echo "${address}" | tr -d '[:space:]')"
      [[ -n "${address}" ]] || die "未能检测到公网 IP，请手动输入"
    fi
  fi

  if [[ -z "${node_name}" ]]; then
    prompt_read node_name "请给该节点起个名字 [默认 Veil-${address}]: "
    node_name="${node_name:-Veil-${address}}"
  fi

  # 对外 HTTPS 监听端口（支持 --port 或交互填写，不填使用默认；若端口被占用则给出明确提示）
  if [[ -z "${listen_port}" ]]; then
    if [[ -t 0 || -r /dev/tty ]]; then
      local default_port="443"
      if [[ -n "${port_443_holder}" ]]; then
        warn "检测到 443 端口已被其他服务占用: ${port_443_holder}"
        default_port="$(suggest_free_port)"
      fi

      while true; do
        local port_input=""
        if [[ "${default_port}" == "443" ]]; then
          prompt_read port_input "请输入对外 HTTPS 监听端口 [默认 443]: "
        else
          prompt_read port_input "请输入对外 HTTPS 监听端口 [443 已被占用，建议默认 ${default_port}]: "
        fi
        port_input="$(echo "${port_input:-${default_port}}" | tr -d '[:space:]')"
        if ! is_valid_port "${port_input}"; then
          warn "端口无效: ${port_input}（请输入 1-65535 之间的整数）"
          continue
        fi
        local chosen_holder=""
        chosen_holder="$(port_conflict_summary "${port_input}" "caddy" || true)"
        if [[ -n "${chosen_holder}" ]]; then
          warn "端口 ${port_input} 已被其他进程占用: ${chosen_holder}"
          warn "请换一个空闲端口，或按 Ctrl+C 退出先停止占用进程 / 改用现有 Nginx 反代。"
          continue
        fi
        listen_port="${port_input}"
        break
      done
    else
      listen_port="443"
    fi
  else
    is_valid_port "${listen_port}" || die "无效的 --port 参数: ${listen_port}（必须是 1-65535 的整数）"
  fi

  # 启动前端口与模式冲突预检
  local listen_holder=""
  listen_holder="$(port_conflict_summary "${listen_port}" "caddy" || true)"
  if [[ -n "${listen_holder}" ]]; then
    die "端口 ${listen_port} 已被其他进程占用: ${listen_holder}。请改用 --port <空闲端口> 重新运行，或停止冲突服务 / 参考 openresty-veil.conf.example 接入现有 Nginx。"
  fi

  local need_port_80="false"
  if [[ "${mode}" == "domain" && -z "${custom_cert}" ]]; then
    if [[ "${listen_port}" != "443" ]]; then
      die "域名模式自动签发 Let's Encrypt 证书必须使用 443 端口（当前指定端口为 ${listen_port}）。如需使用非 443 端口，请配合 --cert / --key 提供已有证书，或改用 --mode nodomain 免域名自签名模式。"
    fi
    need_port_80="true"
    local port_80_holder=""
    port_80_holder="$(port_conflict_summary 80 "caddy" || true)"
    if [[ -n "${port_80_holder}" ]]; then
      die "域名模式自动 HTTPS 需要 80 端口，但当前 80 端口已被占用: ${port_80_holder}。请停止冲突服务、提供 --cert / --key，或改用 --mode nodomain + 自定义端口。"
    fi
  fi

  # 自动为 veil-server 选择与对外端口不冲突的本地回环反代端口
  select_internal_veil_listen "${listen_port}"
  if [[ "${VEIL_LISTEN}" != "127.0.0.1:8443" ]]; then
    info "对外端口为 ${listen_port}，自动将 veil-server 本地回环反代端口调整为 ${VEIL_LISTEN} 以避免端口冲突"
  fi

  if [[ "${cn_mode}" == "true" ]]; then
    info "已启用国内加速模式 (--cn)：优先走 GitHub 加速镜像，默认上游 DNS 为 ${dns_upstream}"
  elif [[ -n "${gh_proxy}" && "${gh_proxy}" != "none" && "${gh_proxy}" != "off" ]]; then
    info "已配置自定义 GitHub 加速镜像: $(normalize_gh_proxy "${gh_proxy}")"
  fi

  # 2. BBR + 依赖 + Caddy + veil-server + 伪装站
  enable_bbr
  install_packages "${offline}"
  install_caddy "${offline}" "${caddy_src}" "${gh_proxy}" "${cn_mode}"
  install_veil_binary "${binary_src}" "${download_url}" "${offline}" "${release_repo}" "${release_ver}" "${gh_proxy}" "${cn_mode}"
  deploy_decoy_site

  # 3. 初始化 Veil 配置（随机 32B PSK + 随机隐藏路径）
  mkdir -p "${VEIL_ETC}" /etc/caddy
  info "正在生成独立 32 字节 PSK 与随机隐藏 WSS 路径..."
  local caddy_cert=""
  local caddy_key=""

  if [[ -n "${custom_cert}" ]]; then
    cp -f "${custom_cert}" /etc/caddy/veil-cert.pem
    cp -f "${custom_key}" /etc/caddy/veil-key.pem
    if id -u caddy >/dev/null 2>&1; then
      chown caddy:caddy /etc/caddy/veil-cert.pem /etc/caddy/veil-key.pem
    fi
    chmod 0644 /etc/caddy/veil-cert.pem
    chmod 0600 /etc/caddy/veil-key.pem
    caddy_cert="/etc/caddy/veil-cert.pem"
    caddy_key="/etc/caddy/veil-key.pem"

    "${VEIL_BIN}" init \
      -c "${VEIL_CFG}" \
      --listen "${VEIL_LISTEN}" \
      --address "${address}" \
      --port "${listen_port}" \
      --name "${node_name}" \
      --dns "${dns_upstream}" \
      --quiet >/dev/null
  elif [[ "${mode}" == "nodomain" ]]; then
    # 生成供 Caddy 使用的自签名证书并把 SHA-256 指纹写入 server.json
    # --tls-external 表示由 Caddy 终止 TLS，veil-server 在本地回环仅接收反代流量
    "${VEIL_BIN}" init \
      -c "${VEIL_CFG}" \
      --listen "${VEIL_LISTEN}" \
      --address "${address}" \
      --port "${listen_port}" \
      --name "${node_name}" \
      --dns "${dns_upstream}" \
      --self-signed \
      --tls-external \
      --cert /etc/caddy/veil-cert.pem \
      --key /etc/caddy/veil-key.pem \
      --quiet >/dev/null

    if id -u caddy >/dev/null 2>&1; then
      chown caddy:caddy /etc/caddy/veil-cert.pem /etc/caddy/veil-key.pem
    fi
    chmod 0644 /etc/caddy/veil-cert.pem
    chmod 0600 /etc/caddy/veil-key.pem
    caddy_cert="/etc/caddy/veil-cert.pem"
    caddy_key="/etc/caddy/veil-key.pem"
  else
    "${VEIL_BIN}" init \
      -c "${VEIL_CFG}" \
      --listen "${VEIL_LISTEN}" \
      --address "${address}" \
      --port "${listen_port}" \
      --name "${node_name}" \
      --dns "${dns_upstream}" \
      --quiet >/dev/null
  fi

  # 提取生成的隐藏路径
  local ws_path
  ws_path="$(grep -E '"ws_path"' "${VEIL_CFG}" | head -n1 | sed -E 's/.*"ws_path"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/')"
  [[ -n "${ws_path}" ]] || die "无法从 ${VEIL_CFG} 读取 ws_path"

  # 4. 生成 Caddyfile 并启动服务
  info "正在生成 Caddy 配置 (${CADDYFILE}，对外端口 :${listen_port})..."
  if [[ -f "${CADDYFILE}" ]]; then
    cp -f "${CADDYFILE}" "${CADDYFILE}.bak.$(date +%s)"
  fi
  render_caddyfile "${mode}" "${address}" "${ws_path}" "${caddy_cert}" "${caddy_key}" "${listen_port}" > "${CADDYFILE}"

  # 5. 注册 systemd 与防火墙
  configure_systemd
  configure_firewall "${listen_port}" "${need_port_80}"
  install_ctl_helper

  info "正在校验并启动 Caddy..."
  if ! caddy validate --config "${CADDYFILE}" >/dev/null 2>&1; then
    err "Caddy 配置校验失败 (${CADDYFILE})："
    caddy validate --config "${CADDYFILE}" >&2 || true
    die "部署失败：Caddyfile 校验未通过，已中止输出导入链接与二维码。"
  fi
  if has_systemd; then
    systemctl enable caddy.service >/dev/null 2>&1 || true
    systemctl reset-failed caddy.service >/dev/null 2>&1 || true
    if ! systemctl restart caddy.service; then
      err "caddy.service 启动失败！最近日志如下："
      journalctl -u caddy.service -n 25 --no-pager >&2 || true
      die "部署失败：Caddy 未能成功监听端口 ${listen_port}，已中止输出导入链接与二维码。"
    fi
    verify_services_healthy "${listen_port}"
    ok "Caddy 已运行，:${listen_port} 伪装站与隐藏转发已就绪"
  else
    warn "当前环境未运行 systemd，跳过 systemctl 启动 Caddy"
  fi

  print_summary
}

main "$@"

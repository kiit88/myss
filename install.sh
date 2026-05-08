#!/usr/bin/env bash
# ===================================================================================
# Shadowsocks-Rust 终极安全生产面板 (Enterprise Edition V25.3)
# 职责: 提供安全、规范、完整、易用的节点管理与核心升级服务
# 修复: ss 命令 exit code 导致的全部端口误判被占用问题
# ===================================================================================
set -euo pipefail

readonly SCRIPT_VERSION="Enterprise-25.3"
readonly BIN_DIR="/usr/local/bin"
readonly SS_BIN="${BIN_DIR}/ssserver"
readonly CONFIG_DIR="/etc/shadowsocks"
readonly RUN_USER="shadowsocks"
readonly SERVICE_TEMPLATE="shadowsocks-rust@.service"
readonly UNIT_PATH="/etc/systemd/system/${SERVICE_TEMPLATE}"

declare -a CONFIG_FILES=()

# --- 颜色与提示函数 ---
readonly C_RESET='\033[0m'
readonly C_RED='\033[0;31m'
readonly C_GREEN='\033[0;32m'
readonly C_YELLOW='\033[1;33m'
readonly C_BLUE='\033[0;34m'
readonly C_CYAN='\033[0;36m'

log_info() { echo -e "${C_BLUE}[信息]${C_RESET} $*"; }
log_ok() { echo -e "${C_GREEN}[成功]${C_RESET} $*"; }
log_warn() { echo -e "${C_YELLOW}[警告]${C_RESET} $*" >&2; }
die() { echo -e "${C_RED}[错误]${C_RESET} $*" >&2; exit 1; }

# --- 自动提权 (Auto-Sudo) ---
require_root() {
  if [[ ${EUID:-0} -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then
      log_info "检测到普通用户权限，正在自动请求 sudo 提权..."
      exec sudo bash "$0" "$@"
    else
      die "当前非 root 用户且系统未安装 sudo，请切换到 root 后再运行。"
    fi
  fi
}

# --- 依赖与环境准备 ---
install_deps() {
  log_info "正在检查并安装必要依赖..."
  if [[ -f /etc/debian_version ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y >/dev/null 2>&1 || true
    apt-get install -y --no-install-recommends ca-certificates curl iproute2 jq openssl xz-utils util-linux >/dev/null 2>&1 || true
    apt-get install -y --no-install-recommends bsdextrautils >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf -y install ca-certificates curl iproute jq openssl xz util-linux >/dev/null 2>&1
  else
    yum -y install ca-certificates curl iproute jq openssl xz util-linux >/dev/null 2>&1 || true
  fi
}

ensure_user() {
  if ! id -u "$RUN_USER" >/dev/null 2>&1; then
    log_info "创建低权限系统用户隔离运行环境: $RUN_USER"
    useradd --system --no-create-home --shell /usr/sbin/nologin "$RUN_USER"
  fi
  mkdir -p "$CONFIG_DIR"
}

get_arch() {
  local arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) echo "x86_64-unknown-linux-gnu" ;;
    aarch64|arm64) echo "aarch64-unknown-linux-gnu" ;;
    *) die "不支持的 CPU 架构: $arch" ;;
  esac
}

github_api() { 
  curl -fsSL -m 10 -H 'Accept: application/vnd.github+json' \
       -H 'X-GitHub-Api-Version: 2022-11-28' "$1" 
}

# --- 安全获取配置列表 ---
load_configs() {
  CONFIG_FILES=()
  if [[ -d "$CONFIG_DIR" ]]; then
    shopt -s nullglob
    local files=("$CONFIG_DIR"/*.json)
    shopt -u nullglob
    if [[ ${#files[@]} -gt 0 ]]; then
      mapfile -t CONFIG_FILES < <(ls -tr "${files[@]}")
    fi
  fi
}

# --- 核心网络与端口检测 (极致防御修复) ---
check_port_occupied() {
  local port=$1
  if command -v ss >/dev/null 2>&1; then
    # ss 成功执行总是返回 0，必须通过 grep -q . 校验是否有真实输出内容
    ss -lntuH "sport = :$port" 2>/dev/null | grep -q . && return 0
  elif command -v netstat >/dev/null 2>&1; then
    netstat -lntu 2>/dev/null | awk '{print $4}' | grep -qE ":${port}$" && return 0
  fi
  return 1
}

get_public_ip() {
  curl -fsSL -m 3 https://api.ipify.org 2>/dev/null || echo "YOUR_SERVER_IP"
}

# --- Base64 优雅降级转换 ---
encode_base64_urlsafe() {
  local raw_str="$1"
  local b64_str
  b64_str="$(printf '%s' "$raw_str" | base64 -w 0 2>/dev/null || printf '%s' "$raw_str" | base64 | tr -d '\n')"
  echo "$b64_str" | tr '+/' '-_' | tr -d '='
}

# --- 密码学规范生成器 (SIP022 严格校验) ---
generate_compliant_password() {
  local method="$1"
  local user_input="$2"
  local req_len=16

  if [[ "$method" == *"256"* || "$method" == *"chacha20"* ]]; then
    req_len=32
  fi

  local is_ss2022=false
  [[ "$method" == *"2022"* ]] && is_ss2022=true

  if [[ -z "$user_input" ]]; then
    openssl rand -base64 "$req_len" | tr -d '\n'
    return 0
  fi

  if [[ "$is_ss2022" == true ]]; then
    local decoded_len
    decoded_len=$(printf '%s' "$user_input" | base64 -d 2>/dev/null | wc -c || echo "0")

    if [[ "$decoded_len" -eq "$req_len" ]]; then
      echo "$user_input"
    else
      echo -e "\n\033[1;33m[安全拦截] SS2022 (${method}) 强制要求 ${req_len} 字节的固定 Base64 预共享密钥！\033[0m" >&2
      echo -e "\033[1;33m[系统动作] 检测到输入不符合 SIP022 规范，已为您自动生成高强度合规 PSK。\033[0m" >&2
      openssl rand -base64 "$req_len" | tr -d '\n'
    fi
  else
    echo "$user_input"
  fi
}

# --- Systemd 终极安全沙盒模板 ---
write_systemd_template() {
  cat > "$UNIT_PATH" <<EOF
[Unit]
Description=Shadowsocks-Rust Server (Port %i)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_USER}
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

ExecStart=${SS_BIN} -c ${CONFIG_DIR}/%i.json
Restart=on-failure
RestartSec=2
LimitNOFILE=1048576

# === 生产级内核安全沙盒隔离 ===
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=full
ProtectHome=true
ProtectControlGroups=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectClock=true

# 内存防注入
MemoryDenyWriteExecute=true
# 限制协议族
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

ReadWritePaths=${CONFIG_DIR}
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
}

# --- 精准进程状态管理 ---
stop_all_services() {
  load_configs
  for conf in "${CONFIG_FILES[@]}"; do
    local port="$(basename "$conf" .json)"
    systemctl stop "shadowsocks-rust@${port}" 2>/dev/null || true
  done
}

disable_all_services() {
  load_configs
  for conf in "${CONFIG_FILES[@]}"; do
    local port="$(basename "$conf" .json)"
    systemctl disable "shadowsocks-rust@${port}" 2>/dev/null || true
  done
}

# --- 核心状态感知型安装与更新 ---
fetch_and_install_core() {
  local target_tag="$1"
  local ss_arch="$(get_arch)"
  local release_json="$(github_api "https://api.github.com/repos/shadowsocks/shadowsocks-rust/releases/tags/${target_tag}")"
  local tar_url="$(jq -r --arg arch "$ss_arch" '.assets[]? | select(.name | test("\\." + $arch + "\\.tar\\.xz$")) | .browser_download_url' <<<"$release_json" | head -n1)"
  local tar_name="$(jq -r --arg arch "$ss_arch" '.assets[]? | select(.name | test("\\." + $arch + "\\.tar\\.xz$")) | .name' <<<"$release_json" | head -n1)"

  [[ -z "$tar_url" || "$tar_url" == "null" ]] && die "未找到匹配架构 ${ss_arch} 的下载文件！"

  local tmp_dir="$(mktemp -d)"
  log_info "正在下载内核 ${target_tag}..."
  curl -fL --retry 3 -o "${tmp_dir}/${tar_name}" "$tar_url"
  tar -C "$tmp_dir" -xJf "${tmp_dir}/${tar_name}"

  # 更新前记录活动进程
  local active_services=()
  load_configs
  for conf in "${CONFIG_FILES[@]}"; do
    local port="$(basename "$conf" .json)"
    if systemctl is-active --quiet "shadowsocks-rust@${port}"; then
      active_services+=("$port")
    fi
  done

  log_info "正在部署核心并重启服务..."
  stop_all_services
  
  install -m 0755 "${tmp_dir}/ssserver" "$SS_BIN"
  rm -rf "$tmp_dir"
  
  write_systemd_template
  chown -R "$RUN_USER:$RUN_USER" "$CONFIG_DIR"
  systemctl daemon-reload
  
  # 恢复运行的节点
  for port in "${active_services[@]}"; do
    systemctl start "shadowsocks-rust@${port}"
  done
  
  log_ok "核心部署完毕，运行状态已平滑恢复！"
}

do_install() {
  if [[ -f "$SS_BIN" ]]; then
    log_warn "核心已安装！如需升级，请使用主菜单的 [2] 更新功能。"
    return
  fi
  install_deps
  ensure_user
  log_info "正在获取最新版本信息..."
  local latest_tag="$(github_api "https://api.github.com/repos/shadowsocks/shadowsocks-rust/releases/latest" | jq -r '.tag_name // empty')"
  [[ -z "$latest_tag" || "$latest_tag" == "null" ]] && die "获取版本失败，可能是 GitHub API 速率限制，请稍后再试。"
  fetch_and_install_core "$latest_tag"
}

do_update() {
  if [[ ! -f "$SS_BIN" ]]; then
    die "未检测到核心，请先选择 [1] 安装核心！"
  fi
  install_deps
  local raw_ver="$($SS_BIN --version 2>/dev/null | awk '{print $2}')"
  local current_ver="v${raw_ver#v}"
  
  log_info "正在检查新版本..."
  local latest_tag="$(github_api "https://api.github.com/repos/shadowsocks/shadowsocks-rust/releases/latest" | jq -r '.tag_name // empty')"
  [[ -z "$latest_tag" || "$latest_tag" == "null" ]] && die "获取版本失败，请稍后再试。"

  if [[ "$current_ver" == "$latest_tag" ]]; then
    log_ok "当前本地已是最新版本 (${current_ver})，无需更新！"
    write_systemd_template
    chown -R "$RUN_USER:$RUN_USER" "$CONFIG_DIR"
    systemctl daemon-reload
    return
  fi

  log_info "发现新版本: ${C_YELLOW}${latest_tag}${C_RESET} (当前: ${current_ver})"
  read -p "是否立即进行平滑更新? [Y/n]: " choice
  if [[ -n "$choice" && ! "$choice" =~ ^[Yy]$ ]]; then return; fi
  fetch_and_install_core "$latest_tag"
}

do_uninstall() {
  echo -e "\n${C_RED}=== 危险操作警告 ===${C_RESET}"
  log_warn "此操作将彻底抹除当前服务器上的所有节点、核心程序及配置！"
  read -p "确定执行彻底卸载吗? [Y/n]: " confirm
  if [[ -n "$confirm" && ! "$confirm" =~ ^[Yy]$ ]]; then return; fi

  log_info "停止所有服务..."
  stop_all_services
  disable_all_services
  
  rm -f "$UNIT_PATH" "$SS_BIN"
  rm -rf "$CONFIG_DIR"
  systemctl daemon-reload
  userdel "$RUN_USER" 2>/dev/null || true
  
  log_ok "系统环境已完全清理干净！"
  read -p "是否顺便删除本安装脚本？[Y/n]: " del_self
  if [[ -z "$del_self" || "$del_self" =~ ^[Yy]$ ]]; then
    rm -f "$0"
    log_ok "脚本已自毁。再见！"
    exit 0
  fi
  exit 0
}

# --- 节点生成与配置下发 ---
write_node_config() {
  local port="$1" pwd="$2" method="$3" alias_name="$4"
  jq -n --arg server "0.0.0.0" --argjson server_port "$port" --arg password "$pwd" \
        --arg method "$method" --arg mode "tcp_and_udp" \
        '{ server: $server, server_port: $server_port, password: $password, method: $method, mode: $mode, timeout: 300 }' \
        > "${CONFIG_DIR}/${port}.json"
  echo "$alias_name" > "${CONFIG_DIR}/${port}.alias"
  chown "$RUN_USER:$RUN_USER" "${CONFIG_DIR}/${port}.json" "${CONFIG_DIR}/${port}.alias"
  chmod 640 "${CONFIG_DIR}/${port}.json" "${CONFIG_DIR}/${port}.alias"
}

print_ss_link() {
  local port="$1" pwd="$2" method="$3" alias_name="$4" ip="$5"
  local userinfo_b64="$(encode_base64_urlsafe "${method}:${pwd}")"
  local encoded_alias="$(jq -rn --arg x "$alias_name" '$x|@uri')"
  local link="ss://${userinfo_b64}@${ip}:${port}#${encoded_alias}"

  echo -e "\n${C_GREEN}================ 节点配置信息 ================${C_RESET}"
  echo -e " ${C_CYAN}▶ 别名: ${alias_name}${C_RESET} | 端口: ${port}"
  echo -e "     IP  : ${ip}"
  echo -e "     加密: ${method}"
  echo -e "     密码: ${pwd}"
  echo -e "     链接: ${C_GREEN}${link}${C_RESET}"
  echo -e "${C_GREEN}================================================${C_RESET}\n"
}

# --- [菜单4] 添加节点 ---
add_node() {
  [[ ! -f "$SS_BIN" ]] && die "请先安装核心！"
  echo -e "\n${C_CYAN}=== 添加新节点 ===${C_RESET}"
  
  read -p "请输入分配的端口 [1-65535]: " port
  if [[ ! "$port" =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then die "端口无效！"; fi
  if [[ -f "${CONFIG_DIR}/${port}.json" ]]; then die "该端口节点已存在！"; fi
  if check_port_occupied "$port"; then die "端口已被占用！"; fi

  read -p "请输入节点别名 (留空默认 Node-${port}): " alias_name
  alias_name=${alias_name:-Node-${port}}

  echo -e "\n${C_YELLOW}请选择加密协议 (默认 1):${C_RESET}"
  echo "  1) 2022-blake3-aes-128-gcm"
  echo "  2) 2022-blake3-aes-256-gcm"
  echo "  3) 2022-blake3-chacha20-poly1305"
  echo "  4) aes-128-gcm"
  echo "  5) aes-256-gcm"
  echo "  6) chacha20-poly1305"
  read -p "请输入序号 [1-6]: " m_choice
  
  local method="2022-blake3-aes-128-gcm"
  case "$m_choice" in
    2) method="2022-blake3-aes-256-gcm" ;;
    3) method="2022-blake3-chacha20-poly1305" ;;
    4) method="aes-128-gcm" ;;
    5) method="aes-256-gcm" ;;
    6) method="chacha20-poly1305" ;;
  esac

  read -p "请输入自定义密码 (SS2022推荐直接回车，系统将自动生成): " raw_password
  local final_password="$(generate_compliant_password "$method" "$raw_password")"

  write_node_config "$port" "$final_password" "$method" "$alias_name"
  systemctl enable --now "shadowsocks-rust@${port}" >/dev/null 2>&1
  log_ok "节点 [${alias_name}] 启动成功！"
  
  local ip="$(get_public_ip)"
  print_ss_link "$port" "$final_password" "$method" "$alias_name" "$ip"
}

# --- [菜单5] 查看节点 ---
view_nodes() {
  local show_links="${1:-false}"
  load_configs
  if [[ ${#CONFIG_FILES[@]} -eq 0 ]]; then
    echo "暂无任何节点配置。"
    return 1
  fi

  local ip=""
  [[ "$show_links" == "true" ]] && ip="$(get_public_ip)"

  echo -e "\n${C_GREEN}================ 当前节点列表 ================${C_RESET}"
  
  local idx=1
  for conf in "${CONFIG_FILES[@]}"; do
    local p="$(jq -r '.server_port' "$conf")"
    local m="$(jq -r '.method' "$conf")"
    local pwd="$(jq -r '.password' "$conf")"
    local a="Node-${p}"
    [[ -f "${CONFIG_DIR}/${p}.alias" ]] && a="$(cat "${CONFIG_DIR}/${p}.alias")"
    
    local st="${C_RED}已停止${C_RESET}"
    systemctl is-active --quiet "shadowsocks-rust@${p}" && st="${C_GREEN}运行中${C_RESET}"

    echo -e " ${C_YELLOW}[${idx}]${C_RESET} ${C_CYAN}▶ 别名: ${a}${C_RESET} | 端口: ${p} | 状态: ${st}"
    echo -e "     加密: ${m}"
    echo -e "     密码: ${pwd}"

    if [[ "$show_links" == "true" ]]; then
      local userinfo_b64="$(encode_base64_urlsafe "${m}:${pwd}")"
      local encoded_alias="$(jq -rn --arg x "$a" '$x|@uri')"
      echo -e "     链接: ${C_GREEN}ss://${userinfo_b64}@${ip}:${p}#${encoded_alias}${C_RESET}"
    fi

    if (( idx < ${#CONFIG_FILES[@]} )); then
      echo -e " ----------------------------------------------"
    fi
    ((idx++))
  done
  
  echo -e "${C_GREEN}==============================================${C_RESET}\n"
  return 0
}

# --- [菜单6] 修改节点 ---
modify_node() {
  view_nodes "false" || return
  load_configs
  [[ ${#CONFIG_FILES[@]} -eq 0 ]] && return

  read -p "请输入要修改的节点序号: " idx
  if [[ ! "$idx" =~ ^[0-9]+$ ]] || (( idx < 1 || idx > ${#CONFIG_FILES[@]} )); then
    log_warn "无效的序号！"; return
  fi

  local conf="${CONFIG_FILES[$((idx-1))]}"
  local old_port="$(jq -r '.server_port' "$conf")"
  local old_method="$(jq -r '.method' "$conf")"
  local old_pwd="$(jq -r '.password' "$conf")"
  local old_alias="Node-${old_port}"
  [[ -f "${CONFIG_DIR}/${old_port}.alias" ]] && old_alias="$(cat "${CONFIG_DIR}/${old_port}.alias")"

  echo -e "\n${C_CYAN}=== 修改节点 (当前端口: $old_port) ===${C_RESET}"
  
  read -p "新别名 (当前: $old_alias, 回车保持): " new_alias
  new_alias=${new_alias:-$old_alias}

  read -p "新端口 (当前: $old_port, 回车保持): " new_port
  new_port=${new_port:-$old_port}
  if [[ "$new_port" != "$old_port" ]]; then
    if [[ ! "$new_port" =~ ^[0-9]+$ ]] || (( new_port < 1 || new_port > 65535 )); then die "端口无效！"; fi
    if [[ -f "${CONFIG_DIR}/${new_port}.json" ]]; then die "目标端口已存在节点配置！"; fi
    if check_port_occupied "$new_port"; then die "目标端口已被系统占用！"; fi
  fi

  echo -e "\n${C_YELLOW}请选择新加密协议 (直接回车保持 $old_method):${C_RESET}"
  echo "  1) 2022-blake3-aes-128-gcm"
  echo "  2) 2022-blake3-aes-256-gcm"
  echo "  3) 2022-blake3-chacha20-poly1305"
  echo "  4) aes-128-gcm"
  echo "  5) aes-256-gcm"
  echo "  6) chacha20-poly1305"
  read -p "请输入序号 [1-6]: " m_choice
  
  local new_method="$old_method"
  case "$m_choice" in
    2) new_method="2022-blake3-aes-256-gcm" ;;
    3) new_method="2022-blake3-chacha20-poly1305" ;;
    4) new_method="aes-128-gcm" ;;
    5) new_method="aes-256-gcm" ;;
    6) new_method="chacha20-poly1305" ;;
    1) new_method="2022-blake3-aes-128-gcm" ;;
  esac

  echo ""
  read -p "请输入新密码 (回车保持原样, 输入 r 强制重新生成): " pwd_input
  local final_pwd="$old_pwd"
  
  if [[ "$pwd_input" == "r" || "$pwd_input" == "R" ]]; then
    final_pwd="$(generate_compliant_password "$new_method" "")"
    log_info "已执行强制重置，自动生成全新合规密钥"
  elif [[ -n "$pwd_input" ]]; then
    final_pwd="$(generate_compliant_password "$new_method" "$pwd_input")"
  elif [[ "$new_method" != "$old_method" ]]; then
    log_info "检测到协议变更，正在对您的旧密码执行合规性安全检查..."
    final_pwd="$(generate_compliant_password "$new_method" "$old_pwd")"
  fi

  if [[ "$new_port" != "$old_port" ]]; then
    systemctl disable --now "shadowsocks-rust@${old_port}" >/dev/null 2>&1 || true
    rm -f "${CONFIG_DIR}/${old_port}.json" "${CONFIG_DIR}/${old_port}.alias"
  fi

  write_node_config "$new_port" "$final_pwd" "$new_method" "$new_alias"
  systemctl daemon-reload
  
  if [[ "$new_port" == "$old_port" ]]; then
    systemctl reload-or-restart "shadowsocks-rust@${new_port}"
  else
    systemctl enable --now "shadowsocks-rust@${new_port}" >/dev/null 2>&1
  fi
  
  log_ok "节点配置修改成功，服务已重新加载！"
  local ip="$(get_public_ip)"
  print_ss_link "$new_port" "$final_pwd" "$new_method" "$new_alias" "$ip"
}

# --- [菜单7] 删除节点 ---
remove_node() {
  view_nodes "false" || return
  load_configs
  [[ ${#CONFIG_FILES[@]} -eq 0 ]] && return

  read -p "请输入要删除的节点序号: " idx
  if [[ ! "$idx" =~ ^[0-9]+$ ]] || (( idx < 1 || idx > ${#CONFIG_FILES[@]} )); then
    log_warn "无效的序号！"; return
  fi

  local conf="${CONFIG_FILES[$((idx-1))]}"
  local port="$(jq -r '.server_port' "$conf")"

  systemctl disable --now "shadowsocks-rust@${port}" >/dev/null 2>&1 || true
  rm -f "$conf" "${CONFIG_DIR}/${port}.alias"
  log_ok "节点 (端口: $port) 已被彻底删除。"
}

# --- 菜单主循环 ---
main_menu() {
  while true; do
    local status_text="${C_RED}未安装${C_RESET}"
    if [[ -f "$SS_BIN" ]]; then
      local raw_ver="$($SS_BIN --version 2>/dev/null | awk '{print $2}')"
      status_text="${C_GREEN}已安装 (v${raw_ver#v})${C_RESET}"
    fi

    echo -e "\n${C_BLUE}=== Shadowsocks-Rust 终极安全生产面板 ===${C_RESET} (${C_CYAN}${SCRIPT_VERSION}${C_RESET})"
    echo -e " 核心状态: ${status_text}"
    echo -e "${C_GREEN}=================================================${C_RESET}"
    echo -e " ${C_YELLOW}1.${C_RESET} 安装 Shadowsocks-Rust 核心"
    echo -e " ${C_YELLOW}2.${C_RESET} 更新 Shadowsocks-Rust 核心"
    echo -e " ${C_YELLOW}3.${C_RESET} 彻底卸载面板及服务"
    echo -e "-------------------------------------------------"
    echo -e " ${C_YELLOW}4.${C_RESET} 新建节点"
    echo -e " ${C_YELLOW}5.${C_RESET} 查看节点"
    echo -e " ${C_YELLOW}6.${C_RESET} 修改节点"
    echo -e " ${C_YELLOW}7.${C_RESET} 删除节点"
    echo -e "-------------------------------------------------"
    echo -e " ${C_YELLOW}0.${C_RESET} 退出"
    echo -e "${C_GREEN}=================================================${C_RESET}"
    
    read -p "请输入选项 [0-7]: " choice
    case "$choice" in
      1) do_install ;;
      2) do_update ;;
      3) do_uninstall ;;
      4) add_node ;;
      5) view_nodes "true" ;;
      6) modify_node ;;
      7) remove_node ;;
      0) exit 0 ;;
      *) log_warn "无效的输入，请重试。" ;;
    esac
    read -p "按回车键返回主菜单..."
  done
}

# --- 入口 ---
require_root
main_menu
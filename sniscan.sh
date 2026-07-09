#!/usr/bin/env bash
#
# sniscan.sh — XTLS-Reality SNI 域名猎手（交互式菜单版） v1.1
# 集成：扫描器调用 -> openssl 验证（自动标注 protocol/curve/cert） -> IP/Geo/ASN 注释 -> 自动过滤与优先级排序
# 依赖：curl, openssl, coreutils (awk/sed/grep/xargs), dig/getent/host/nslookup(任选其一)
# 用法：bash sniscan.sh
#
set -uo pipefail

# ────────────────────────────── 基础配置 ──────────────────────────────
SNISCAN_HOME="${SNISCAN_HOME:-$HOME/.sniscan}"
CONF_FILE="$SNISCAN_HOME/config"
FAV_FILE="$SNISCAN_HOME/favorites.csv"
RESULT_DIR="$SNISCAN_HOME/results"
LOG_FILE="$SNISCAN_HOME/sniscan.log"
BIN_PATH="$SNISCAN_HOME/RealiTLScanner"
# raw URL 用于脚本自我更新
SELF_URL="https://raw.githubusercontent.com/moonny281/Reality-sni-scanner/main/sniscan.sh"

mkdir -p "$SNISCAN_HOME" "$RESULT_DIR"
touch "$LOG_FILE"
[ -f "$FAV_FILE" ] || echo "domain,port,source_range,note,added_at" > "$FAV_FILE"

# 默认参数（可在设置菜单中修改并持久化到 CONF_FILE）
DEFAULT_PORT=443
DEFAULT_THREADS=50
DEFAULT_TIMEOUT=5
ADJACENT_RANGE=2          # 级别三：前后各扩展多少个 C 段
BLACKLIST_KEYWORDS="vps,host,hosting,proxy,cloud,server,cdn,node,dns,mail,ns1,ns2,api,ssl,vpn,relay,edge,cache,static,storage,backup"
BLACKLIST_TLDS="xyz,top,club,online,work,live,icu,shop,vip,fun"
BIG_PROVIDERS="cloudflare,akamai,amazonaws,googleusercontent,google,microsoft,azure,fastly,alicdn,aliyun,tencent,apple,facebook,fbcdn"

[ -f "$CONF_FILE" ] && source "$CONF_FILE"

save_config() {
  cat > "$CONF_FILE" <<EOF
DEFAULT_PORT=$DEFAULT_PORT
DEFAULT_THREADS=$DEFAULT_THREADS
DEFAULT_TIMEOUT=$DEFAULT_TIMEOUT
ADJACENT_RANGE=$ADJACENT_RANGE
BLACKLIST_KEYWORDS="$BLACKLIST_KEYWORDS"
BLACKLIST_TLDS="$BLACKLIST_TLDS"
BIG_PROVIDERS="$BIG_PROVIDERS"
EOF
}

# ────────────────────────────── 配色 / 日志 / 工具 ──────────────────────────────
C_RESET="\033[0m"; C_DIM="\033[2m"
C_GREEN="\033[1;32m"; C_YELLOW="\033[1;33m"; C_ORANGE="\033[1;38;5;208m"
C_RED="\033[1;31m"; C_BLUE="\033[1;36m"; C_BOLD="\033[1m"; C_GRAY="\033[0;37m"

log()  { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >> "$LOG_FILE"; }
pause(){ echo; read -rp "  按回车键返回菜单..." _; }
ok()   { echo -e "${C_GREEN}✔${C_RESET} $*"; }
warn() { echo -e "${C_YELLOW}⚠${C_RESET} $*"; }
err()  { echo -e "${C_RED}✘${C_RESET} $*"; }

# ────────────────────────────── 依赖 / 扫描器安装 ──────────────────────────────
ensure_scanner() {
  if [ -x "$BIN_PATH" ]; then return 0; fi
  echo -e "${C_DIM}未检测到 RealiTLScanner，正在自动下载最新发布版本...${C_RESET}"
  local arch; arch=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
  local url
  # 通过 GitHub Releases API 自动获取适合平台的发行资产下载链接
  url=$(curl -s "https://api.github.com/repos/XTLS/RealiTLScanner/releases/latest" \
        | grep "browser_download_url" | grep "$arch" | head -n1 | cut -d '"' -f4)
  if [ -z "$url" ]; then
    err "无法获取 RealiTLScanner 的下载地址，请检查网络或 GitHub API 访问是否受限"
    return 1
  fi
  if ! curl -fsSL "$url" -o "$BIN_PATH"; then
    err "下载 RealiTLScanner 失败：$url"
    return 1
  fi
  chmod +x "$BIN_PATH"
  ok "RealiTLScanner 安装完成 → $BIN_PATH"
  log "installed scanner from $url"

  # 尝试将脚本安装为系统命令 /usr/local/bin/sniscan（需要 sudo）
  if [ ! -f /usr/local/bin/sniscan ]; then
    echo -e "${C_DIM}尝试将 sniscan 安装为系统命令 /usr/local/bin/sniscan（需要 sudo 权限）...${C_RESET}"
    if [ -w /usr/local/bin ]; then
      if cp "$0" /usr/local/bin/sniscan && chmod +x /usr/local/bin/sniscan; then
        ok "已安装：/usr/local/bin/sniscan"
      else
        warn "复制到 /usr/local/bin 失败，请手动运行：sudo cp \"$0\" /usr/local/bin/sniscan && sudo chmod +x /usr/local/bin/sniscan"
      fi
    elif command -v sudo >/dev/null 2>&1; then
      warn "将使用 sudo 执行安装命令，可能会提示输入密码"
      if sudo cp "$0" /usr/local/bin/sniscan && sudo chmod +x /usr/local/bin/sniscan; then
        ok "已使用 sudo 安装：/usr/local/bin/sniscan"
      else
        warn "sudo 安装失败，请手动运行：sudo cp \"$0\" /usr/local/bin/sniscan && sudo chmod +x /usr/local/bin/sniscan"
      fi
    else
      warn "无法自动安装到 /usr/local/bin（缺少写权限和 sudo）。请手动运行：sudo cp \"$0\" /usr/local/bin/sniscan && sudo chmod +x /usr/local/bin/sniscan"
    fi
  else
    ok "/usr/local/bin/sniscan 已存在，保留原有文件"
  fi

  # 启动菜单提示
  echo
  echo -e "${C_BOLD}安装完成：${C_RESET}要再次打开 sniscan 交互式菜单，运行："
  echo -e "  ${C_GREEN}./sniscan.sh${C_RESET}  （在脚本所在目录）"
  echo -e "  ${C_GREEN}$SNISCAN_HOME/sniscan.sh${C_RESET}  （放到用户目录后）"
  echo -e "  或将脚本安装为系统命令：${C_YELLOW}sudo cp \"$0\" /usr/local/bin/sniscan && sudo chmod +x /usr/local/bin/sniscan${C_RESET}"
  echo -e "  然后可直接运行：${C_GREEN}sniscan${C_RESET}"
  echo
}

get_public_ip() {
  curl -s --max-time 5 ipinfo.io/ip 2>/dev/null || echo "获取失败"
}

get_asn_info() {
  curl -s --max-time 5 "https://ipinfo.io/${1}/org" 2>/dev/null || echo "N/A"
}

# ────────────────────────────── 输入校验 ──────────────────────────────
valid_cidr() {
  [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[1-2][0-9]|3[0-2]))?$ ]] || return 1
  local ip="${1%%/*}"
  IFS='.' read -r a b c d <<< "$ip"
  for o in "$a" "$b" "$c" "$d"; do
    [ "$o" -ge 0 ] && [ "$o" -le 255 ] || return 1
  done
  return 0
}

valid_int() { [[ "$1" =~ ^[0-9]+$ ]]; }

# ────────────────────────────── 扫描核心（调用外部 scanner）──────────────────────────────
# run_scan <cidr> <port> <threads> <timeout> <label>
run_scan() {
  local cidr="$1" port="$2" threads="$3" timeout="$4" label="$5"
  ensure_scanner || return 1
  local ts; ts=$(date '+%Y%m%d_%H%M%S')
  local safe_cidr; safe_cidr=$(echo "$cidr" | tr '/.' '__')
  local out="$RESULT_DIR/${ts}_${label}_${safe_cidr}.csv"

  echo -e "${C_DIM}────────────────────────────────────────${C_RESET}"
  echo -e "  网段:   ${C_BOLD}$cidr${C_RESET}"
  echo -e "  端口/线程/超时: $port / $threads / ${timeout}s"
  echo -e "  结果文件: $(basename "$out")"
  echo -e "${C_DIM}────────────────────────────────────────${C_RESET}"

  "$BIN_PATH" -addr "$cidr" -port "$port" -thread "$threads" -timeout "$timeout" -out "$out"
  log "scan cidr=$cidr port=$port threads=$threads timeout=$timeout out=$out"

  if [ -s "$out" ]; then
    local n; n=$(wc -l < "$out" | tr -d ' ')
    ok "扫描完成，命中 $n 条 → $out"
    # 自动增强并过滤（替代原先的交互式二次验证）
    enrich_and_filter_results "$out"
    # 然后再做关键词/大厂/TLD 排雷（保留旧有规则）
    filter_result "${out%.csv}_filtered.csv"
  else
    warn "本次未扫描到任何可用结果（网段可能全部无 443 服务或超时）"
  fi
}

# ────────────────────────────── 级别一：精确狙击 ──────────────────────────────
level_precise() {
  echo -e "${C_GREEN}🟢 精��狙击模式${C_RESET}  — 输入你已确认干净的特定 C 段"
  read -rp "  目标 CIDR（如 45.192.150.0/24）: " cidr
  valid_cidr "$cidr" || { err "CIDR 格式不合法"; pause; return; }
  read -rp "  端口 [默认 $DEFAULT_PORT]: " port; port=${port:-$DEFAULT_PORT}
  read -rp "  线程 [默认 $DEFAULT_THREADS]: " th; th=${th:-$DEFAULT_THREADS}
  read -rp "  超时秒 [默认 $DEFAULT_TIMEOUT]: " to; to=${to:-$DEFAULT_TIMEOUT}
  run_scan "$cidr" "$port" "$th" "$to" "precise"
  pause
}

# ────────────────────────────── 级别二：本命C段 ──────────────────────────────
level_home() {
  echo -e "${C_YELLOW}🟡 本命 C 段模式${C_RESET}  — 自动识别本机 IP 所在 /24"
  local ip; ip=$(get_public_ip)
  [ "$ip" = "获取失败" ] && { err "无法获取公网 IP，请检查网络"; pause; return; }
  local cidr; cidr=$(echo "$ip" | awk -F. '{print $1"."$2"."$3".0/24"}')
  echo "  本机 IP : $ip"
  echo "  所属 ASN: $(get_asn_info "$ip")"
  echo "  扫描网段: $cidr"
  run_scan "$cidr" "$DEFAULT_PORT" "$DEFAULT_THREADS" "$DEFAULT_TIMEOUT" "home"
  pause
}

# ────────────────────────────── 级别三：相邻扩容 ──────────────────────────────
level_adjacent() {
  echo -e "${C_ORANGE}🟠 相邻 C 段扩容模式${C_RESET}  — 扫描本机 C 段前后各 N 个网段"
  local ip; ip=$(get_public_ip)
  [ "$ip" = "获取失败" ] && { err "无法获取公网 IP"; pause; return; }
  read -rp "  向前/向后各扩展几个 C 段 [默认 $ADJACENT_RANGE]: " rng
  rng=${rng:-$ADJACENT_RANGE}
  valid_int "$rng" || { err "必须是数字"; pause; return; }

  IFS='.' read -r a b c d <<< "$ip"
  echo "  本机 IP : $ip  （中心网段 $a.$b.$c.0/24，共扩展 $((rng*2+1)) 段 / $(( (rng*2+1)*256 )) 个 IP）"
  read -rp "  端口 [默认 $DEFAULT_PORT]: " port; port=${port:-$DEFAULT_PORT}
  read -rp "  线程 [默认 $DEFAULT_THREADS]: " th; th=${th:-$DEFAULT_THREADS}
  read -rp "  超时秒 [默认 $DEFAULT_TIMEOUT]: " to; to=${to:-$DEFAULT_TIMEOUT}

  ensure_scanner || { pause; return; }
  local ts; ts=$(date '+%Y%m%d_%H%M%S')
  local merged="$RESULT_DIR/${ts}_adjacent_${a}_${b}_${c}.csv"
  : > "$merged"

  for i in $(seq -"$rng" "$rng"); do
    local target=$((c + i))
    [ "$target" -lt 0 ] || [ "$target" -gt 255 ] && continue
    local seg="$a.$b.$target.0/24"
    echo -e "${C_DIM}  → 扫描 $seg ...${C_RESET}"
    "$BIN_PATH" -addr "$seg" -port "$port" -thread "$th" -timeout "$to" -out "$RESULT_DIR/tmp_seg_${target}.csv"
    [ -f "$RESULT_DIR/tmp_seg_${target}.csv" ] && cat "$RESULT_DIR/tmp_seg_${target}.csv" >> "$merged" && rm -f "$RESULT_DIR/tmp_seg_${target}.csv"
  done

  log "adjacent scan center=$a.$b.$c range=$rng out=$merged"
  if [ -s "$merged" ]; then
    ok "扩容扫描完成，合并结果 → $merged（共 $(wc -l < "$merged" | tr -d ' ') 条）"
    enrich_and_filter_results "$merged"
    filter_result "${merged%.csv}_filtered.csv"
  else
    warn "未扫描到任何结果"
  fi
  pause
}

# (其余脚本内容保持不变，略...)

# ────────────────────────────── 主菜单 ──────────────────────────────
main_menu() {
  while true; do
    clear
    local ip; ip=$(get_public_ip)
    local nres; nres=$(ls "$RESULT_DIR"/*.csv 2>/dev/null | wc -l | tr -d ' ')
    local nfav; nfav=$(( $(wc -l < "$FAV_FILE" 2>/dev/null || echo 1) - 1 ))

    echo -e "${C_BOLD}╔════════════════════════════════════════════╗${C_RESET}"
    echo -e "${C_BOLD}║      🛰️  XTLS-Reality SNI 域名猎手 v1.1      ║${C_RESET}"
    echo -e "${C_BOLD}╠════════════════════════════════════════════╣${C_RESET}"
    printf  "  本机 IP: %-20s 扫描记录: %-3s 份\n" "$ip" "$nres"
    printf  "  收藏域名: %-19s 日志: %s\n" "$nfav 个" "$LOG_FILE"
    echo -e "${C_BOLD}╠════════════════════════════════════════════╣${C_RESET}"
    echo -e "  ${C_GREEN}[1]${C_RESET} 🟢 精确狙击   - 指定 CIDR 扫描"
    echo -e "  ${C_YELLOW}[2]${C_RESET} 🟡 本命 C 段  - 自动扫描本机所在网段"
    echo -e "  ${C_ORANGE}[3]${C_RESET} 🟠 相邻扩容   - 扫描前后 N 个 C 段"
    echo -e "  ${C_RED}[4]${C_RESET} 🔴 B 段轰炸   - 全 B 段扫描（高危）"
    echo -e "  ${C_BLUE}[5]${C_RESET} 🔧 自定义扫描 - 手动指定参数"
    echo -e "  ${C_BLUE}[6]${C_RESET} 📂 批量扫描   - 从文件读取网段列表"
    echo -e "  ${C_DIM}  ────────────────────────────────────────────${C_RESET}"
    echo -e "  [7] 📊 结果管理   [8] 🔍 TLS 验证   [9] ⭐ 收藏夹"
    echo -e "  [s] ⚙️  设置       [u] ⬆️  更新脚本   [0] 🚪 退出"
    echo -e "${C_BOLD}╚════════════════════════════════════════════╝${C_RESET}"
    read -rp "  请选择功能: " choice

    case "$choice" in
      1) level_precise ;;
      2) level_home ;;
      3) level_adjacent ;;
      4) level_bbomb ;;
      5) level_custom ;;
      6) level_batch ;;
      7) menu_results ;;
      8) menu_tls_check ;;
      9) menu_favorites ;;
      s|S) menu_settings ;;
      u|U) self_update ;;
      0) echo "  再见 👋"; exit 0 ;;
      *) warn "无效选择" ; sleep 1 ;;
    esac
  done
}

main_menu

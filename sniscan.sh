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
SELF_URL="https://raw.githubusercontent.com/YOUR_GH_USER/sniscan/main/sniscan.sh"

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
  echo -e "${C_DIM}未检测到 RealiTLScanner，正在自动下载...${C_RESET}"
  local arch; arch=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
  local url
  url=$(curl -s https://api.github.com/repos/XTLS/RealiTLScanner/releases/latest \
        | grep browser_download_url | grep "$arch" | head -n1 | cut -d '"' -f4)
  if [ -z "$url" ]; then
    err "无法获取下载地址，请检查网络（GitHub API 访问）"
    return 1
  fi
  if ! curl -fsSL "$url" -o "$BIN_PATH"; then
    err "下载失败：$url"
    return 1
  fi
  chmod +x "$BIN_PATH"
  ok "RealiTLScanner 安装完成 → $BIN_PATH"
  log "installed scanner from $url"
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
  echo -e "${C_GREEN}🟢 精确狙击模式${C_RESET}  — 输入你已确认干净的特定 C 段"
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

# ────────────────────────────── 级别四：B段轰炸 ──────────────────────────────
level_bbomb() {
  echo -e "${C_RED}🔴 全站 B 段地毯式轰炸${C_RESET}  — ⚠️ 高危操作，65536 个 IP"
  warn "极易触发主机商风控，导致封 25 端口甚至停机，仅建议在防滥用宽松的机房使用"
  local ip; ip=$(get_public_ip)
  local cidr; cidr=$(echo "$ip" | awk -F. '{print $1"."$2".0.0/16"}')
  echo "  本机 IP : $ip"
  echo "  扫描网段: $cidr  （65536 个 IP，可能耗时较长）"
  read -rp "  确认继续请输入 CONFIRM: " c
  [ "$c" != "CONFIRM" ] && { warn "已取消"; pause; return; }
  read -rp "  线程 [默认 100]: " th; th=${th:-100}
  read -rp "  超时秒 [默认 $DEFAULT_TIMEOUT]: " to; to=${to:-$DEFAULT_TIMEOUT}
  run_scan "$cidr" "$DEFAULT_PORT" "$th" "$to" "bbomb"
  pause
}

# ────────────────────────────── 级别五：自定义扫描 ──────────────────────────────
level_custom() {
  echo -e "${C_BLUE}🔧 自定义扫描${C_RESET}  — 手动指定网段/端口/线程/超时"
  read -rp "  目标 CIDR 或单 IP: " cidr
  valid_cidr "$cidr" || { err "格式不合法"; pause; return; }
  read -rp "  端口 [默认 $DEFAULT_PORT]: " port; port=${port:-$DEFAULT_PORT}
  read -rp "  线程 [默认 $DEFAULT_THREADS]: " th; th=${th:-$DEFAULT_THREADS}
  read -rp "  超时秒 [默认 $DEFAULT_TIMEOUT]: " to; to=${to:-$DEFAULT_TIMEOUT}
  run_scan "$cidr" "$port" "$th" "$to" "custom"
  pause
}

# ────────────────────────────── 级别六：批量扫描 ──────────────────────────────
level_batch() {
  echo -e "${C_BLUE}📂 批量扫描${C_RESET}  — 从文件读取多个网段，每行一个 CIDR"
  read -rp "  网段列表文件路径: " f
  [ -f "$f" ] || { err "文件不存在"; pause; return; }
  ensure_scanner || { pause; return; }
  local ts; ts=$(date '+%Y%m%d_%H%M%S')
  local merged="$RESULT_DIR/${ts}_batch.csv"
  : > "$merged"
  local total; total=$(grep -cve '^\s*$' "$f")
  local i=0
  while IFS= read -r line; do
    line=$(echo "$line" | xargs)
    [ -z "$line" ] && continue
    valid_cidr "$line" || { warn "跳过无效行: $line"; continue; }
    i=$((i+1))
    echo -e "${C_DIM}  [$i/$total] 扫描 $line ...${C_RESET}"
    "$BIN_PATH" -addr "$line" -port "$DEFAULT_PORT" -thread "$DEFAULT_THREADS" -timeout "$DEFAULT_TIMEOUT" -out "$RESULT_DIR/tmp_batch.csv"
    [ -f "$RESULT_DIR/tmp_batch.csv" ] && cat "$RESULT_DIR/tmp_batch.csv" >> "$merged" && rm -f "$RESULT_DIR/tmp_batch.csv"
  done < "$f"
  ok "批量扫描完成 → $merged（共 $(wc -l < "$merged" | tr -d ' ') 条）"
  enrich_and_filter_results "$merged"
  filter_result "${merged%.csv}_filtered.csv"
  log "batch scan file=$f out=$merged"
  pause
}


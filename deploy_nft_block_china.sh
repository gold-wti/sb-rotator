#!/usr/bin/env bash
# ==============================================================================
# 脚本名称: deploy_nft_block_china.sh
# 适用场景: 境外代理节点 (V2Ray / Xray / Sing-box / Shadowsocks / Clash / WireGuard 等)
# 核心功能:
#   1. 阻止本机主动访问中国大陆目标 IP (table inet geo_block, Outbound/Forward 阻断)
#   2. 绝对不影响国内客户端连入本机 (Inbound 完全放行，支持中国 IP 连入代理与 SSH)
#   3. 集成「单用户蓄水池令牌桶 + HTB/CAKE 分层限速」(table inet proxy_qos, priority -150)
#   4. 集成「防滥用安全盾」(table inet anti_abuse, priority -10):
#      - 全封邮件端口(25/465/587/2525)、阻断云元数据与私有内网 SSRF、封禁高危渗透/数据库/BT端口
#      - 敏感运维端口(22/3389/5900)支持开发者兼容限频或全封；宽松单目标 SYN/扫描/UDP 限频 + 审计日志
#   5. 三大模块独立 nftables 表与 systemd 服务，彻底解耦、零冲突、互不覆盖
# ==============================================================================

set -euo pipefail

# 终端色彩定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

# 关键目录与文件配置
INSTALL_DIR="/etc/geo-block"
CONFIG_FILE="${INSTALL_DIR}/config.env"
IPV4_CACHE_FILE="${INSTALL_DIR}/china_ipv4.zone"
IPV6_CACHE_FILE="${INSTALL_DIR}/china_ipv6.zone"
WHITELIST_IPV4_FILE="${INSTALL_DIR}/whitelist_ipv4.txt"
WHITELIST_IPV6_FILE="${INSTALL_DIR}/whitelist_ipv6.txt"

CORE_SCRIPT="/usr/local/bin/geo-block-update.sh"
CLI_LINK="/usr/local/bin/geo-block"

SYSTEMD_RESTORE_SERVICE="/etc/systemd/system/geo-block.service"
SYSTEMD_UPDATE_SERVICE="/etc/systemd/system/geo-block-update.service"
SYSTEMD_UPDATE_TIMER="/etc/systemd/system/geo-block-update.timer"

# 蓄水池限速 (proxy_qos + HTB/CAKE) 独立目录与服务 (与 geo_block 彻底解耦)
QOS_DIR="/etc/proxy-qos"
QOS_CONFIG_FILE="${QOS_DIR}/qos.env"
QOS_NFT_FILE="${QOS_DIR}/proxy_qos.nft"
QOS_CORE_SCRIPT="/usr/local/bin/proxy-qos-ctl.sh"
QOS_CLI_LINK="/usr/local/bin/proxy-qos"
QOS_SYSTEMD_SERVICE="/etc/systemd/system/proxy-qos.service"
QOS_MODULES_FILE="/etc/modules-load.d/99-proxy-qos.conf"

# 防滥用安全盾 (anti_abuse) 独立目录与服务 (与 geo_block、proxy_qos 彻底解耦)
ABUSE_DIR="/etc/anti-abuse"
ABUSE_CONFIG_FILE="${ABUSE_DIR}/abuse.env"
ABUSE_NFT_FILE="${ABUSE_DIR}/anti_abuse.nft"
ABUSE_WHITELIST_IPV4="${ABUSE_DIR}/whitelist_ipv4.txt"
ABUSE_WHITELIST_IPV6="${ABUSE_DIR}/whitelist_ipv6.txt"
ABUSE_WHITELIST_PORTS="${ABUSE_DIR}/whitelist_ports.txt"
ABUSE_CORE_SCRIPT="/usr/local/bin/anti-abuse-ctl.sh"
ABUSE_CLI_LINK="/usr/local/bin/anti-abuse"
ABUSE_SYSTEMD_SERVICE="/etc/systemd/system/anti-abuse.service"

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1" >&2
}

log_title() {
    echo -e "\n${CYAN}================================================================${NC}"
    echo -e "${CYAN}  $1${NC}"
    echo -e "${CYAN}================================================================${NC}\n"
}

# 1. 权限检查
check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_error "本脚本需要 root 权限，请使用 'sudo bash $0' 运行。"
        exit 1
    fi
}

# 2. 检查安装与运行状态辅助函数
is_installed() {
    if [[ -f "${CORE_SCRIPT}" && -f "${SYSTEMD_RESTORE_SERVICE}" ]]; then
        return 0
    else
        return 1
    fi
}

is_running() {
    if command -v nft >/dev/null 2>&1 && nft list table inet geo_block >/dev/null 2>&1; then
        return 0
    else
        return 1
    fi
}

is_qos_installed() {
    if [[ -f "${QOS_CORE_SCRIPT}" && -f "${QOS_CONFIG_FILE}" && -f "${QOS_SYSTEMD_SERVICE}" ]]; then
        return 0
    else
        return 1
    fi
}

is_qos_running() {
    if command -v nft >/dev/null 2>&1 && nft list table inet proxy_qos >/dev/null 2>&1; then
        return 0
    else
        return 1
    fi
}

is_abuse_installed() {
    if [[ -f "${ABUSE_CORE_SCRIPT}" && -f "${ABUSE_CONFIG_FILE}" && -f "${ABUSE_SYSTEMD_SERVICE}" ]]; then
        return 0
    else
        return 1
    fi
}

is_abuse_running() {
    if command -v nft >/dev/null 2>&1 && nft list table inet anti_abuse >/dev/null 2>&1; then
        return 0
    else
        return 1
    fi
}

# 3. 安装依赖包
install_dependencies() {
    log_info "正在检查并安装必要系统依赖 (nftables, curl, systemd, gawk, iproute2)..."

    if command -v nft >/dev/null 2>&1 && command -v curl >/dev/null 2>&1 && command -v gawk >/dev/null 2>&1 && command -v tc >/dev/null 2>&1; then
        log_info "核心依赖 (nft, curl, gawk, tc) 已全部就绪，跳过包管理器安装。"
        if systemctl is-enabled nftables >/dev/null 2>&1; then
            log_info "系统原生 nftables 服务已激活。"
        else
            systemctl enable nftables >/dev/null 2>&1 || true
        fi
        return 0
    fi

    if command -v apt-get >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq || true
        apt-get install -y -qq nftables curl gawk iproute2 || {
            log_error "apt-get 安装依赖失败，请检查网络或软件源。"
            exit 1
        }
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y -q nftables curl gawk iproute || {
            log_error "dnf 安装依赖失败。"
            exit 1
        }
    elif command -v yum >/dev/null 2>&1; then
        yum install -y -q nftables curl gawk iproute || {
            log_error "yum 安装依赖失败。"
            exit 1
        }
    elif command -v pacman >/dev/null 2>&1; then
        pacman -Sy --noconfirm --needed nftables curl gawk iproute2 || {
            log_error "pacman 安装依赖失败。"
            exit 1
        }
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache nftables curl gawk iproute2 || {
            log_error "apk 安装依赖失败。"
            exit 1
        }
    else
        log_warn "未识别到已知包管理器，直接检查 nftables 与 curl 命令..."
        if ! command -v nft >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
            log_error "系统中未检测到 nftables 或 curl，请先手动安装。"
            exit 1
        fi
    fi

    if systemctl is-enabled nftables >/dev/null 2>&1; then
        log_info "系统原生 nftables 服务已激活。"
    else
        systemctl enable nftables >/dev/null 2>&1 || true
    fi
    log_info "依赖组件检测与安装完成。"
}

# 4. 创建配置与工作目录
setup_directories() {
    log_info "初始化配置目录: ${INSTALL_DIR}"
    mkdir -p "${INSTALL_DIR}"
    chmod 750 "${INSTALL_DIR}"

    cat << 'EOF' > "${CONFIG_FILE}"
# /etc/geo-block/config.env
# 境外代理节点专用配置：阻断出站中国目标 IP

# 阻断动作: reject (推荐，TCP 立即返回 RST，UDP 返回不可达，客户端不卡死等待) 或 drop (静默丢弃)
BLOCK_ACTION="reject"

# IPv4 源 (基于中国大陆真实运营商 BGP 路由，避免误杀腾讯/阿里/字节海外机房 IP)
IPV4_URLS=(
    "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt"
    "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt"
    "https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt"
)

# IPv6 源 (优先使用中国大陆真实运营商 BGP 路由，ipdeny 仅作兜底备选)
IPV6_URLS=(
    "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt"
    "https://www.ipdeny.com/ipv6/ipaddresses/blocks/cn.zone"
)

# 最小有效条目数阈值 (避免拉取异常导致清空规则)
MIN_IPV4_LINES=500
MIN_IPV6_LINES=100

# 下载超时时间 (秒)
CURL_TIMEOUT=25
EOF
    chmod 640 "${CONFIG_FILE}"

    touch "${WHITELIST_IPV4_FILE}"
    touch "${WHITELIST_IPV6_FILE}"
    chmod 640 "${WHITELIST_IPV4_FILE}" "${WHITELIST_IPV6_FILE}"

    # 自动探测并将 /etc/resolv.conf 中的 DNS 写入白名单，防止国内 DNS 导致解析中断
    if [[ -f /etc/resolv.conf ]]; then
        local dns_ips
        dns_ips=$(grep -E '^[[:space:]]*nameserver' /etc/resolv.conf | awk '{print $2}' || true)
        for dns in $dns_ips; do
            if [[ "$dns" =~ : ]]; then
                if ! grep -qF "$dns" "${WHITELIST_IPV6_FILE}"; then
                    echo "$dns" >> "${WHITELIST_IPV6_FILE}"
                    log_info "已自动将系统当前 DNS ($dns) 加入 IPv6 白名单，确保域名解析畅通。"
                fi
            elif [[ "$dns" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
                if ! grep -qF "$dns" "${WHITELIST_IPV4_FILE}"; then
                    echo "$dns" >> "${WHITELIST_IPV4_FILE}"
                    log_info "已自动将系统当前 DNS ($dns) 加入 IPv4 白名单，确保域名解析畅通。"
                fi
            fi
        done
    fi
}

# 5. 生成核心控制脚本 (/usr/local/bin/geo-block-update.sh)
create_core_script() {
    log_info "生成核心控制脚本: ${CORE_SCRIPT}"

    cat << 'EOF' > "${CORE_SCRIPT}"
#!/usr/bin/env bash
# ==============================================================================
# geo-block-update.sh - 代理节点专用: 仅阻止本机/转发流量访问中国目标
# ==============================================================================

set -euo pipefail

INSTALL_DIR="/etc/geo-block"
CONFIG_FILE="${INSTALL_DIR}/config.env"
IPV4_CACHE_FILE="${INSTALL_DIR}/china_ipv4.zone"
IPV6_CACHE_FILE="${INSTALL_DIR}/china_ipv6.zone"
WHITELIST_IPV4_FILE="${INSTALL_DIR}/whitelist_ipv4.txt"
WHITELIST_IPV6_FILE="${INSTALL_DIR}/whitelist_ipv6.txt"

if [[ -f "${CONFIG_FILE}" ]]; then
    # shellcheck source=/dev/null
    source "${CONFIG_FILE}"
else
    echo "[ERROR] 配置文件 ${CONFIG_FILE} 不存在！" >&2
    exit 1
fi

BLOCK_ACTION="${BLOCK_ACTION:-reject}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# 初始化基础表结构 (table inet geo_block)
init_base_table() {
    # 策略架构:
    # 1. 绝不创建 input 过滤链: 保证国内客户端连接代理端口及 SSH 畅通无阻
    # 2. output 链:
    #    - ct state established,related: 放行发回给客户端的回程数据包
    #    - ip daddr @china_ipv4: 阻止本机主动连接中国境内目标
    # 3. forward 链: 阻止经本机转发往中国目标的流量 (针对 TUN/WireGuard 等模式)
    # 原子清空已有链规则后再重建，避免重复执行/定时更新时规则叠加
    {
        if nft list chain inet geo_block output >/dev/null 2>&1; then
            echo "flush chain inet geo_block output"
        fi
        if nft list chain inet geo_block forward >/dev/null 2>&1; then
            echo "flush chain inet geo_block forward"
        fi
        cat << 'NFT_BASE'
table inet geo_block {
    set whitelist_ipv4 {
        type ipv4_addr
        flags interval
    }

    set whitelist_ipv6 {
        type ipv6_addr
        flags interval
    }

    set china_ipv4 {
        type ipv4_addr
        flags interval
    }

    set china_ipv6 {
        type ipv6_addr
        flags interval
    }

    chain output {
        type filter hook output priority filter; policy accept;

        # 1. 放行本地回环接口流量
        oif "lo" accept

        # 2. 状态放行: 允许已建立和关联连接的回程数据包 (关键！保证国内客户端连接不断流)
        ct state established,related accept

        # 3. 放行用户自定义目标白名单
        ip daddr @whitelist_ipv4 accept
        ip6 daddr @whitelist_ipv6 accept

        # 4. 阻断本机主动发往中国大陆 IP 的新连接
        ip daddr @china_ipv4 counter reject
        ip6 daddr @china_ipv6 counter reject
    }

    chain forward {
        type filter hook forward priority filter; policy accept;

        ct state established,related accept

        ip daddr @whitelist_ipv4 accept
        ip6 daddr @whitelist_ipv6 accept

        ip daddr @china_ipv4 counter reject
        ip6 daddr @china_ipv6 counter reject
    }
}
NFT_BASE
    } | nft -f -
}

format_nft_elements() {
    local file="$1"
    if [[ ! -s "$file" ]]; then
        return 0
    fi
    awk 'NF {
        sub(/^[ \t\r\n]+/, "", $1);
        sub(/[ \t\r\n]+$/, "", $1);
        if ($1 ~ /^#/) next;
        if (count++) printf ",\n";
        printf "        %s", $1;
    } END {
        if (count) print "";
    }' "$file"
}

apply_whitelist() {
    local tmp_nft
    tmp_nft=$(mktemp)

    {
        echo "table inet geo_block {"
        echo "    set whitelist_ipv4 {"
        echo "        type ipv4_addr"
        echo "        flags interval"
        echo "    }"
        echo "    set whitelist_ipv6 {"
        echo "        type ipv6_addr"
        echo "        flags interval"
        echo "    }"
        echo "}"
        echo "flush set inet geo_block whitelist_ipv4"
        if [[ -s "${WHITELIST_IPV4_FILE}" ]]; then
            echo "add element inet geo_block whitelist_ipv4 {"
            format_nft_elements "${WHITELIST_IPV4_FILE}"
            echo "}"
        fi
        echo "flush set inet geo_block whitelist_ipv6"
        if [[ -s "${WHITELIST_IPV6_FILE}" ]]; then
            echo "add element inet geo_block whitelist_ipv6 {"
            format_nft_elements "${WHITELIST_IPV6_FILE}"
            echo "}"
        fi
    } > "$tmp_nft"

    nft -f "$tmp_nft"
    rm -f "$tmp_nft"
}

download_ip_list() {
    local ip_version="$1"
    local output_file="$2"
    local min_lines="$3"
    shift 3
    local urls=("$@")

    local tmp_dl
    tmp_dl=$(mktemp)
    local success=false

    for url in "${urls[@]}"; do
        echo "[INFO] 正在尝试从源下载 IPv${ip_version} 列表: ${url} ..."
        if curl -sSL -m "${CURL_TIMEOUT}" --retry 2 "$url" -o "$tmp_dl"; then
            local valid_lines=0
            if [[ "$ip_version" == "4" ]]; then
                grep -E '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(/[0-9]{1,2})?' "$tmp_dl" > "${tmp_dl}.clean" || true
            else
                grep -E '^[0-9a-fA-F:]+(/[0-9]{1,3})?' "$tmp_dl" > "${tmp_dl}.clean" || true
            fi

            valid_lines=$(wc -l < "${tmp_dl}.clean" | tr -d ' ')

            if [[ $valid_lines -ge $min_lines ]]; then
                mv "${tmp_dl}.clean" "$output_file"
                echo -e "${GREEN}[OK]${NC} IPv${ip_version} 数据校验通过，共获取 ${valid_lines} 条网段。"
                success=true
                break
            else
                echo -e "${YELLOW}[WARN]${NC} 有效行数不足 (${valid_lines} < ${min_lines})，尝试下一个备选源..."
            fi
        else
            echo -e "${YELLOW}[WARN]${NC} 下载超时或连接失败: ${url}，切换备选源..."
        fi
    done

    rm -f "$tmp_dl" "${tmp_dl}.clean" 2>/dev/null || true

    if [[ "$success" != "true" ]]; then
        echo -e "${RED}[ERROR]${NC} 所有 IPv${ip_version} 源均未能获取到有效数据！"
        return 1
    fi
}

apply_cached_rules() {
    init_base_table
    apply_whitelist

    local tmp_batch
    tmp_batch=$(mktemp)

    {
        echo "flush set inet geo_block china_ipv4"
        if [[ -s "${IPV4_CACHE_FILE}" ]]; then
            echo "add element inet geo_block china_ipv4 {"
            format_nft_elements "${IPV4_CACHE_FILE}"
            echo "}"
        fi

        echo "flush set inet geo_block china_ipv6"
        if [[ -s "${IPV6_CACHE_FILE}" ]]; then
            echo "add element inet geo_block china_ipv6 {"
            format_nft_elements "${IPV6_CACHE_FILE}"
            echo "}"
        fi
    } > "$tmp_batch"

    nft -f "$tmp_batch"
    rm -f "$tmp_batch"

    local count_v4=0 count_v6=0
    [[ -f "${IPV4_CACHE_FILE}" ]] && count_v4=$(wc -l < "${IPV4_CACHE_FILE}" | tr -d ' ')
    [[ -f "${IPV6_CACHE_FILE}" ]] && count_v6=$(wc -l < "${IPV6_CACHE_FILE}" | tr -d ' ')

    echo -e "${GREEN}[SUCCESS]${NC} 已成功原子装载规则: 阻断对外访问中国目标 (IPv4: ${count_v4} 网段, IPv6: ${count_v6} 网段)。"
}

action_update() {
    echo -e "${CYAN}>>> 开始从境外镜像源拉取最新中国 IP 列表...${NC}"
    local err=0

    download_ip_list "4" "${IPV4_CACHE_FILE}.new" "${MIN_IPV4_LINES}" "${IPV4_URLS[@]}" || err=$((err + 1))
    download_ip_list "6" "${IPV6_CACHE_FILE}.new" "${MIN_IPV6_LINES}" "${IPV6_URLS[@]}" || err=$((err + 1))

    if [[ -f "${IPV4_CACHE_FILE}.new" ]]; then
        mv "${IPV4_CACHE_FILE}.new" "${IPV4_CACHE_FILE}"
    fi

    if [[ -f "${IPV6_CACHE_FILE}.new" ]]; then
        mv "${IPV6_CACHE_FILE}.new" "${IPV6_CACHE_FILE}"
    fi

    if [[ $err -eq 2 ]]; then
        echo -e "${RED}[FAIL]${NC} 所有 IPv4 与 IPv6 源均拉取失败，保留旧规则继续运行。"
        return 1
    fi

    apply_cached_rules
}

action_restore() {
    echo -e "${CYAN}>>> 正在从本地缓存恢复 geo_block 出站拦截规则...${NC}"
    if [[ ! -s "${IPV4_CACHE_FILE}" ]] && [[ ! -s "${IPV6_CACHE_FILE}" ]]; then
        echo -e "${YELLOW}[WARN]${NC} 未检测到本地 IP 缓存，将触发全量更新..."
        action_update
    else
        apply_cached_rules
    fi
}

action_stop() {
    echo -e "${YELLOW}>>> 正在清除 geo_block 拦截规则表...${NC}"
    nft delete table inet geo_block 2>/dev/null || true
    echo -e "${GREEN}[OK]${NC} geo_block 规则已卸载，本机对外访问限制已解除。"
}

action_status() {
    echo -e "${CYAN}================== nftables 代理节点出站阻断状态 ==================${NC}"
    if ! nft list table inet geo_block >/dev/null 2>&1; then
        echo -e "运行状态: ${RED}未生效 (table inet geo_block 规则表不存在)${NC}"
        return 0
    fi

    echo -e "运行状态: ${GREEN}运行中 (已成功阻断本机/转发访问中国 IP)${NC}\n"

    echo -e "${CYAN}[拦截统计计数 (Reject/Drop Counters)]${NC}"
    echo "--- Output 链 (本机主动发起的出站访问):"
    nft list chain inet geo_block output 2>/dev/null | grep -E "reject|drop|counter" || echo "  无匹配计数"
    echo "--- Forward 链 (路由/转发的流量):"
    nft list chain inet geo_block forward 2>/dev/null | grep -E "reject|drop|counter" || echo "  无匹配计数"

    echo -e "\n${CYAN}[Set 规则库规模]${NC}"
    local v4_lines=0 v6_lines=0 wl4_lines=0 wl6_lines=0
    [[ -f "${IPV4_CACHE_FILE}" ]] && v4_lines=$(wc -l < "${IPV4_CACHE_FILE}" | tr -d ' ')
    [[ -f "${IPV6_CACHE_FILE}" ]] && v6_lines=$(wc -l < "${IPV6_CACHE_FILE}" | tr -d ' ')
    [[ -f "${WHITELIST_IPV4_FILE}" ]] && wl4_lines=$(grep -cvE '^\s*$' "${WHITELIST_IPV4_FILE}" || true)
    [[ -f "${WHITELIST_IPV6_FILE}" ]] && wl6_lines=$(grep -cvE '^\s*$' "${WHITELIST_IPV6_FILE}" || true)

    echo "  - 中国 IPv4 网段数: ${v4_lines}"
    echo "  - 中国 IPv6 网段数: ${v6_lines}"
    echo "  - 目标 IPv4 白名单数: ${wl4_lines}"
    echo "  - 目标 IPv6 白名单数: ${wl6_lines}"

    echo -e "\n${CYAN}[当前允许访问的目标白名单]${NC}"
    if [[ $wl4_lines -gt 0 ]]; then
        echo "IPv4 白名单:"
        sed 's/^/  * /' "${WHITELIST_IPV4_FILE}"
    fi
    if [[ $wl6_lines -gt 0 ]]; then
        echo "IPv6 白名单:"
        sed 's/^/  * /' "${WHITELIST_IPV6_FILE}"
    fi
    if [[ $wl4_lines -eq 0 && $wl4_lines -eq 0 ]]; then
        echo "  (暂无手动添加的白名单 IP)"
    fi

    echo -e "\n${CYAN}[每日定时更新器 (Systemd Timer)]${NC}"
    systemctl status geo-block-update.timer --no-pager 2>/dev/null | grep -E "Loaded|Active|Trigger" || true
    echo -e "${CYAN}===================================================================${NC}"
}

action_test() {
    local target_ip="${1:-}"
    if [[ -z "$target_ip" ]]; then
        read -r -p "请输入要测试的目标 IP 地址: " target_ip
        if [[ -z "$target_ip" ]]; then
            echo "输入为空，取消测试。"
            return 1
        fi
    fi

    echo -e "${CYAN}>>> 正在测试目标 IP: ${target_ip}${NC}"
    if [[ "$target_ip" =~ : ]]; then
        if nft get element inet geo_block china_ipv6 "{ $target_ip }" >/dev/null 2>&1; then
            echo -e "${RED}[阻断]${NC} $target_ip 匹配到中国 IPv6 列表，本机主动访问将被 ${BLOCK_ACTION}！"
        else
            echo -e "${GREEN}[放行]${NC} $target_ip 不在中国 IPv6 列表中，本机可正常访问。"
        fi
    else
        if nft get element inet geo_block china_ipv4 "{ $target_ip }" >/dev/null 2>&1; then
            echo -e "${RED}[阻断]${NC} $target_ip 匹配到中国 IPv4 列表，本机主动访问将被 ${BLOCK_ACTION}！"
        else
            echo -e "${GREEN}[放行]${NC} $target_ip 不在中国 IPv4 列表中，本机可正常访问。"
        fi
    fi
}

action_whitelist() {
    local op="${1:-}"
    local ip="${2:-}"

    if [[ -z "$op" ]]; then
        echo "请选择白名单操作:"
        echo "  1) 添加白名单 IP"
        echo "  2) 删除白名单 IP"
        echo "  3) 查看当前白名单"
        read -r -p "请输入选项 [1-3]: " wl_choice
        case "$wl_choice" in
            1) op="add" ;;
            2) op="del" ;;
            3)
                echo -e "\n${CYAN}当前 IPv4 白名单:${NC}"
                cat "${WHITELIST_IPV4_FILE}" 2>/dev/null || echo "无"
                echo -e "\n${CYAN}当前 IPv6 白名单:${NC}"
                cat "${WHITELIST_IPV6_FILE}" 2>/dev/null || echo "无"
                return 0
                ;;
            *) echo "无效选项"; return 1 ;;
        esac
    fi

    if [[ -z "$ip" ]]; then
        read -r -p "请输入目标 IP 地址: " ip
        if [[ -z "$ip" ]]; then
            echo "IP 不能为空。"
            return 1
        fi
    fi

    local target_file="${WHITELIST_IPV4_FILE}"
    if [[ "$ip" =~ : ]]; then
        target_file="${WHITELIST_IPV6_FILE}"
    fi

    case "$op" in
        add)
            if grep -qF "$ip" "$target_file" 2>/dev/null; then
                echo -e "${YELLOW}[WARN]${NC} 目标 IP $ip 已在白名单中。"
            else
                echo "$ip" >> "$target_file"
                echo -e "${GREEN}[OK]${NC} 已添加 $ip 到目标允许白名单。"
                apply_whitelist
            fi
            ;;
        del)
            if grep -qF "$ip" "$target_file" 2>/dev/null; then
                sed -i "/^${ip//\//\\/}$/d" "$target_file"
                echo -e "${GREEN}[OK]${NC} 已从白名单中删除 $ip。"
                apply_whitelist
            else
                echo -e "${YELLOW}[WARN]${NC} 目标 IP $ip 不在白名单中。"
            fi
            ;;
        *)
            echo "无效操作: $op。仅支持 add 或 del。"
            return 1
            ;;
    esac
}

case "${1:-status}" in
    --update|update)
        action_update
        ;;
    --restore|restore)
        action_restore
        ;;
    --stop|stop)
        action_stop
        ;;
    --status|status)
        action_status
        ;;
    test)
        shift
        action_test "${1:-}"
        ;;
    whitelist)
        shift
        action_whitelist "${1:-}" "${2:-}"
        ;;
    *)
        echo "用法: $0 {status|test <IP>|update|restore|stop|whitelist}"
        exit 1
        ;;
esac
EOF

    chmod 750 "${CORE_SCRIPT}"
    ln -sf "${CORE_SCRIPT}" "${CLI_LINK}"
    log_info "核心脚本配置完成，已创建软链接: ${CLI_LINK}"
}

# 6. 配置 systemd 服务与定时器
setup_systemd() {
    log_info "配置开机自启系统服务与定时更新任务..."

    cat << EOF > "${SYSTEMD_RESTORE_SERVICE}"
[Unit]
Description=Nftables Geo-Block China Outbound Service (Proxy Node Edition)
After=network-pre.target nftables.service
Before=network.target
DefaultDependencies=no

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${CORE_SCRIPT} restore
ExecStop=${CORE_SCRIPT} stop

[Install]
WantedBy=multi-user.target
EOF

    cat << EOF > "${SYSTEMD_UPDATE_SERVICE}"
[Unit]
Description=Daily Update Service for nftables China IP Blocklist
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${CORE_SCRIPT} update
EOF

    cat << EOF > "${SYSTEMD_UPDATE_TIMER}"
[Unit]
Description=Daily Timer for nftables China IP Blocklist Update

[Timer]
OnCalendar=*-*-* 04:00:00
RandomizedDelaySec=1800
Persistent=true

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable geo-block.service
    systemctl enable --now geo-block-update.timer

    log_info "开机自启服务 (geo-block.service) 与定时器 (geo-block-update.timer) 配置成功并已启用！"
}

# 7. 安装流程主函数
do_install() {
    log_title "开始自动化部署 nftables 代理节点出站阻断系统"

    check_root
    install_dependencies
    setup_directories
    create_core_script
    setup_systemd

    log_title "正在从境外镜像源拉取最新中国 IP 列表并装载"
    "${CORE_SCRIPT}" update || {
        log_warn "首次下载 IP 列表波动，尝试从已有缓存或重试加载..."
        "${CORE_SCRIPT}" restore || true
    }

    log_title "部署成功！当前运行状态如下"
    "${CORE_SCRIPT}" status

    echo -e "\n${GREEN}================================================================${NC}"
    echo -e "${GREEN} 恭喜！代理节点出站拦截系统已成功激活！${NC}"
    echo -e "${GREEN}================================================================${NC}"
    echo -e "架构特点说明:"
    echo -e "  * ${GREEN}完全放行入站连接${NC}: 国内客户端连入代理端口、SSH 完全不受限制。"
    echo -e "  * ${YELLOW}阻断出站中国目标${NC}: 代理节点无法访问中国境内的 Web/API/服务器 (返回 Reject)。"
    echo -e "  * ${CYAN}开机自启动生效${NC}: 系统重启后秒级恢复规则，无需手动干预。"
    echo -e "  * ${CYAN}每日境外源自动更新${NC}: 每天凌晨通过境外源同步最新 CIDR 网段。"
    echo -e "================================================================\n"
}

# 8. 卸载流程函数
do_uninstall() {
    log_title "正在卸载 nftables 代理节点出站阻断系统..."
    check_root

    systemctl stop geo-block-update.timer 2>/dev/null || true
    systemctl disable geo-block-update.timer 2>/dev/null || true
    systemctl stop geo-block.service 2>/dev/null || true
    systemctl disable geo-block.service 2>/dev/null || true

    rm -f "${SYSTEMD_RESTORE_SERVICE}" "${SYSTEMD_UPDATE_SERVICE}" "${SYSTEMD_UPDATE_TIMER}"
    systemctl daemon-reload 2>/dev/null || true

    if [[ -x "${CORE_SCRIPT}" ]]; then
        "${CORE_SCRIPT}" stop 2>/dev/null || true
    else
        nft delete table inet geo_block 2>/dev/null || true
    fi

    rm -f "${CLI_LINK}" "${CORE_SCRIPT}"
    rm -rf "${INSTALL_DIR}"

    log_info "卸载已完成！所有 nftables 规则、定时器、系统服务及配置文件已彻底清除。"
}

# 9. 查看状态流程函数
do_status() {
    log_title "nftables Geo-Block 服务状态检测"

    echo -e "${BOLD}1. 安装状态检测:${NC}"
    if is_installed; then
        echo -e "   安装状态: ${GREEN}已安装${NC} (主控脚本与 Systemd 单元就绪)"
    else
        echo -e "   安装状态: ${RED}未安装${NC} (尚未部署此服务)"
    fi

    echo -e "\n${BOLD}2. 规则运行状态检测:${NC}"
    if is_running; then
        echo -e "   运行状态: ${GREEN}运行中 (Active)${NC} (nftables geo_block 表已加载生效)"
    else
        echo -e "   运行状态: ${RED}未运行 (Inactive)${NC} (未检测到 geo_block 规则表)"
    fi

    echo -e "\n${BOLD}3. 开机自启服务状态:${NC}"
    if systemctl is-enabled geo-block.service >/dev/null 2>&1; then
        echo -e "   开机自启: ${GREEN}已启用 (Enabled)${NC}"
    else
        echo -e "   开机自启: ${YELLOW}未启用或服务不存在${NC}"
    fi

    echo -e "\n${BOLD}4. 每日定时器状态:${NC}"
    if systemctl is-active geo-block-update.timer >/dev/null 2>&1; then
        echo -e "   每日更新定时器: ${GREEN}运行中 (Active)${NC}"
        local next_run
        next_run=$(systemctl list-timers geo-block-update.timer --no-legend 2>/dev/null | awk '{print $1, $2, $3}' || true)
        [[ -n "$next_run" ]] && echo -e "   下次触发时间:   ${CYAN}${next_run}${NC}"
    else
        echo -e "   每日更新定时器: ${YELLOW}未激活${NC}"
    fi

    if is_installed && is_running; then
        echo -e "\n${BOLD}5. 规则与拦截详细数据:${NC}"
        "${CORE_SCRIPT}" status
    fi
}


# ==============================================================================
# 模块二: 用户蓄水池限速 & HTB/CAKE 分层 QoS (与 geo_block 彻底解耦、零冲突)
# ==============================================================================

detect_default_nic() {
    ip route show default 2>/dev/null | awk '/default/ {print $5; exit}'
}

create_qos_core_script() {
    log_info "生成蓄水池限速核心控制脚本: ${QOS_CORE_SCRIPT}"

    cat << 'QOS_CTL_EOF' > "${QOS_CORE_SCRIPT}"
#!/usr/bin/env bash
# ==============================================================================
# proxy-qos-ctl.sh - 单用户蓄水池令牌桶 (nftables proxy_qos) + HTB/CAKE 分层限速
# 特点:
#   - 仅管理独立表 table inet proxy_qos，绝不调用 flush ruleset，与 geo_block 零冲突
#   - 支持 IPv4 + IPv6 双栈、单端口/多端口代理
#   - 蓄水池有水走高优突发通道 (0x10)，抽干后锁定恒定水流并自动降级入大流量总池 (0x20)
# ==============================================================================

set -euo pipefail

QOS_DIR="/etc/proxy-qos"
QOS_CONFIG_FILE="${QOS_DIR}/qos.env"
QOS_NFT_FILE="${QOS_DIR}/proxy_qos.nft"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

load_config() {
    if [[ ! -f "${QOS_CONFIG_FILE}" ]]; then
        echo -e "${RED}[ERROR]${NC} 配置文件 ${QOS_CONFIG_FILE} 不存在！" >&2
        exit 1
    fi
    # shellcheck source=/dev/null
    source "${QOS_CONFIG_FILE}"

    QOS_DEV="${QOS_DEV:-$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')}"
    QOS_PORTS="${QOS_PORTS:-443}"
    QOS_TOTAL_KBIT="${QOS_TOTAL_KBIT:-9700}"
    QOS_BULK_POOL_KBIT="${QOS_BULK_POOL_KBIT:-5000}"
    QOS_DL_BURST_MB="${QOS_DL_BURST_MB:-5}"
    QOS_UL_BURST_MB="${QOS_UL_BURST_MB:-3}"
    QOS_USER_RATE_MBPS="${QOS_USER_RATE_MBPS:-2}"
    QOS_RTT_MS="${QOS_RTT_MS:-180}"
    QOS_ENABLE_UPLINK="${QOS_ENABLE_UPLINK:-1}"
    QOS_CAKE_MEMLIMIT="${QOS_CAKE_MEMLIMIT:-16m}"
}

build_port_expr() {
    local raw="${1// /}"
    if [[ "$raw" == *","* ]]; then
        echo "{ ${raw//,/, } }"
    else
        echo "${raw}"
    fi
}

generate_nft_file() {
    local port_expr rate_kbytes dl_burst_kb ul_burst_kb
    port_expr=$(build_port_expr "${QOS_PORTS}")
    # Mbps -> kbytes/second (1 Mbps = 125 kbytes/s, 支持小数如 1.5)
    rate_kbytes=$(awk -v m="${QOS_USER_RATE_MBPS}" 'BEGIN { v=int(m*125 + 0.5); if (v<10) v=10; print v }')
    dl_burst_kb=$(( QOS_DL_BURST_MB * 1024 ))
    ul_burst_kb=$(( QOS_UL_BURST_MB * 1024 ))

    cat << NFT_EOF > "${QOS_NFT_FILE}"
#!/usr/sbin/nft -f
# Auto-generated by proxy-qos-ctl.sh
# 仅原子重建 table inet proxy_qos，绝不影响 table inet geo_block 或其他防火墙表

table inet proxy_qos
delete table inet proxy_qos

table inet proxy_qos {
    # ================= 下行 (服务器 -> 用户) 蓄水池 =================
    set bucket_v4 {
        type ipv4_addr
        size 65535
        flags dynamic,timeout
        timeout 10m
    }
    set pool_empty_v4 {
        type ipv4_addr
        size 65535
        flags dynamic,timeout
        timeout 3s
    }
    set bucket_v6 {
        type ipv6_addr
        size 65535
        flags dynamic,timeout
        timeout 10m
    }
    set pool_empty_v6 {
        type ipv6_addr
        size 65535
        flags dynamic,timeout
        timeout 3s
    }

    # ================= 上行 (用户 -> 服务器) 蓄水池 =================
    set up_bucket_v4 {
        type ipv4_addr
        size 65535
        flags dynamic,timeout
        timeout 10m
    }
    set up_bucket_v6 {
        type ipv6_addr
        size 65535
        flags dynamic,timeout
        timeout 10m
    }

    # ----------------- 下行钩子 (mangle -150, 早于 geo_block filter 0) -----------------
    chain output {
        type filter hook output priority mangle; policy accept;

        oifname != "${QOS_DEV}" accept
        meta l4proto { tcp, udp } th sport ${port_expr} meta nfproto ipv4 jump proxy_downlink_v4
        meta l4proto { tcp, udp } th sport ${port_expr} meta nfproto ipv6 jump proxy_downlink_v6
    }

    chain proxy_downlink_v4 {
        tcp flags & (syn | fin | rst) != 0 meta mark set 0x10 accept
        meta length <= 80 meta mark set 0x10 accept

        add @bucket_v4 { ip daddr limit rate over ${rate_kbytes} kbytes/second burst ${dl_burst_kb} kbytes } update @pool_empty_v4 { ip daddr timeout 3s } counter drop
        ip daddr @pool_empty_v4 meta mark set 0x20 counter accept
        meta mark set 0x10 counter accept
    }

    chain proxy_downlink_v6 {
        tcp flags & (syn | fin | rst) != 0 meta mark set 0x10 accept
        meta length <= 80 meta mark set 0x10 accept

        add @bucket_v6 { ip6 daddr limit rate over ${rate_kbytes} kbytes/second burst ${dl_burst_kb} kbytes } update @pool_empty_v6 { ip6 daddr timeout 3s } counter drop
        ip6 daddr @pool_empty_v6 meta mark set 0x20 counter accept
        meta mark set 0x10 counter accept
    }
NFT_EOF

    if [[ "${QOS_ENABLE_UPLINK}" == "1" ]]; then
        cat << NFT_EOF >> "${QOS_NFT_FILE}"

    # ----------------- 上行钩子 (对称防滥用，放行 <=80B 包保护下载 ACK) -----------------
    chain input {
        type filter hook input priority mangle; policy accept;

        iifname != "${QOS_DEV}" accept
        meta l4proto { tcp, udp } th dport ${port_expr} meta nfproto ipv4 jump proxy_uplink_v4
        meta l4proto { tcp, udp } th dport ${port_expr} meta nfproto ipv6 jump proxy_uplink_v6
    }

    chain proxy_uplink_v4 {
        tcp flags & (syn | fin | rst) != 0 accept
        meta length <= 80 accept

        add @up_bucket_v4 { ip saddr limit rate over ${rate_kbytes} kbytes/second burst ${ul_burst_kb} kbytes } counter drop
        counter accept
    }

    chain proxy_uplink_v6 {
        tcp flags & (syn | fin | rst) != 0 accept
        meta length <= 80 accept

        add @up_bucket_v6 { ip6 saddr limit rate over ${rate_kbytes} kbytes/second burst ${ul_burst_kb} kbytes } counter drop
        counter accept
    }
NFT_EOF
    fi

    echo "}" >> "${QOS_NFT_FILE}"
}

apply_tc_rules() {
    local dev="${QOS_DEV}"
    local total="${QOS_TOTAL_KBIT}"
    local bulk="${QOS_BULK_POOL_KBIT}"

    if (( bulk >= total )); then
        bulk=$(( total / 2 ))
    fi

    local hi_rate=$(( total - bulk ))
    if (( hi_rate < 1000 )); then hi_rate=1000; fi
    local bulk_rate=$(( bulk / 2 ))
    if (( bulk_rate < 500 )); then bulk_rate=500; fi

    local r2q=10
    local burst_sz="16k"
    if (( total >= 50000 )); then
        r2q=40
        burst_sz="128k"
    elif (( total >= 20000 )); then
        r2q=20
        burst_sz="64k"
    fi

    tc qdisc del dev "${dev}" root 2>/dev/null || true

    # 根队列：HTB，未打标流量(SSH、服务端出站等)默认走高优 1:10
    tc qdisc add dev "${dev}" root handle 1: htb default 10 r2q "${r2q}"

    # 根类：整机总出口上限
    tc class add dev "${dev}" parent 1: classid 1:1 htb rate "${total}kbit" ceil "${total}kbit" burst "${burst_sz}" cburst "${burst_sz}"

    # 1:10 高速突发通道 (网页 / AI / 蓄水池有水 / 控制包 / SSH)
    tc class add dev "${dev}" parent 1:1 classid 1:10 htb rate "${hi_rate}kbit" ceil "${total}kbit" prio 1 burst "${burst_sz}" cburst "${burst_sz}"
    tc qdisc add dev "${dev}" parent 1:10 handle 10: cake dual-dsthost rtt "${QOS_RTT_MS}ms" diffserv3 split-gso memlimit "${QOS_CAKE_MEMLIMIT}"

    # 1:20 持续大流量/视频总池 (蓄水池抽干后的持续流共享)
    tc class add dev "${dev}" parent 1:1 classid 1:20 htb rate "${bulk_rate}kbit" ceil "${bulk}kbit" prio 2 burst 32k cburst 32k
    tc qdisc add dev "${dev}" parent 1:20 handle 20: cake dual-dsthost rtt "${QOS_RTT_MS}ms" besteffort split-gso memlimit "${QOS_CAKE_MEMLIMIT}"

    # 基于 nftables fwmark 分流 (同时匹配 IPv4 和 IPv6)
    tc filter add dev "${dev}" parent 1: protocol all prio 1 handle 0x10 fw flowid 1:10
    tc filter add dev "${dev}" parent 1: protocol all prio 2 handle 0x20 fw flowid 1:20
}

action_start() {
    load_config
    modprobe sch_htb cls_fw sch_cake nf_tables nft_limit 2>/dev/null || true

    generate_nft_file
    nft -c -f "${QOS_NFT_FILE}"
    nft -f "${QOS_NFT_FILE}"
    apply_tc_rules

    echo -e "${GREEN}[SUCCESS]${NC} 蓄水池限速与 HTB/CAKE 队列已生效 (${QOS_DEV}, 端口: ${QOS_PORTS})。"
    echo -e "  * 单用户下行: ${QOS_DL_BURST_MB}MB 蓄水池 + ${QOS_USER_RATE_MBPS}Mbps 恒定水流"
    if [[ "${QOS_ENABLE_UPLINK}" == "1" ]]; then
        echo -e "  * 单用户上行: ${QOS_UL_BURST_MB}MB 蓄水池 + ${QOS_USER_RATE_MBPS}Mbps 恒定水流"
    else
        echo -e "  * 单用户上行: 不限速"
    fi
    echo -e "  * 整机总出口: ${QOS_TOTAL_KBIT}kbit | 持续大流量总池上限: ${QOS_BULK_POOL_KBIT}kbit | RTT: ${QOS_RTT_MS}ms"
}

action_stop() {
    load_config 2>/dev/null || true
    local dev="${QOS_DEV:-$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')}"

    nft delete table inet proxy_qos 2>/dev/null || true
    if [[ -n "${dev}" ]]; then
        tc qdisc del dev "${dev}" root 2>/dev/null || true
    fi
    echo -e "${GREEN}[OK]${NC} 已停止 proxy_qos 限速表并清除 ${dev} 的 HTB/CAKE 队列 (未影响 geo_block)。"
}

action_status() {
    load_config 2>/dev/null || true
    local dev="${QOS_DEV:-$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')}"

    echo -e "${CYAN}================== 用户蓄水池限速 & QoS 运行状态 ==================${NC}"
    if nft list table inet proxy_qos >/dev/null 2>&1; then
        echo -e "限速表状态: ${GREEN}运行中 (table inet proxy_qos 已加载)${NC}"
    else
        echo -e "限速表状态: ${RED}未运行 (table inet proxy_qos 不存在)${NC}"
    fi

    if nft list table inet geo_block >/dev/null 2>&1; then
        echo -e "屏蔽表共存: ${GREEN}正常共存 (table inet geo_block 完好)${NC}"
    else
        echo -e "屏蔽表共存: ${YELLOW}geo_block 当前未运行${NC}"
    fi

    if [[ -f "${QOS_CONFIG_FILE}" ]]; then
        echo -e "\n${CYAN}[当前参数配置 (${QOS_CONFIG_FILE})]${NC}"
        echo "  - 网卡 / 代理端口: ${QOS_DEV} / ${QOS_PORTS}"
        echo "  - 单用户蓄水池:    下行 ${QOS_DL_BURST_MB} MB / 上行 ${QOS_UL_BURST_MB} MB (上行限速=${QOS_ENABLE_UPLINK})"
        echo "  - 单用户蓄水速度:  ${QOS_USER_RATE_MBPS} Mbps"
        echo "  - 整机总出口上限:  ${QOS_TOTAL_KBIT} kbit | 大流量总池上限: ${QOS_BULK_POOL_KBIT} kbit | RTT: ${QOS_RTT_MS} ms"
    fi

    if nft list table inet proxy_qos >/dev/null 2>&1; then
        echo -e "\n${CYAN}[nftables 下行/上行计数]${NC}"
        nft list chain inet proxy_qos proxy_downlink_v4 2>/dev/null | grep -E "bucket_v4|pool_empty_v4|counter" || true
        if [[ "${QOS_ENABLE_UPLINK:-1}" == "1" ]]; then
            echo "--- 上行:"
            nft list chain inet proxy_qos proxy_uplink_v4 2>/dev/null | grep -E "up_bucket_v4|counter" || true
        fi
    fi

    if [[ -n "${dev}" ]]; then
        echo -e "\n${CYAN}[tc HTB 分层队列统计 (${dev})]${NC}"
        tc -s class show dev "${dev}" 2>/dev/null | grep -E "class htb|Sent " || echo "  (未挂载 HTB 队列)"
    fi
    echo -e "${CYAN}===================================================================${NC}"
}

case "${1:-status}" in
    start|reload|restart|restore)
        action_start
        ;;
    stop)
        action_stop
        ;;
    status)
        action_status
        ;;
    *)
        echo "用法: $0 {start|reload|stop|status}"
        exit 1
        ;;
esac
QOS_CTL_EOF

    chmod 750 "${QOS_CORE_SCRIPT}"
    ln -sf "${QOS_CORE_SCRIPT}" "${QOS_CLI_LINK}"
}

setup_qos_systemd() {
    mkdir -p /etc/modules-load.d
    cat << 'EOF' > "${QOS_MODULES_FILE}"
tcp_bbr
sch_cake
sch_htb
cls_fw
nf_tables
nft_limit
EOF

    cat << EOF > "${QOS_SYSTEMD_SERVICE}"
[Unit]
Description=Proxy User Reservoir Rate-Limit & HTB/CAKE Layered QoS (proxy_qos)
After=network-online.target nftables.service geo-block.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${QOS_CORE_SCRIPT} start
ExecStop=${QOS_CORE_SCRIPT} stop

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable proxy-qos.service >/dev/null 2>&1 || true
}

do_qos_install() {
    log_title "配置 / 更新「单用户蓄水池 + HTB/CAKE」限速策略"
    check_root
    install_dependencies

    mkdir -p "${QOS_DIR}"
    chmod 750 "${QOS_DIR}"

    local def_nic
    def_nic=$(detect_default_nic)
    [[ -z "$def_nic" ]] && def_nic="eth0"

    local qos_ports="443"
    local total_kbit="9700"
    local bulk_kbit="5000"
    local dl_burst="5"
    local ul_burst="3"
    local user_rate="2"
    local rtt_ms="180"
    local enable_ul="1"

    echo -e "请选择限速预设方案 (所有方案均与 geo_block 彻底隔离、零冲突):"
    echo -e "  ${BOLD}1.${NC} 10M 小水管防拥堵方案  (总出口 9.7M | 视频池 5M | 蓄水池 下5MB/上3MB | 水流 2Mbps | RTT 180ms)"
    echo -e "  ${BOLD}2.${NC} 200M 突发轻量防风控   (突发总上限 120M | 持续池 30M | 蓄水池 30MB | 水流 6Mbps | RTT 100ms)"
    echo -e "  ${BOLD}3.${NC} 自定义全部参数"
    read -r -p "请输入方案编号 [1-3] (默认 1): " preset_choice
    preset_choice="${preset_choice:-1}"

    case "$preset_choice" in
        1)
            total_kbit="9700"; bulk_kbit="5000"; dl_burst="5"; ul_burst="3"; user_rate="2"; rtt_ms="180"; enable_ul="1"
            ;;
        2)
            total_kbit="120000"; bulk_kbit="30000"; dl_burst="30"; ul_burst="30"; user_rate="6"; rtt_ms="100"; enable_ul="1"
            ;;
        3)
            read -r -p "整机总出口/突发上限 (单位 Mbps, 如 9.7 或 120) [默认 10]: " in_total
            in_total="${in_total:-10}"
            total_kbit=$(awk -v m="$in_total" 'BEGIN { printf "%d", m*1000 }')

            read -r -p "持续大流量/视频总池上限 (单位 Mbps, 建议为总出口的 25%~50%) [默认 5]: " in_bulk
            in_bulk="${in_bulk:-5}"
            bulk_kbit=$(awk -v m="$in_bulk" 'BEGIN { printf "%d", m*1000 }')

            read -r -p "单用户下行蓄水池容量 (单位 MB, 如 5 或 30) [默认 5]: " dl_burst
            dl_burst="${dl_burst:-5}"

            read -r -p "单用户上行蓄水池容量 (单位 MB, 如 3 或 30) [默认 ${dl_burst}]: " ul_burst
            ul_burst="${ul_burst:-$dl_burst}"

            read -r -p "单用户恒定蓄水速度 (单位 Mbps, 支持小数如 1.5 / 2 / 6) [默认 2]: " user_rate
            user_rate="${user_rate:-2}"

            read -r -p "线路参考延迟 RTT (单位 ms, 亚洲约 100 / 美西约 180) [默认 180]: " rtt_ms
            rtt_ms="${rtt_ms:-180}"

            read -r -p "是否同步开启对称上行限速 (强烈推荐，防止狂上传占满出口)? [Y/n]: " in_ul
            if [[ "$in_ul" =~ ^[nN]$ ]]; then enable_ul="0"; else enable_ul="1"; fi
            ;;
        *)
            log_error "无效选项，取消配置。"
            return 1
            ;;
    esac

    read -r -p "需要限速的代理监听端口 (单端口如 443，多端口逗号分隔如 443,8443) [默认 443]: " in_ports
    qos_ports="${in_ports:-443}"

    read -r -p "出口网卡名称 [自动探测: ${def_nic}]: " in_nic
    local qos_dev="${in_nic:-$def_nic}"

    cat << EOF > "${QOS_CONFIG_FILE}"
# /etc/proxy-qos/qos.env - 单用户蓄水池 & HTB/CAKE 分层限速配置
QOS_DEV="${qos_dev}"
QOS_PORTS="${qos_ports}"
QOS_TOTAL_KBIT="${total_kbit}"
QOS_BULK_POOL_KBIT="${bulk_kbit}"
QOS_DL_BURST_MB="${dl_burst}"
QOS_UL_BURST_MB="${ul_burst}"
QOS_USER_RATE_MBPS="${user_rate}"
QOS_RTT_MS="${rtt_ms}"
QOS_ENABLE_UPLINK="${enable_ul}"
QOS_CAKE_MEMLIMIT="16m"
EOF
    chmod 640 "${QOS_CONFIG_FILE}"

    create_qos_core_script
    setup_qos_systemd
    systemctl restart proxy-qos.service
    "${QOS_CORE_SCRIPT}" status
}

do_qos_uninstall() {
    log_title "卸载用户蓄水池限速与 HTB/CAKE 队列 (保留 geo_block)"
    check_root

    systemctl stop proxy-qos.service 2>/dev/null || true
    systemctl disable proxy-qos.service 2>/dev/null || true
    if [[ -x "${QOS_CORE_SCRIPT}" ]]; then
        "${QOS_CORE_SCRIPT}" stop 2>/dev/null || true
    else
        nft delete table inet proxy_qos 2>/dev/null || true
    fi

    rm -f "${QOS_SYSTEMD_SERVICE}" "${QOS_CLI_LINK}" "${QOS_CORE_SCRIPT}" "${QOS_MODULES_FILE}"
    rm -rf "${QOS_DIR}"
    systemctl daemon-reload 2>/dev/null || true

    log_info "蓄水池限速策略已彻底卸载，table inet geo_block (如已安装) 未受任何影响。"
}


# ==============================================================================
# 模块三: 防滥用安全盾 (table inet anti_abuse, priority -10)
# 架构隔离: 独立表/目录/服务，绝不 flush ruleset，与 geo_block / proxy_qos 零冲突
# ==============================================================================

create_abuse_core_script() {
    log_info "生成防滥用安全盾核心控制脚本: ${ABUSE_CORE_SCRIPT}"

    cat << 'ABUSE_CTL_EOF' > "${ABUSE_CORE_SCRIPT}"
#!/usr/bin/env bash
# ==============================================================================
# anti-abuse-ctl.sh - 代理节点出站防滥用安全盾 (table inet anti_abuse)
# 核心能力:
#   1. 全封泛滥邮件端口 (TCP 25, 465, 587, 2525)
#   2. 强封云元数据 (169.254.169.254 / 100.100.100.200) 与私有内网横向扫描
#      (自动放行默认网关、系统真实 DNS、AWS 时间服务、DHCP 与 IPv6 NDP，绝不断网)
#   3. 封禁高危渗透/数据库/SMB/UDP反射放大与常见 BT 端口
#   4. 敏感运维端口 (22, 3389, 5900) 支持「开发者兼容限频」或「严格全封」
#   5. 宽松单目标 SYN / 端口扫描 / UDP Flood / ICMP 限频，兼顾正常多用户与防攻击
#   6. 独立限频审计日志 ([ANTI-ABUSE:*]) + 分类拦截计数
# ==============================================================================

set -euo pipefail

ABUSE_DIR="/etc/anti-abuse"
ABUSE_CONFIG_FILE="${ABUSE_DIR}/abuse.env"
ABUSE_NFT_FILE="${ABUSE_DIR}/anti_abuse.nft"
ABUSE_WHITELIST_IPV4="${ABUSE_DIR}/whitelist_ipv4.txt"
ABUSE_WHITELIST_IPV6="${ABUSE_DIR}/whitelist_ipv6.txt"
ABUSE_WHITELIST_PORTS="${ABUSE_DIR}/whitelist_ports.txt"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

load_config() {
    if [[ ! -f "${ABUSE_CONFIG_FILE}" ]]; then
        echo -e "${RED}[ERROR]${NC} 配置文件 ${ABUSE_CONFIG_FILE} 不存在！" >&2
        exit 1
    fi
    # shellcheck source=/dev/null
    source "${ABUSE_CONFIG_FILE}"

    OPS_MODE="${OPS_MODE:-ratelimit}"
    OPS_DST_RATE="${OPS_DST_RATE:-10}"
    OPS_DST_BURST="${OPS_DST_BURST:-15}"
    OPS_GLOBAL_RATE="${OPS_GLOBAL_RATE:-60}"
    OPS_GLOBAL_BURST="${OPS_GLOBAL_BURST:-90}"

    SYN_DST_RATE="${SYN_DST_RATE:-100}"
    SYN_DST_BURST="${SYN_DST_BURST:-200}"
    SCAN_TCP_RATE="${SCAN_TCP_RATE:-100}"
    SCAN_TCP_BURST="${SCAN_TCP_BURST:-200}"
    UDP_NEW_RATE="${UDP_NEW_RATE:-80}"
    UDP_NEW_BURST="${UDP_NEW_BURST:-150}"
    ICMP_RATE="${ICMP_RATE:-10}"
    ICMP_BURST="${ICMP_BURST:-20}"

    ENABLE_LOG="${ENABLE_LOG:-1}"
    LOG_RATE="${LOG_RATE:-5/minute}"
    BLOCK_BT_PORTS="${BLOCK_BT_PORTS:-1}"
}

collect_allow_ips() {
    local v4_list=()
    local v6_list=()

    # 1. 自动探测默认网关 IPv4
    local gw4
    gw4=$(ip -4 route show default 2>/dev/null | awk '/default/ {for(i=1;i<=NF;i++) if($i=="via") print $(i+1)}' || true)
    for ip in $gw4; do
        [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && v4_list+=("$ip")
    done

    # 2. 自动探测 /etc/resolv.conf 与 systemd-resolved 真实上游 DNS (排除 127.x 和云元数据)
    local dns_candidates=""
    if [[ -f /etc/resolv.conf ]]; then
        dns_candidates+=" $(grep -E '^[[:space:]]*nameserver' /etc/resolv.conf | awk '{print $2}' || true)"
    fi
    if command -v resolvectl >/dev/null 2>&1; then
        dns_candidates+=" $(resolvectl dns 2>/dev/null | sed 's/^[^:]*://' | tr ' ' '\n' | sed 's/%.*$//; s/#.*$//' || true)"
    fi

    for ip in $dns_candidates; do
        ip="${ip%%#*}"
        [[ -z "$ip" ]] && continue
        [[ "$ip" == 127.* || "$ip" == "::1" || "$ip" == "169.254.169.254" || "$ip" == "100.100.100.200" ]] && continue
        if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            v4_list+=("$ip")
        elif [[ "$ip" == *:* ]]; then
            v6_list+=("$ip")
        fi
    done

    # 3. 放行 AWS 时间同步服务 (非元数据)
    v4_list+=("169.254.169.123")

    # 4. 合并用户自定义白名单 IP
    if [[ -s "${ABUSE_WHITELIST_IPV4}" ]]; then
        while IFS= read -r line; do
            line="${line%%#*}"
            line=$(echo "$line" | xargs || true)
            [[ -n "$line" ]] && v4_list+=("$line")
        done < "${ABUSE_WHITELIST_IPV4}"
    fi
    if [[ -s "${ABUSE_WHITELIST_IPV6}" ]]; then
        while IFS= read -r line; do
            line="${line%%#*}"
            line=$(echo "$line" | xargs || true)
            [[ -n "$line" ]] && v6_list+=("$line")
        done < "${ABUSE_WHITELIST_IPV6}"
    fi

    ALLOW_V4_ELEMENTS=$(printf '%s\n' "${v4_list[@]}" 2>/dev/null | sort -u | awk 'NF {if(c++) printf ", "; printf "%s", $0}')
    ALLOW_V6_ELEMENTS=$(printf '%s\n' "${v6_list[@]}" 2>/dev/null | sort -u | awk 'NF {if(c++) printf ", "; printf "%s", $0}')

    ALLOW_PORT_ELEMENTS=""
    if [[ -s "${ABUSE_WHITELIST_PORTS}" ]]; then
        ALLOW_PORT_ELEMENTS=$(awk '{gsub(/#.*/, ""); gsub(/[ \t\r\n]+/, ""); if($0 ~ /^[0-9]+(-[0-9]+)?$/) print $0}' "${ABUSE_WHITELIST_PORTS}" | sort -u | awk 'NF {if(c++) printf ", "; printf "%s", $0}')
    fi
}

emit_action_chain() {
    local name="$1"
    local tag="$2"
    local verdict="$3"
    echo "    chain ${name} {"
    if [[ "${ENABLE_LOG}" == "1" ]]; then
        echo "        limit rate ${LOG_RATE} log prefix \"[ANTI-ABUSE:${tag}] \" level warn"
    fi
    echo "        counter ${verdict}"
    echo "    }"
}

generate_nft_file() {
    collect_allow_ips

    {
        cat << 'NFT_HEAD'
#!/usr/sbin/nft -f
# Auto-generated by anti-abuse-ctl.sh
# 仅原子重建 table inet anti_abuse，绝不影响 table inet geo_block / proxy_qos

table inet anti_abuse
delete table inet anti_abuse

table inet anti_abuse {
    set private_ipv4 {
        type ipv4_addr
        flags interval
        auto-merge
        elements = { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 }
    }

    set private_ipv6 {
        type ipv6_addr
        flags interval
        auto-merge
        elements = { fc00::/7 }
    }

    set allow_ipv4 {
        type ipv4_addr
        flags interval
        auto-merge
NFT_HEAD
        if [[ -n "${ALLOW_V4_ELEMENTS}" ]]; then
            echo "        elements = { ${ALLOW_V4_ELEMENTS} }"
        fi
        cat << 'NFT_S1'
    }

    set allow_ipv6 {
        type ipv6_addr
        flags interval
        auto-merge
NFT_S1
        if [[ -n "${ALLOW_V6_ELEMENTS}" ]]; then
            echo "        elements = { ${ALLOW_V6_ELEMENTS} }"
        fi
        cat << 'NFT_S2'
    }

    set allow_ports {
        type inet_service
        flags interval
        auto-merge
NFT_S2
        if [[ -n "${ALLOW_PORT_ELEMENTS}" ]]; then
            echo "        elements = { ${ALLOW_PORT_ELEMENTS} }"
        fi
        cat << 'NFT_SETS'
    }

    # 高危渗透 / 数据库 / 缓存 / 文件共享端口 (正常上网绝不需要)
    set danger_tcp_ports {
        type inet_service
        flags interval
        elements = { 23, 111, 135, 137-139, 445, 1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017 }
    }

    # UDP 反射放大与内网发现高危端口
    set danger_udp_ports {
        type inet_service
        flags interval
        elements = { 17, 19, 111, 135, 137-139, 161, 162, 389, 1900, 11211 }
    }

    # 动态集合: 敏感运维端口防爆破 (按目标 IP)
    set ops_per_dst_v4 {
        type ipv4_addr
        size 32768
        flags dynamic,timeout
        timeout 5m
    }
    set ops_per_dst_v6 {
        type ipv6_addr
        size 32768
        flags dynamic,timeout
        timeout 5m
    }

    # 动态集合: 单目标 IP 宽松新建 TCP SYN 限频 (防单站 CC/扫目录)
    set syn_per_dst_v4 {
        type ipv4_addr
        size 65535
        flags dynamic,timeout
        timeout 2m
    }
    set syn_per_dst_v6 {
        type ipv6_addr
        size 65535
        flags dynamic,timeout
        timeout 2m
    }

NFT_SETS

        # 独立日志 + 动作子链 (避免 limit 短路导致放行，确保 100% 拦截与精确计数)
        emit_action_chain "act_block_meta"   "METADATA"    "reject"
        emit_action_chain "act_block_lan"    "PRIVATE-LAN" "reject"
        emit_action_chain "act_block_mail"   "MAIL"        "reject"
        emit_action_chain "act_block_danger" "DANGER-PORT" "reject"
        emit_action_chain "act_block_bt"     "BT-PORT"     "reject"
        emit_action_chain "act_block_ops"    "OPS-PORT"    "reject"
        emit_action_chain "act_drop_syn"     "SYN-LIMIT"   "drop"
        emit_action_chain "act_drop_scan"    "PORT-SCAN"   "drop"
        emit_action_chain "act_drop_udp"     "UDP-FLOOD"   "drop"
        echo "    chain act_drop_icmp {"
        echo "        counter drop"
        echo "    }"
        echo ""

        cat << 'NFT_OUT_TOP'
    chain output {
        type filter hook output priority -10; policy accept;

        # 1. 本地回环与已建立/回程连接无条件放行 (永不中断代理与 SSH 入站)
        oif "lo" accept
        ct state established,related accept

        # 2. 放行 IPv6 邻居发现 (NDP/MLD) 与 DHCP
        meta l4proto icmpv6 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query, mld-listener-report, mld-listener-done } accept
        udp dport { 67, 68, 546, 547 } accept

        # 3. 兼容全云商基础服务: 放行云商元数据/私有内网上的 DNS(53) 与 NTP(123)
        #    (例如 GCP 复用 169.254.169.254 作为内部 DNS/NTP，AWS 复用 169.254.169.253/123)
        ip daddr { 169.254.169.254, 100.100.100.200 } meta l4proto { tcp, udp } th dport { 53, 123 } accept
        ip daddr @private_ipv4 meta l4proto { tcp, udp } th dport { 53, 123 } accept
        ip6 daddr @private_ipv6 meta l4proto { tcp, udp } th dport { 53, 123 } accept

        # 4. 最高优强封云商元数据接口 (80/443 等非 DNS/NTP 端口，防 SSRF 窃取 IAM 凭证)
        ip daddr { 169.254.169.254, 100.100.100.200 } jump act_block_meta

        # 5. 放行自动探测的网关/DNS 及用户白名单目标 IP
        ip daddr @allow_ipv4 accept
        ip6 daddr @allow_ipv6 accept

        # 6. 封禁私有内网横向渗透扫描
        ip daddr @private_ipv4 jump act_block_lan
        ip6 daddr @private_ipv6 jump act_block_lan
NFT_OUT_TOP

        if [[ -n "${ALLOW_PORT_ELEMENTS}" ]]; then
            cat << 'NFT_ALLOW_P'

        # 6. 放行用户自定义端口白名单
        meta l4proto { tcp, udp } th dport @allow_ports accept
NFT_ALLOW_P
        fi

        cat << 'NFT_OUT_MID'

        # 7. 全封泛滥邮件发送端口 (SMTP / SMTPS / Submission)
        tcp dport { 25, 465, 587, 2525 } jump act_block_mail

        # 8. 封禁高危渗透 / 数据库 / 缓存 / UDP 反射放大端口
        tcp dport @danger_tcp_ports jump act_block_danger
        udp dport @danger_udp_ports jump act_block_danger
NFT_OUT_MID

        if [[ "${BLOCK_BT_PORTS}" == "1" ]]; then
            cat << 'NFT_BT'

        # 9. 封禁常见 BT/PT 端口
        meta l4proto { tcp, udp } th dport { 6881-6889, 6969, 51413 } jump act_block_bt
NFT_BT
        fi

        if [[ "${OPS_MODE}" == "block" ]]; then
            cat << 'NFT_OPS_BLK'

        # 10. 敏感运维端口 (严格模式: 直接封禁出站)
        tcp dport { 22, 3389, 5900 } jump act_block_ops
NFT_OPS_BLK
        else
            cat << NFT_OPS_LIM

        # 10. 敏感运维端口 (开发者兼容模式: 允许正常 SSH/RDP，严防暴力破解)
        tcp dport { 22, 3389, 5900 } tcp flags & (fin|syn|rst|ack) == syn add @ops_per_dst_v4 { ip daddr limit rate over ${OPS_DST_RATE}/minute burst ${OPS_DST_BURST} packets } jump act_block_ops
        tcp dport { 22, 3389, 5900 } tcp flags & (fin|syn|rst|ack) == syn add @ops_per_dst_v6 { ip6 daddr limit rate over ${OPS_DST_RATE}/minute burst ${OPS_DST_BURST} packets } jump act_block_ops
        tcp dport { 22, 3389, 5900 } tcp flags & (fin|syn|rst|ack) == syn limit rate over ${OPS_GLOBAL_RATE}/minute burst ${OPS_GLOBAL_BURST} packets jump act_block_ops
NFT_OPS_LIM
        fi

        cat << NFT_BEHAVIOR

        # 11. 宽松行为防护: 单目标 IP 新建 TCP SYN 限频 (防单站 CC/爆破，不影响多用户正常浏览)
        tcp flags & (fin|syn|rst|ack) == syn add @syn_per_dst_v4 { ip daddr limit rate over ${SYN_DST_RATE}/second burst ${SYN_DST_BURST} packets } jump act_drop_syn
        tcp flags & (fin|syn|rst|ack) == syn add @syn_per_dst_v6 { ip6 daddr limit rate over ${SYN_DST_RATE}/second burst ${SYN_DST_BURST} packets } jump act_drop_syn

        # 12. 宽松行为防护: 非标端口整机新建 TCP SYN 限频 (防 Nmap/Masscan 全网扫端口)
        tcp dport != { 53, 80, 443, 8080, 8443 } tcp flags & (fin|syn|rst|ack) == syn limit rate over ${SCAN_TCP_RATE}/second burst ${SCAN_TCP_BURST} packets jump act_drop_scan

        # 13. 宽松行为防护: 非 53/443 新建 UDP 限频 (防 UDP Flood / BT DHT 泛洪，不伤 QUIC/语音/游戏)
        ct state new udp dport != { 53, 443 } limit rate over ${UDP_NEW_RATE}/second burst ${UDP_NEW_BURST} packets jump act_drop_udp

        # 14. 出站 ICMP Ping 限频
        icmp type echo-request limit rate over ${ICMP_RATE}/second burst ${ICMP_BURST} packets jump act_drop_icmp
        icmpv6 type echo-request limit rate over ${ICMP_RATE}/second burst ${ICMP_BURST} packets jump act_drop_icmp
    }

    chain forward {
        type filter hook forward priority -10; policy accept;

        ct state established,related accept
        ip daddr { 169.254.169.254, 100.100.100.200 } jump act_block_meta
        ip daddr @allow_ipv4 accept
        ip6 daddr @allow_ipv6 accept
        ip daddr @private_ipv4 jump act_block_lan
        ip6 daddr @private_ipv6 jump act_block_lan
        tcp dport { 25, 465, 587, 2525 } jump act_block_mail
        tcp dport @danger_tcp_ports jump act_block_danger
        udp dport @danger_udp_ports jump act_block_danger
NFT_BEHAVIOR
        if [[ "${BLOCK_BT_PORTS}" == "1" ]]; then
            echo "        meta l4proto { tcp, udp } th dport { 6881-6889, 6969, 51413 } jump act_block_bt"
        fi
        if [[ "${OPS_MODE}" == "block" ]]; then
            echo "        tcp dport { 22, 3389, 5900 } jump act_block_ops"
        fi
        echo "    }"
        echo "}"
    } > "${ABUSE_NFT_FILE}"
}

action_start() {
    load_config
    modprobe nf_tables nf_conntrack nft_limit 2>/dev/null || true

    generate_nft_file
    nft -c -f "${ABUSE_NFT_FILE}"
    nft -f "${ABUSE_NFT_FILE}"

    local mode_label="开发者兼容模式 (22/3389/5900 限频防爆破)"
    [[ "${OPS_MODE}" == "block" ]] && mode_label="严格模式 (22/3389/5900 直接封禁)"

    echo -e "${GREEN}[SUCCESS]${NC} 防滥用安全盾 (table inet anti_abuse) 已原子加载生效！"
    echo -e "  * 邮件端口 (25/465/587/2525): 全部封禁"
    echo -e "  * 云元数据 & 私有内网扫描:    已阻断 (已自动放行本机网关/DNS)"
    echo -e "  * 敏感运维端口 (22/3389/5900): ${mode_label}"
    echo -e "  * 宽松行为限频: 单目标SYN=${SYN_DST_RATE}/s(突发${SYN_DST_BURST}) | 非标扫端口=${SCAN_TCP_RATE}/s | 新UDP=${UDP_NEW_RATE}/s"
    echo -e "  * 审计日志:     $( [[ "${ENABLE_LOG}" == "1" ]] && echo "已开启 (${LOG_RATE})" || echo "已关闭" )"
}

action_stop() {
    nft delete table inet anti_abuse 2>/dev/null || true
    echo -e "${GREEN}[OK]${NC} 已暂停防滥用安全盾 (未影响 geo_block 与 proxy_qos)。"
}

action_logs() {
    local lines="${1:-50}"
    echo -e "${CYAN}================== 最近 ${lines} 条防滥用拦截日志 ==================${NC}"
    if command -v journalctl >/dev/null 2>&1; then
        journalctl -k --grep="ANTI-ABUSE" -n "${lines}" --no-pager 2>/dev/null || echo "  (暂无拦截日志)"
    else
        dmesg -T 2>/dev/null | grep "ANTI-ABUSE" | tail -n "${lines}" || echo "  (暂无拦截日志)"
    fi
    echo -e "${CYAN}===================================================================${NC}"
}

action_status() {
    load_config 2>/dev/null || true

    echo -e "${CYAN}==================== 防滥用安全盾 (anti_abuse) 状态 ====================${NC}"
    if nft list table inet anti_abuse >/dev/null 2>&1; then
        echo -e "运行状态:   ${GREEN}运行中 (table inet anti_abuse 已加载, priority -10)${NC}"
    else
        echo -e "运行状态:   ${RED}未运行 (table inet anti_abuse 不存在)${NC}"
    fi

    local coexist=""
    nft list table inet geo_block >/dev/null 2>&1 && coexist+="[geo_block:正常] "
    nft list table inet proxy_qos >/dev/null 2>&1 && coexist+="[proxy_qos:正常] "
    echo -e "多表共存:   ${GREEN}${coexist:-无其他模块运行}${NC}"

    if [[ -f "${ABUSE_CONFIG_FILE}" ]]; then
        echo -e "\n${CYAN}[当前策略配置 (${ABUSE_CONFIG_FILE})]${NC}"
        echo "  - 邮件端口全封:     TCP 25, 465, 587, 2525"
        echo "  - 敏感运维端口:     ${OPS_MODE} (22/3389/5900; 限频=${OPS_DST_RATE}/min 单目标, ${OPS_GLOBAL_RATE}/min 整机)"
        echo "  - 宽松防攻击限频:   单目标SYN=${SYN_DST_RATE}/s(突发${SYN_DST_BURST}) | 非标TCP=${SCAN_TCP_RATE}/s | 非53/443 UDP=${UDP_NEW_RATE}/s"
        echo "  - 审计日志:         ENABLE_LOG=${ENABLE_LOG} (${LOG_RATE})"
    fi

    if nft list table inet anti_abuse >/dev/null 2>&1; then
        echo -e "\n${CYAN}[各类滥用实时拦截统计]${NC}"
        for pair in \
            "act_block_mail:垃圾邮件(25/465/587/2525)" \
            "act_block_meta:云元数据探测(SSRF)" \
            "act_block_lan:私有内网扫描" \
            "act_block_danger:高危渗透/数据库/反射端口" \
            "act_block_bt:BT/PT常见端口" \
            "act_block_ops:敏感运维端口(22/3389/5900)" \
            "act_drop_syn:单目标SYN超限(CC/爆破)" \
            "act_drop_scan:非标端口扫描" \
            "act_drop_udp:异常UDP泛洪/DHT" \
            "act_drop_icmp:ICMP Ping泛洪"; do
            local ch="${pair%%:*}"
            local label="${pair#*:}"
            local stat
            stat=$(nft list chain inet anti_abuse "$ch" 2>/dev/null | grep -oE 'packets [0-9]+ bytes [0-9]+' | head -n 1 || echo "packets 0 bytes 0")
            printf "  - %-28s %s\n" "${label}:" "${stat}"
        done
    fi
    echo -e "${CYAN}========================================================================${NC}"
}

action_whitelist() {
    local op="${1:-}"
    local target="${2:-}"

    if [[ -z "$op" ]]; then
        echo "请选择防滥用白名单操作:"
        echo "  1) 添加放行目标 IP / 网段 (IPv4/IPv6)"
        echo "  2) 删除放行目标 IP / 网段"
        echo "  3) 添加放行目标端口 (如 3306 或 587)"
        echo "  4) 删除放行目标端口"
        echo "  5) 查看当前白名单"
        read -r -p "请输入选项 [1-5]: " ch
        case "$ch" in
            1) op="add-ip" ;;
            2) op="del-ip" ;;
            3) op="add-port" ;;
            4) op="del-port" ;;
            5) op="list" ;;
            *) echo "无效选项"; return 1 ;;
        esac
    fi

    case "$op" in
        list)
            echo -e "${CYAN}自定义 IPv4 白名单:${NC}"
            cat "${ABUSE_WHITELIST_IPV4}" 2>/dev/null || echo "  (无)"
            echo -e "${CYAN}自定义 IPv6 白名单:${NC}"
            cat "${ABUSE_WHITELIST_IPV6}" 2>/dev/null || echo "  (无)"
            echo -e "${CYAN}自定义放行端口白名单:${NC}"
            cat "${ABUSE_WHITELIST_PORTS}" 2>/dev/null || echo "  (无)"
            return 0
            ;;
        add-ip|del-ip)
            [[ -z "$target" ]] && read -r -p "请输入目标 IP 或 CIDR: " target
            [[ -z "$target" ]] && { echo "输入不能为空"; return 1; }
            local f="${ABUSE_WHITELIST_IPV4}"
            [[ "$target" == *:* ]] && f="${ABUSE_WHITELIST_IPV6}"
            touch "$f"
            if [[ "$op" == "add-ip" ]]; then
                grep -qxF "$target" "$f" || echo "$target" >> "$f"
                echo -e "${GREEN}[OK]${NC} 已添加白名单 IP: ${target}"
            else
                sed -i "\|^${target}$|d" "$f"
                echo -e "${GREEN}[OK]${NC} 已移除白名单 IP: ${target}"
            fi
            action_start
            ;;
        add-port|del-port)
            [[ -z "$target" ]] && read -r -p "请输入端口号 (如 587 或 3306): " target
            [[ ! "$target" =~ ^[0-9]+(-[0-9]+)?$ ]] && { echo "端口格式无效"; return 1; }
            touch "${ABUSE_WHITELIST_PORTS}"
            if [[ "$op" == "add-port" ]]; then
                grep -qxF "$target" "${ABUSE_WHITELIST_PORTS}" || echo "$target" >> "${ABUSE_WHITELIST_PORTS}"
                echo -e "${GREEN}[OK]${NC} 已添加放行端口: ${target}"
            else
                sed -i "\|^${target}$|d" "${ABUSE_WHITELIST_PORTS}"
                echo -e "${GREEN}[OK]${NC} 已移除放行端口: ${target}"
            fi
            action_start
            ;;
        *)
            echo "用法: $0 whitelist {list | add-ip <IP> | del-ip <IP> | add-port <PORT> | del-port <PORT>}"
            return 1
            ;;
    esac
}

case "${1:-status}" in
    start|reload|restart|restore)
        action_start
        ;;
    stop)
        action_stop
        ;;
    status)
        action_status
        ;;
    logs)
        action_logs "${2:-50}"
        ;;
    whitelist)
        shift
        action_whitelist "$@"
        ;;
    *)
        echo "用法: $0 {start|reload|stop|status|logs [N]|whitelist}"
        exit 1
        ;;
esac
ABUSE_CTL_EOF

    chmod 750 "${ABUSE_CORE_SCRIPT}"
    ln -sf "${ABUSE_CORE_SCRIPT}" "${ABUSE_CLI_LINK}"
}

setup_abuse_systemd() {
    cat << EOF > "${ABUSE_SYSTEMD_SERVICE}"
[Unit]
Description=Nftables Anti-Abuse Shield for Proxy Node (anti_abuse)
After=network-online.target nftables.service geo-block.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${ABUSE_CORE_SCRIPT} start
ExecStop=${ABUSE_CORE_SCRIPT} stop

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable anti-abuse.service >/dev/null 2>&1 || true
}

do_abuse_install() {
    log_title "配置 / 更新「防滥用安全盾 (table inet anti_abuse)」"
    check_root
    install_dependencies

    mkdir -p "${ABUSE_DIR}"
    chmod 750 "${ABUSE_DIR}"
    touch "${ABUSE_WHITELIST_IPV4}" "${ABUSE_WHITELIST_IPV6}" "${ABUSE_WHITELIST_PORTS}"
    chmod 640 "${ABUSE_WHITELIST_IPV4}" "${ABUSE_WHITELIST_IPV6}" "${ABUSE_WHITELIST_PORTS}"

    local ops_mode="ratelimit"
    local ops_dst_rate="10"
    local ops_dst_burst="15"
    local ops_global_rate="60"
    local ops_global_burst="90"
    local syn_dst_rate="100"
    local syn_dst_burst="200"
    local scan_tcp_rate="100"
    local scan_tcp_burst="200"
    local udp_new_rate="80"
    local udp_new_burst="150"
    local enable_log="1"

    echo -e "请选择防滥用安全策略档位 (均全封邮件 25/465/587/2525、云元数据、私有内网、高危渗透与 BT 端口):"
    echo -e "  ${BOLD}1.${NC} 标准防护 - 开发者兼容 [推荐] (22/3389/5900 允许出站但限频防爆破 | 宽松防扫/CC限频 | 开启日志)"
    echo -e "  ${BOLD}2.${NC} 严格模式                     (直接全封 22/3389/5900 出站 | 宽松防扫/CC限频 | 开启日志)"
    echo -e "  ${BOLD}3.${NC} 自定义限频参数"
    read -r -p "请输入档位编号 [1-3] (默认 1): " abuse_choice
    abuse_choice="${abuse_choice:-1}"

    case "$abuse_choice" in
        1)
            ops_mode="ratelimit"
            ;;
        2)
            ops_mode="block"
            ;;
        3)
            read -r -p "敏感运维端口 (22/3389/5900) 处理方式 [1=限频防爆破(推荐) / 2=直接封禁] (默认 1): " in_ops
            if [[ "${in_ops:-1}" == "2" ]]; then
                ops_mode="block"
            else
                ops_mode="ratelimit"
                read -r -p "单目标 IP 每分钟允许新 SSH/RDP 连接数 [默认 10]: " in_od
                ops_dst_rate="${in_od:-10}"
                ops_dst_burst=$(( ops_dst_rate + 5 ))
            fi
            read -r -p "单目标 IP 每秒最大新建 TCP SYN 数 (宽松防CC/爆破) [默认 100]: " in_syn
            syn_dst_rate="${in_syn:-100}"
            syn_dst_burst=$(( syn_dst_rate * 2 ))

            read -r -p "非标端口整机每秒最大新建 TCP SYN 数 (防全网扫端口) [默认 100]: " in_scan
            scan_tcp_rate="${in_scan:-100}"
            scan_tcp_burst=$(( scan_tcp_rate * 2 ))

            read -r -p "非 53/443 每秒最大新建 UDP 流数 (防UDP Flood/BT DHT) [默认 80]: " in_udp
            udp_new_rate="${in_udp:-80}"
            udp_new_burst=$(( udp_new_rate * 2 ))

            read -r -p "是否开启低频拦截审计日志 (每类最多 5条/分钟，不撑爆硬盘)? [Y/n]: " in_log
            if [[ "$in_log" =~ ^[nN]$ ]]; then enable_log="0"; else enable_log="1"; fi
            ;;
        *)
            log_error "无效选项，取消配置。"
            return 1
            ;;
    esac

    cat << EOF > "${ABUSE_CONFIG_FILE}"
# /etc/anti-abuse/abuse.env - 代理节点防滥用安全盾配置
OPS_MODE="${ops_mode}"
OPS_DST_RATE="${ops_dst_rate}"
OPS_DST_BURST="${ops_dst_burst}"
OPS_GLOBAL_RATE="${ops_global_rate}"
OPS_GLOBAL_BURST="${ops_global_burst}"
SYN_DST_RATE="${syn_dst_rate}"
SYN_DST_BURST="${syn_dst_burst}"
SCAN_TCP_RATE="${scan_tcp_rate}"
SCAN_TCP_BURST="${scan_tcp_burst}"
UDP_NEW_RATE="${udp_new_rate}"
UDP_NEW_BURST="${udp_new_burst}"
ICMP_RATE="10"
ICMP_BURST="20"
ENABLE_LOG="${enable_log}"
LOG_RATE="5/minute"
BLOCK_BT_PORTS="1"
EOF
    chmod 640 "${ABUSE_CONFIG_FILE}"

    create_abuse_core_script
    setup_abuse_systemd
    systemctl restart anti-abuse.service
    "${ABUSE_CORE_SCRIPT}" status
}

# 非交互一键安装默认「标准防护 - 开发者兼容宽松模式」防滥用安全盾
do_abuse_install_default() {
    log_title "自动配置「防滥用安全盾 (默认宽松 / 开发者兼容模式)」"
    check_root
    install_dependencies

    mkdir -p "${ABUSE_DIR}"
    chmod 750 "${ABUSE_DIR}"
    touch "${ABUSE_WHITELIST_IPV4}" "${ABUSE_WHITELIST_IPV6}" "${ABUSE_WHITELIST_PORTS}"
    chmod 640 "${ABUSE_WHITELIST_IPV4}" "${ABUSE_WHITELIST_IPV6}" "${ABUSE_WHITELIST_PORTS}"

    cat << 'EOF' > "${ABUSE_CONFIG_FILE}"
# /etc/anti-abuse/abuse.env - 代理节点防滥用安全盾配置 (默认宽松/开发者兼容模式)
OPS_MODE="ratelimit"
OPS_DST_RATE="10"
OPS_DST_BURST="15"
OPS_GLOBAL_RATE="60"
OPS_GLOBAL_BURST="90"
SYN_DST_RATE="100"
SYN_DST_BURST="200"
SCAN_TCP_RATE="100"
SCAN_TCP_BURST="200"
UDP_NEW_RATE="80"
UDP_NEW_BURST="150"
ICMP_RATE="10"
ICMP_BURST="20"
ENABLE_LOG="1"
LOG_RATE="5/minute"
BLOCK_BT_PORTS="1"
EOF
    chmod 640 "${ABUSE_CONFIG_FILE}"

    create_abuse_core_script
    setup_abuse_systemd
    systemctl restart anti-abuse.service
    "${ABUSE_CORE_SCRIPT}" status
}

# 一键双装: 国内 IP 出站屏蔽 (BGP精准源) + 防滥用安全盾 (默认宽松模式)
do_install_bundle() {
    do_install
    do_abuse_install_default
    echo -e "
${GREEN}================================================================${NC}"
    echo -e "${GREEN} 一键双装完成！国内 IP 屏蔽 (geo_block) + 防滥用安全盾 (anti_abuse) 均已激活！${NC}"
    echo -e "${GREEN}================================================================${NC}
"
}

do_abuse_uninstall() {
    log_title "卸载防滥用安全盾 (保留 geo_block 与 proxy_qos)"
    check_root

    systemctl stop anti-abuse.service 2>/dev/null || true
    systemctl disable anti-abuse.service 2>/dev/null || true
    if [[ -x "${ABUSE_CORE_SCRIPT}" ]]; then
        "${ABUSE_CORE_SCRIPT}" stop 2>/dev/null || true
    else
        nft delete table inet anti_abuse 2>/dev/null || true
    fi

    rm -f "${ABUSE_SYSTEMD_SERVICE}" "${ABUSE_CLI_LINK}" "${ABUSE_CORE_SCRIPT}"
    rm -rf "${ABUSE_DIR}"
    systemctl daemon-reload 2>/dev/null || true

    log_info "防滥用安全盾已彻底卸载，geo_block 与 proxy_qos (如已安装) 未受任何影响。"
}

# 10. 交互式菜单展示
show_menu() {
    clear 2>/dev/null || true
    echo -e "${CYAN}====================================================================${NC}"
    echo -e "${CYAN}  代理节点 nftables 一体化套件 (国内屏蔽 + 蓄水池限速 + 防滥用盾)  ${NC}"
    echo -e "${CYAN}====================================================================${NC}"

    # 动态显示三模块状态看板
    local install_status run_status qos_status qos_summary="" abuse_status abuse_summary=""
    if is_installed; then
        install_status="${GREEN}已安装${NC}"
    else
        install_status="${RED}未安装${NC}"
    fi

    if is_running; then
        run_status="${GREEN}运行中${NC}"
    else
        run_status="${RED}未运行${NC}"
    fi

    if is_qos_running; then
        qos_status="${GREEN}运行中${NC}"
        if [[ -f "${QOS_CONFIG_FILE}" ]]; then
            # shellcheck source=/dev/null
            source "${QOS_CONFIG_FILE}" 2>/dev/null || true
            qos_summary=" (水池:${QOS_DL_BURST_MB:-?}M | 水流:${QOS_USER_RATE_MBPS:-?}Mbps | 总池:${QOS_BULK_POOL_KBIT:-?}kbit)"
        fi
    elif is_qos_installed; then
        qos_status="${YELLOW}已暂停${NC}"
    else
        qos_status="${RED}未配置${NC}"
    fi

    if is_abuse_running; then
        abuse_status="${GREEN}运行中${NC}"
        if [[ -f "${ABUSE_CONFIG_FILE}" ]]; then
            # shellcheck source=/dev/null
            source "${ABUSE_CONFIG_FILE}" 2>/dev/null || true
            local om="兼容限频"
            [[ "${OPS_MODE:-ratelimit}" == "block" ]] && om="严格封禁"
            abuse_summary=" (运维端口:${om} | 日志:$( [[ "${ENABLE_LOG:-1}" == "1" ]] && echo "开" || echo "关" ))"
        fi
    elif is_abuse_installed; then
        abuse_status="${YELLOW}已暂停${NC}"
    else
        abuse_status="${RED}未配置${NC}"
    fi

    echo -e "国内屏蔽 (geo_block):  安装:[${install_status}] | 状态:[${run_status}]"
    echo -e "蓄水限速 (proxy_qos):  状态:[${qos_status}]${qos_summary}"
    echo -e "防滥用盾 (anti_abuse): 状态:[${abuse_status}]${abuse_summary}"
    echo -e "共存架构: 三表独立 (proxy_qos -150 / anti_abuse -10 / geo_block 0)，零冲突"
    echo -e "${CYAN}------------------- [ 模块一: 国内 IP 出站屏蔽 ] -------------------${NC}"
    echo -e "  ${BOLD}1.${NC}  ${GREEN}[一键推荐]${NC} 安装/更新 国内 IP 屏蔽 + 防滥用安全盾 (默认宽松模式)"
    echo -e "  ${BOLD}2.${NC}  卸载国内 IP 拦截服务"
    echo -e "  ${BOLD}3.${NC}  查看国内 IP 拦截状态与统计"
    echo -e "  ${BOLD}4.${NC}  手动立即拉取更新中国 IP 列表"
    echo -e "  ${BOLD}5.${NC}  测试目标 IP 是否会被阻断"
    echo -e "  ${BOLD}6.${NC}  目标 IP 白名单管理 (添加 / 删除 / 查看)"
    echo -e "  ${BOLD}7.${NC}  暂停 / 恢复国内 IP 拦截"
    echo -e "${CYAN}------------------- [ 模块二: 蓄水池限速 & QoS ] -------------------${NC}"
    echo -e "  ${BOLD}8.${NC}  安装 / 修改单用户蓄水池限速策略 (预设 / 自定义)"
    echo -e "  ${BOLD}9.${NC}  查看蓄水池限速状态、实时计数与 HTB 队列"
    echo -e "  ${BOLD}10.${NC} 暂停 / 恢复蓄水池限速"
    echo -e "  ${BOLD}11.${NC} 卸载蓄水池限速策略 (不影响其他模块)"
    echo -e "${CYAN}------------------- [ 模块三: 防滥用安全盾 ] -----------------------${NC}"
    echo -e "  ${BOLD}12.${NC} 安装 / 切换防滥用策略 (全封邮件/内网/高危端口 + 宽松防扫描)"
    echo -e "  ${BOLD}13.${NC} 查看防滥用状态与各类攻击拦截统计"
    echo -e "  ${BOLD}14.${NC} 查看防滥用拦截审计日志 (最近 50 条)"
    echo -e "  ${BOLD}15.${NC} 暂停 / 恢复防滥用安全盾"
    echo -e "  ${BOLD}16.${NC} 防滥用白名单管理 (放行特定目标 IP 或端口)"
    echo -e "  ${BOLD}17.${NC} 卸载防滥用安全盾 (不影响其他模块)"
    echo -e "${CYAN}--------------------------------------------------------------------${NC}"
    echo -e "  ${BOLD}0.${NC}  退出菜单"
    echo -e "${CYAN}====================================================================${NC}"

    read -r -p "请输入选项数字 [0-17]: " menu_choice
    echo ""

    case "$menu_choice" in
        1)
            do_install_bundle
            ;;
        2)
            read -r -p "确定要彻底卸载国内 IP 拦截服务吗？[y/N]: " confirm_un
            if [[ "$confirm_un" =~ ^[yY]$ ]]; then
                do_uninstall
            else
                echo "已取消卸载。"
            fi
            ;;
        3)
            do_status
            ;;
        4)
            if is_installed; then
                "${CORE_SCRIPT}" update
            else
                log_error "服务尚未安装，请先选择 1 进行安装。"
            fi
            ;;
        5)
            if is_installed && is_running; then
                "${CORE_SCRIPT}" test
            else
                log_error "服务尚未运行，请先安装或启动服务。"
            fi
            ;;
        6)
            if is_installed; then
                "${CORE_SCRIPT}" whitelist
            else
                log_error "服务尚未安装，请先选择 1 进行安装。"
            fi
            ;;
        7)
            if ! is_installed; then
                log_error "服务尚未安装，请先选择 1 进行安装。"
            elif is_running; then
                read -r -p "当前正在运行拦截，是否暂停拦截？[y/N]: " confirm_pause
                if [[ "$confirm_pause" =~ ^[yY]$ ]]; then
                    "${CORE_SCRIPT}" stop
                fi
            else
                read -r -p "当前拦截未运行，是否恢复拦截？[y/N]: " confirm_resume
                if [[ "$confirm_resume" =~ ^[yY]$ ]]; then
                    "${CORE_SCRIPT}" restore
                fi
            fi
            ;;
        8)
            do_qos_install
            ;;
        9)
            if is_qos_installed; then
                "${QOS_CORE_SCRIPT}" status
            else
                log_error "蓄水池限速尚未配置，请先选择 8 进行安装。"
            fi
            ;;
        10)
            if ! is_qos_installed; then
                log_error "蓄水池限速尚未配置，请先选择 8 进行安装。"
            elif is_qos_running; then
                read -r -p "当前限速正在运行，是否暂停限速？[y/N]: " confirm_qpause
                if [[ "$confirm_qpause" =~ ^[yY]$ ]]; then
                    "${QOS_CORE_SCRIPT}" stop
                fi
            else
                read -r -p "当前限速已暂停，是否恢复限速？[y/N]: " confirm_qresume
                if [[ "$confirm_qresume" =~ ^[yY]$ ]]; then
                    "${QOS_CORE_SCRIPT}" start
                fi
            fi
            ;;
        11)
            read -r -p "确定要卸载蓄水池限速策略吗？(不影响其他模块) [y/N]: " confirm_qun
            if [[ "$confirm_qun" =~ ^[yY]$ ]]; then
                do_qos_uninstall
            else
                echo "已取消卸载。"
            fi
            ;;
        12)
            do_abuse_install
            ;;
        13)
            if is_abuse_installed; then
                "${ABUSE_CORE_SCRIPT}" status
            else
                log_error "防滥用安全盾尚未配置，请先选择 12 进行安装。"
            fi
            ;;
        14)
            if is_abuse_installed; then
                "${ABUSE_CORE_SCRIPT}" logs 50
            else
                log_error "防滥用安全盾尚未配置，请先选择 12 进行安装。"
            fi
            ;;
        15)
            if ! is_abuse_installed; then
                log_error "防滥用安全盾尚未配置，请先选择 12 进行安装。"
            elif is_abuse_running; then
                read -r -p "当前防滥用安全盾正在运行，是否暂停？[y/N]: " confirm_apause
                if [[ "$confirm_apause" =~ ^[yY]$ ]]; then
                    "${ABUSE_CORE_SCRIPT}" stop
                fi
            else
                read -r -p "当前防滥用安全盾已暂停，是否恢复？[y/N]: " confirm_aresume
                if [[ "$confirm_aresume" =~ ^[yY]$ ]]; then
                    "${ABUSE_CORE_SCRIPT}" start
                fi
            fi
            ;;
        16)
            if is_abuse_installed; then
                "${ABUSE_CORE_SCRIPT}" whitelist
            else
                log_error "防滥用安全盾尚未配置，请先选择 12 进行安装。"
            fi
            ;;
        17)
            read -r -p "确定要卸载防滥用安全盾吗？(不影响其他模块) [y/N]: " confirm_aun
            if [[ "$confirm_aun" =~ ^[yY]$ ]]; then
                do_abuse_uninstall
            else
                echo "已取消卸载。"
            fi
            ;;
        0)
            echo "感谢使用，再见！"
            exit 0
            ;;
        *)
            echo -e "${RED}输入无效，请输入数字 0 到 17。${NC}"
            ;;
    esac
}

# 主程序入口：支持直接带参数运行，无参数时启动交互式菜单
main() {
    check_root

    local action="${1:-menu}"
    case "$action" in
        1|install|--install)
            do_install_bundle
            ;;
        geo-only)
            do_install
            ;;
        2|uninstall|--uninstall)
            do_uninstall
            ;;
        3|status|--status)
            do_status
            ;;
        4|update|--update)
            if is_installed; then
                "${CORE_SCRIPT}" update
            else
                log_error "服务尚未安装，请先运行 '$0 1' 进行安装。"
            fi
            ;;
        5|test)
            shift
            if is_installed && is_running; then
                "${CORE_SCRIPT}" test "${1:-}"
            else
                log_error "服务未运行。"
            fi
            ;;
        6|whitelist)
            shift
            if is_installed; then
                "${CORE_SCRIPT}" whitelist "$@"
            else
                log_error "服务尚未安装。"
            fi
            ;;
        8|qos-install)
            do_qos_install
            ;;
        9|qos-status)
            if is_qos_installed; then
                "${QOS_CORE_SCRIPT}" status
            else
                log_error "蓄水池限速尚未配置。"
            fi
            ;;
        qos-start)
            if is_qos_installed; then
                "${QOS_CORE_SCRIPT}" start
            else
                log_error "蓄水池限速尚未配置。"
            fi
            ;;
        qos-stop)
            if is_qos_installed; then
                "${QOS_CORE_SCRIPT}" stop
            else
                log_error "蓄水池限速尚未配置。"
            fi
            ;;
        11|qos-uninstall)
            do_qos_uninstall
            ;;
        12|abuse-install)
            do_abuse_install
            ;;
        13|abuse-status)
            if is_abuse_installed; then
                "${ABUSE_CORE_SCRIPT}" status
            else
                log_error "防滥用安全盾尚未配置。"
            fi
            ;;
        14|abuse-logs)
            if is_abuse_installed; then
                "${ABUSE_CORE_SCRIPT}" logs "${2:-50}"
            else
                log_error "防滥用安全盾尚未配置。"
            fi
            ;;
        abuse-start)
            if is_abuse_installed; then
                "${ABUSE_CORE_SCRIPT}" start
            else
                log_error "防滥用安全盾尚未配置。"
            fi
            ;;
        abuse-stop)
            if is_abuse_installed; then
                "${ABUSE_CORE_SCRIPT}" stop
            else
                log_error "防滥用安全盾尚未配置。"
            fi
            ;;
        16|abuse-whitelist)
            shift
            if is_abuse_installed; then
                "${ABUSE_CORE_SCRIPT}" whitelist "$@"
            else
                log_error "防滥用安全盾尚未配置。"
            fi
            ;;
        17|abuse-uninstall)
            do_abuse_uninstall
            ;;
        menu|--menu|"")
            while true; do
                show_menu
                echo ""
                read -r -p "按回车键返回主菜单，或按 Ctrl+C 退出..." _
            done
            ;;
        *)
            echo "用法: $0 [1|install | 2|uninstall | 3|status | 4|update | 5|test <IP> | 6|whitelist | 8|qos-install | 9|qos-status | 11|qos-uninstall | 12|abuse-install | 13|abuse-status | 14|abuse-logs | 16|abuse-whitelist | 17|abuse-uninstall]"
            echo "直接运行 '$0' 可进入全功能交互式菜单。"
            exit 1
            ;;
    esac
}

main "$@"

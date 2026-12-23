#!/usr/bin/env bash
set -Eeuo pipefail
support=/usr/local/lib/lulei
unit=lulei.service
settings=/etc/lulei.env

usage() {
    cat <<'HELP'
用法: lulei 或 luleictl [命令]
  menu                                    打开管理菜单
  update [--version 版本 | --archive 文件] 安装指定版本或更新到最新发布版
  start | stop | restart | reload          管理路垒服务
  status                                  查看服务状态
  logs [-f]                               查看最近日志或持续查看
  username                                修改面板登录账号
  password                                修改面板登录密码
  version                                 查看已安装版本
  uninstall                               卸载路垒程序，保留站点数据和配置
HELP
}

die() { printf '%s\n' "$*" >&2; exit 1; }
require_root() { (( EUID == 0 )) || die "请使用 sudo 或 root 执行。"; }
lock_updates() {
    exec 9>/run/lock/lulei-install.lock
    flock -n 9 || die "另一个路垒更新、卸载或设置任务正在运行。"
}

change_credential() (
    local key=$1 value confirmation escaped tmp changed=0 running=0 port revision ready=0
    case "$key" in
        LULEI_ADMIN_USERNAME)
            IFS= read -r -p "新账号：" value || return 1
            [[ $value =~ ^[A-Za-z0-9._@-]{1,64}$ ]] || die "账号需要填写 1–64 个字母、数字或 ._@- 字符。"
            ;;
        LULEI_ADMIN_PASSWORD)
            IFS= read -rs -p "新密码（至少 16 个字符）：" value || return 1
            printf '\n'
            IFS= read -rs -p "再输入一次：" confirmation || return 1
            printf '\n'
            [[ $value == "$confirmation" ]] || die "两次密码输入不同。"
            [[ ${#value} -ge 16 && $value != *[[:cntrl:]]* ]] || die "密码至少需要 16 个字符，且不能包含控制字符。"
            ;;
    esac
    lock_updates
    [[ -f $settings && ! -L $settings ]] || die "找不到可修改的 /etc/lulei.env。"
    umask 077
    tmp=$(mktemp -d /etc/.lulei-auth.XXXXXX)
    finish() {
        local result=$?
        set +e
        if (( result != 0 && changed )); then
            if mv -fT -- "$tmp/previous" "$settings"; then
                if (( running )); then systemctl restart "$unit"; fi
                printf '%s\n' "已恢复之前的登录设置。"
            else
                printf '恢复登录设置失败，备份保存在 %s。\n' "$tmp/previous" >&2
                exit "$result"
            fi
        fi
        rm -f -- "$tmp/previous" "$tmp/next"
        rmdir -- "$tmp"
        exit "$result"
    }
    trap finish EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    cp -p -- "$settings" "$tmp/previous"
    # Keep unrelated assignments and comments verbatim. Let systemd parse the new quoted value.
    awk -v key="$key" '$0 !~ ("^[[:space:]]*" key "[[:space:]]*=")' "$settings" > "$tmp/next"
    escaped=${value//\\/\\\\}
    escaped=${escaped//\"/\\\"}
    printf '%s="%s"\n' "$key" "$escaped" >> "$tmp/next"
    unset value confirmation escaped
    if systemctl is-active --quiet "$unit"; then running=1; fi
    mv -fT -- "$tmp/next" "$settings"
    changed=1
    if (( running )); then
        systemctl restart "$unit"
        port=$(sed -nE 's/^[[:space:]]*LULEI_CONTROL_PORT[[:space:]]*=[[:space:]]*["\x27]?([0-9]+)["\x27]?[[:space:]]*$/\1/p' "$settings" | tail -n 1)
        port=${port:-9081}
        for _ in {1..20}; do
            if systemctl is-active --quiet "$unit" &&
                revision=$(curl --silent --fail --noproxy '*' --max-time 1 "http://127.0.0.1:$port/revision") &&
                [[ $revision =~ ^[0-9]+$ ]]; then
                ready=1
                break
            fi
            sleep 1
        done
        (( ready )) || die "重启检查失败。"
    fi
    changed=0
    if (( running )); then
        printf '%s\n' "登录设置已生效，请重新登录面板。"
    else
        printf '%s\n' "登录设置已保存，将在下次启动时生效。"
    fi
)

menu() {
    local choice action confirmation
    while true; do
        cat <<'MENU'

路垒管理
  1. 服务状态
  2. 启动服务
  3. 停止服务
  4. 重启服务
  5. 查看日志
  6. 更新路垒
  7. 修改登录账号
  8. 修改登录密码
  9. 卸载路垒
  0. 退出
MENU
        IFS= read -r -p "请选择 [0–9]：" choice || break
        case "$choice" in
            1) action=status ;;
            2) action=start ;;
            3) action=stop ;;
            4) action=restart ;;
            5) action=logs ;;
            6) action=update ;;
            7) action=username ;;
            8) action=password ;;
            9)
                IFS= read -r -p "卸载程序，保留站点、证书和配置。确认？[y/N] " confirmation || break
                [[ $confirmation == [yY] ]] || continue
                if "$0" uninstall; then return; fi
                continue
                ;;
            0) break ;;
            *) printf '%s\n' "请选择菜单中的数字。"; continue ;;
        esac
        "$0" "$action" || true
    done
}

case "${1:-menu}" in
    menu) if [[ -t 0 ]]; then menu; else usage; fi ;;
    help|-h|--help) usage ;;
    version) cat "$support/VERSION" ;;
    status) exec systemctl --no-pager status "$unit" ;;
    logs)
        shift
        case "${1:-}" in
            '') exec journalctl -u "$unit" -n 100 --no-pager ;;
            -f) exec journalctl -u "$unit" -n 100 -f ;;
            *) usage >&2; exit 2 ;;
        esac ;;
    username) require_root; change_credential LULEI_ADMIN_USERNAME ;;
    password) require_root; change_credential LULEI_ADMIN_PASSWORD ;;
    start|stop|restart|reload|update|uninstall)
        require_root
        case "$1" in
            start|stop|restart|reload) exec systemctl "$1" "$unit" ;;
            update) shift; exec bash "$support/install.sh" "$@" ;;
            uninstall)
                lock_updates
                systemctl disable --now "$unit"
                rm -f -- /etc/systemd/system/lulei.service /usr/local/bin/lulei /usr/local/bin/luleictl \
                    "$support/install.sh" "$support/VERSION"
                rmdir -- "$support" 2>/dev/null || true
                systemctl daemon-reload
                printf '%s\n' "已卸载路垒。站点、证书和配置保留在 /var/lib/lulei 与 /etc/lulei.env。" ;;
        esac ;;
    *) usage >&2; exit 2 ;;
esac
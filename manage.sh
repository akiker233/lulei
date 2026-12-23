#!/usr/bin/env bash
set -Eeuo pipefail
support=/usr/local/lib/lulei
unit=lulei.service

usage() {
    cat <<'HELP'
用法: sudo luleictl <命令>
  update [--version v0.1.0 | --archive 文件]  安装指定版本或更新到最新发布版
  start | stop | restart | reload          管理路垒服务
  status                                  查看服务状态
  logs [-f]                               查看最近日志或持续查看
  version                                 查看已安装版本
  uninstall                               卸载路垒程序，保留站点数据和配置
HELP
}

case "${1:-help}" in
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
    start|stop|restart|reload|update|uninstall)
        if (( EUID != 0 )); then
            printf '%s\n' "请使用 sudo 或 root 执行。" >&2
            exit 1
        fi
        case "$1" in
            start|stop|restart|reload) exec systemctl "$1" "$unit" ;;
            update) shift; exec bash "$support/install.sh" "$@" ;;
            uninstall)
                exec 9>/run/lock/lulei-install.lock
                flock -n 9 || { printf '%s\n' "另一个路垒安装或卸载任务正在运行。" >&2; exit 1; }
                systemctl disable --now "$unit"
                rm -f -- /etc/systemd/system/lulei.service /usr/local/bin/lulei /usr/local/bin/luleictl \
                    "$support/install.sh" "$support/VERSION"
                rmdir -- "$support" 2>/dev/null || true
                systemctl daemon-reload
                printf '%s\n' "已卸载路垒。站点、证书和配置保留在 /var/lib/lulei 与 /etc/lulei.env。" ;;
        esac ;;
    *) usage >&2; exit 2 ;;
esac
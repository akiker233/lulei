#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

usage() {
    cat <<'HELP'
安装或更新路垒（Linux systemd、amd64 / arm64）
用法: sudo bash install.sh [--version v0.1.0 | --archive /path/lulei-linux-amd64.tar.gz]
使用本地安装包时，同目录须有对应的 .sha256 文件。
HELP
}

repo=https://github.com/akiker233/lulei
archive=
version=
while (( $# )); do
    case "$1" in
        --version) (( $# >= 2 )) || { usage; exit 2; }; version=$2; shift 2 ;;
        --archive) (( $# >= 2 )) || { usage; exit 2; }; archive=$2; shift 2 ;;
        -h|--help) usage; exit ;;
        *) usage >&2; exit 2 ;;
    esac
done
die() { printf '%s\n' "$*" >&2; exit 1; }
[[ -z $version || $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]] || die "无效的版本号"
[[ -z $version || -z $archive ]] || die "--version 和 --archive 只能选一个"
(( EUID == 0 )) || die "请使用 sudo 或 root 运行安装脚本"
[[ $(uname -s) == Linux && -d /run/systemd/system ]] || die "需要使用 systemd 的 Linux 环境"
for command in curl openssl sha256sum tar flock; do
    command -v "$command" >/dev/null || die "请先安装 $command"
done
[[ -x /usr/bin/openresty ]] || die "请先安装官方 OpenResty 软件包，使 /usr/bin/openresty 可用。"
case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "仅提供 amd64 与 arm64 安装包" ;;
esac

exec 9>/run/lock/lulei-install.lock
flock -n 9 || die "另一个路垒安装或卸载任务正在运行"
tmp=$(mktemp -d)
changed=0
was_active=0
bin=/usr/local/bin/lulei
unit=/etc/systemd/system/lulei.service
settings=/etc/lulei.env
support=/usr/local/lib/lulei
ctl=/usr/local/bin/luleictl
cleanup() {
    local code=$?
    if (( code != 0 && changed )); then
        systemctl stop lulei.service || true
        if [[ -f $tmp/previous-bin ]]; then
            install -m0755 "$tmp/previous-bin" "$bin"
        else
            rm -f -- "$bin"
        fi
        if [[ ! -f $tmp/previous-unit ]]; then
            systemctl disable lulei.service || true
            rm -f -- "$unit"
        fi
        systemctl daemon-reload || true
        if (( was_active )); then
            systemctl start lulei.service || printf '%s\n' "回滚后服务未启动，请查看 journalctl -u lulei。" >&2
        fi
    fi
    rm -rf -- "$tmp"
    exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

asset=lulei-linux-$arch.tar.gz
if [[ -n $archive ]]; then
    cp -- "$archive" "$tmp/$asset"
    cp -- "$archive.sha256" "$tmp/$asset.sha256"
else
    release_url="$repo/releases/latest/download"
    if [[ -n $version ]]; then
        release_url="$repo/releases/download/$version"
    fi
    for download in "$asset" "$asset.sha256"; do
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --connect-timeout 15 --retry 2 --max-time 180 -o "$tmp/$download" "$release_url/$download"
    done
fi
read -r checksum _ < "$tmp/$asset.sha256"
[[ $checksum =~ ^[0-9A-Fa-f]{64}$ ]] || die "安装包的 SHA-256 文件格式无效"
printf '%s  %s\n' "$checksum" "$tmp/$asset" | sha256sum --check --status || die "安装包校验失败"
for entry in lulei lulei.service manage.sh install.sh VERSION; do
    tar -xOzf "$tmp/$asset" "$entry" > "$tmp/$entry"
    [[ -s $tmp/$entry ]] || die "安装包缺少 $entry"
done
read -r installed_version < "$tmp/VERSION"
[[ $installed_version =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]] || die "安装包版本无效"
[[ -z $version || $version == "$installed_version" ]] || die "安装包版本与请求不符"

if ! getent group lulei >/dev/null; then
    groupadd --system lulei
fi
if ! id lulei >/dev/null 2>&1; then
    useradd --system --gid lulei --home-dir /var/lib/lulei --no-create-home --shell /usr/sbin/nologin lulei
fi
if [[ ! -e $settings ]]; then
    printf 'LULEI_ADMIN_PASSWORD=%s\n' "$(openssl rand -hex 24)" > "$tmp/environment"
    install -m0600 "$tmp/environment" "$settings"
    printf '%s\n' "已生成管理密码，保存在 $settings。"
fi

if systemctl is-active --quiet lulei.service; then was_active=1; fi
if [[ -f $unit ]]; then cp -p -- "$unit" "$tmp/previous-unit"; fi
if [[ -f $bin ]]; then cp -p -- "$bin" "$tmp/previous-bin"; fi
changed=1
if [[ ! -e $unit ]]; then install -m0644 "$tmp/lulei.service" "$unit"; fi
install -m0755 "$tmp/lulei" "$bin.new"
mv -fT -- "$bin.new" "$bin"
systemctl daemon-reload
systemctl restart lulei.service

control_port=$(sed -nE 's/^[[:space:]]*LULEI_CONTROL_PORT[[:space:]]*=[[:space:]]*["\x27]?([0-9]+)["\x27]?[[:space:]]*$/\1/p' "$settings" | tail -n 1)
control_port=${control_port:-9081}
ready=0
for _ in {1..20}; do
    if systemctl is-active --quiet lulei.service &&
        revision=$(curl --silent --fail --noproxy '*' --max-time 1 "http://127.0.0.1:$control_port/revision") &&
        [[ $revision =~ ^[0-9]+$ ]]; then
        ready=1
        break
    fi
    sleep 1
done
(( ready )) || die "路垒启动检查失败，正在恢复上一版本。请查看 journalctl -u lulei。"
systemctl enable lulei.service

install -d -m0755 "$support"
install -m0755 "$tmp/install.sh" "$support/install.sh"
install -m0644 "$tmp/VERSION" "$support/VERSION"
install -m0755 "$tmp/manage.sh" "$ctl"
changed=0
printf '路垒 %s 已安装。管理命令: sudo luleictl help\n' "$installed_version"
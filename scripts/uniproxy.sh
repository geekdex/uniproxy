#!/bin/sh
# UniProxy unified self-healing service manager
# - Portable: copy uniproxy, uniproxy.sh, and devices/<device>.sh to ANY directory
# - Zero persistent logs (stdout/stderr -> /dev/null; recent conns kept in RAM only)
# - Self-healing: if uniproxy exits unexpectedly, immediately cleans firewall rules (<0.1s) then restarts
#
# Usage:
#   ./uniproxy.sh {start|stop|restart|status|reset-password}
#   ./uniproxy.sh autostart {enable|disable|status} <device>

PATH="${PATH:-/usr/bin:/bin}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH

case "$0" in
    */*) _dir=${0%/*}; _base=${0##*/}; [ -z "$_dir" ] && _dir="/" ;;
    *)   _dir="."; _base="$0" ;;
esac
SCRIPT_DIR=$(cd "$_dir" 2>/dev/null && pwd)
[ -n "$SCRIPT_DIR" ] || { echo "[error] failed to resolve script directory" >&2; exit 1; }

DIR="$SCRIPT_DIR"
SELF="$DIR/$_base"
BIN="$DIR/uniproxy"
STATE="$DIR/state.json"

if [ -d /var/run ]; then
    WD_PID="/var/run/uniproxy-wd.pid"
    BIN_PID="/var/run/uniproxy.pid"
    STOP_FLAG="/var/run/uniproxy.stop"
elif [ -d /var ]; then
    WD_PID="/var/uniproxy-wd.pid"
    BIN_PID="/var/uniproxy.pid"
    STOP_FLAG="/var/uniproxy.stop"
else
    WD_PID="/tmp/uniproxy-wd.pid"
    BIN_PID="/tmp/uniproxy.pid"
    STOP_FLAG="/tmp/uniproxy.stop"
fi

list_devices() {
    _found=0
    if [ -d "$DIR/devices" ]; then
        for f in "$DIR/devices"/*.sh; do
            [ -f "$f" ] || continue
            _name=${f##*/}
            printf '  - %s\n' "${_name%.sh}"
            _found=1
        done
    fi
    if [ "$_found" -eq 0 ]; then
        printf '  (none found in %s/devices)\n' "$DIR"
    fi
}

usage() {
    echo "Usage:"
    echo "  $0 {start|stop|restart|status|reset-password}"
    echo "  $0 autostart {enable|disable|status} <device>"
    echo ""
    echo "Install directory: $DIR"
    echo "Available devices:"
    list_devices
}

check_root() {
    if command -v id >/dev/null 2>&1 && [ "$(id -u)" -ne 0 ]; then
        echo "[error] root privileges required (please run with sudo)" >&2
        exit 1
    fi
}

check_linux_env() {
    OS=$(uname -s)
    [ "$OS" = "Linux" ] || { echo "[error] Linux only (current: $OS)" >&2; exit 1; }
    check_root
    if ! command -v iptables >/dev/null 2>&1 && ! command -v nft >/dev/null 2>&1; then
        echo "[error] neither iptables nor nftables (nft) found; please install one first" >&2
        exit 1
    fi
}

cleanup_tproxy() {
    [ -x "$BIN" ] && "$BIN" --cleanup >/dev/null 2>&1 || true
    command -v nft >/dev/null 2>&1 && nft delete table inet uniproxy >/dev/null 2>&1 || true
    if command -v iptables >/dev/null 2>&1; then
        for bin in iptables ip6tables; do
            command -v "$bin" >/dev/null 2>&1 || continue
            if $bin -t nat -L UNIPROXY -n >/dev/null 2>&1 || $bin -L UNIPROXY_FWD -n >/dev/null 2>&1 || $bin -L UNIPROXY_IN -n >/dev/null 2>&1; then
                for iface_path in /sys/class/net/*; do
                    iface=${iface_path##*/}
                    [ "$iface" = "lo" ] && continue
                    while $bin -t nat -D PREROUTING -i "$iface" -j UNIPROXY 2>/dev/null; do :; done
                    while $bin -D FORWARD -i "$iface" -j UNIPROXY_FWD 2>/dev/null; do :; done
                    while $bin -D INPUT -i "$iface" -j UNIPROXY_IN 2>/dev/null; do :; done
                done
                $bin -t nat -F UNIPROXY 2>/dev/null; $bin -t nat -X UNIPROXY 2>/dev/null
                $bin -t nat -F UNIPROXY_PROXY 2>/dev/null; $bin -t nat -X UNIPROXY_PROXY 2>/dev/null
                $bin -F UNIPROXY_FWD 2>/dev/null; $bin -X UNIPROXY_FWD 2>/dev/null
                $bin -F UNIPROXY_FWD_PROXY 2>/dev/null; $bin -X UNIPROXY_FWD_PROXY 2>/dev/null
                $bin -F UNIPROXY_IN 2>/dev/null; $bin -X UNIPROXY_IN 2>/dev/null
            fi
            if $bin -t nat -L UNIPROXY_OUT -n >/dev/null 2>&1; then
                while $bin -t nat -D OUTPUT -j UNIPROXY_OUT 2>/dev/null; do :; done
                $bin -t nat -F UNIPROXY_OUT 2>/dev/null; $bin -t nat -X UNIPROXY_OUT 2>/dev/null
            fi
            if $bin -L UNIPROXY_OUT_FWD -n >/dev/null 2>&1; then
                while $bin -D OUTPUT -j UNIPROXY_OUT_FWD 2>/dev/null; do :; done
                $bin -F UNIPROXY_OUT_FWD 2>/dev/null; $bin -X UNIPROXY_OUT_FWD 2>/dev/null
            fi
        done
    fi
}

is_wd_running() {
    [ -f "$WD_PID" ] || return 1
    P=$(cat "$WD_PID" 2>/dev/null)
    [ -n "$P" ] && kill -0 "$P" 2>/dev/null
}

kill_pid_graceful() {
    _pid="$1"
    [ -n "$_pid" ] || return 0
    kill -0 "$_pid" 2>/dev/null || return 0
    kill "$_pid" 2>/dev/null || true
    if kill -0 "$_pid" 2>/dev/null; then
        sleep 1
    fi
    if kill -0 "$_pid" 2>/dev/null; then
        kill -9 "$_pid" 2>/dev/null || true
    fi
}

kill_uniproxy_procs() {
    if [ -f "$BIN_PID" ]; then
        _bp=$(cat "$BIN_PID" 2>/dev/null)
        kill_pid_graceful "$_bp"
        rm -f "$BIN_PID"
    fi
    if command -v pkill >/dev/null 2>&1; then
        pkill -x uniproxy 2>/dev/null || true
        if command -v pgrep >/dev/null 2>&1 && pgrep -x uniproxy >/dev/null 2>&1; then
            sleep 1
            pkill -9 -x uniproxy 2>/dev/null || true
        fi
    elif command -v killall >/dev/null 2>&1; then
        killall uniproxy 2>/dev/null || true
        sleep 1
        killall -9 uniproxy 2>/dev/null || true
    fi
}

watchdog_cleanup() {
    trap '' INT TERM HUP QUIT
    touch "$STOP_FLAG"
    if [ -n "${CHILD_PID:-}" ]; then
        kill_pid_graceful "$CHILD_PID"
    fi
    kill_uniproxy_procs
    cleanup_tproxy
    rm -f "$WD_PID" "$BIN_PID" "$STOP_FLAG"
    exit 0
}

watchdog_loop() {
    CHILD_PID=""
    echo $$ > "$WD_PID"
    rm -f "$STOP_FLAG" "$BIN_PID"
    trap watchdog_cleanup INT TERM HUP QUIT
    while [ ! -f "$STOP_FLAG" ]; do
        "$BIN" --state "$STATE" \
            --web-listen 0.0.0.0:9090 --mixed-listen 0.0.0.0:2334 --tcp-listen 0.0.0.0:12345 >/dev/null 2>&1 &
        CHILD_PID=$!
        echo "$CHILD_PID" > "$BIN_PID"
        wait "$CHILD_PID" || true
        CHILD_PID=""
        rm -f "$BIN_PID"
        cleanup_tproxy
        [ -f "$STOP_FLAG" ] && break
        sleep 2 &
        wait $! || true
    done
    rm -f "$WD_PID" "$BIN_PID" "$STOP_FLAG"
}

load_device_script() {
    DEVICE="$1"
    if [ -z "$DEVICE" ]; then
        echo "[error] device alias is required for autostart management" >&2
        echo "Usage: $0 autostart {enable|disable|status} <device>" >&2
        echo "Available devices:" >&2
        list_devices >&2
        exit 1
    fi
    case "$DEVICE" in
        *[!a-z0-9_-]*)
            echo "[error] invalid device alias '$DEVICE' (use lowercase letters, digits, '_' or '-')" >&2
            exit 1 ;;
    esac
    DEVICE_FILE="$DIR/devices/$DEVICE.sh"
    if [ ! -f "$DEVICE_FILE" ]; then
        echo "[error] device script not found: $DEVICE_FILE" >&2
        echo "Please ensure devices/$DEVICE.sh is copied into $DIR/devices/" >&2
        echo "Available devices:" >&2
        list_devices >&2
        exit 1
    fi
    # shellcheck source=/dev/null
    . "$DEVICE_FILE"
}

handle_autostart() {
    SUB="${1:-}"
    DEVICE="${2:-}"
    if [ $# -ne 2 ]; then
        echo "[error] invalid autostart arguments" >&2
        echo "Usage: $0 autostart {enable|disable|status} <device>" >&2
        echo "Available devices:" >&2
        list_devices >&2
        exit 1
    fi

    case "$SUB" in
        enable|disable|status) ;;
        *)
            echo "[error] unknown autostart action '$SUB' (expected: enable, disable, status)" >&2
            echo "Usage: $0 autostart {enable|disable|status} <device>" >&2
            exit 1 ;;
    esac

    load_device_script "$DEVICE"

    case "$SUB" in
        enable)
            check_root
            command -v device_autostart_enable >/dev/null 2>&1 || {
                echo "[error] $DEVICE_FILE does not implement device_autostart_enable" >&2
                exit 1
            }
            device_autostart_enable ;;
        disable)
            check_root
            command -v device_autostart_disable >/dev/null 2>&1 || {
                echo "[error] $DEVICE_FILE does not implement device_autostart_disable" >&2
                exit 1
            }
            device_autostart_disable ;;
        status)
            command -v device_autostart_status >/dev/null 2>&1 || {
                echo "[error] $DEVICE_FILE does not implement device_autostart_status" >&2
                exit 1
            }
            device_autostart_status ;;
    esac
}

ACTION="${1:-}"
case "$ACTION" in
    start|stop|restart|status|reset-password|_watchdog)
        if [ $# -ne 1 ]; then
            echo "[error] '$ACTION' does not accept extra arguments" >&2
            usage >&2
            exit 1
        fi ;;
esac

case "$ACTION" in
    -h|--help|help)
        usage; exit 0 ;;
    _watchdog)
        watchdog_loop ;;
    start)
        check_linux_env
        [ -x "$BIN" ] || { echo "[error] uniproxy binary not found or not executable: $BIN" >&2; exit 1; }
        is_wd_running && { echo "uniproxy already running (watchdog pid $(cat "$WD_PID"))"; exit 0; }
        rm -f "$STOP_FLAG"
        if command -v setsid >/dev/null 2>&1; then
            setsid /bin/sh "$SELF" _watchdog >/dev/null 2>&1 </dev/null &
        else
            (/bin/sh "$SELF" _watchdog >/dev/null 2>&1 </dev/null &)
        fi
        sleep 1
        echo "uniproxy started (self-healing enabled, zero disk log)"
        ;;
    stop)
        check_root
        touch "$STOP_FLAG"
        if [ -f "$WD_PID" ]; then
            P=$(cat "$WD_PID" 2>/dev/null)
            kill_pid_graceful "$P"
        fi
        kill_uniproxy_procs
        cleanup_tproxy
        rm -f "$WD_PID" "$BIN_PID" "$STOP_FLAG"
        echo "uniproxy stopped and firewall rules cleaned"
        ;;
    restart)
        /bin/sh "$SELF" stop
        sleep 1
        /bin/sh "$SELF" start
        ;;
    status)
        if is_wd_running; then echo "watchdog: running (pid $(cat "$WD_PID"))"; else echo "watchdog: stopped"; fi
        _bp=""
        if [ -f "$BIN_PID" ]; then
            _cand=$(cat "$BIN_PID" 2>/dev/null)
            [ -n "$_cand" ] && kill -0 "$_cand" 2>/dev/null && _bp="$_cand"
        fi
        if [ -n "$_bp" ]; then
            echo "uniproxy: running (pid $_bp)"
        elif command -v pgrep >/dev/null 2>&1; then
            PIDS=$(pgrep -x uniproxy 2>/dev/null || true)
            if [ -n "$PIDS" ]; then echo "uniproxy: running (pid $PIDS)"; else echo "uniproxy: stopped"; fi
        else
            ps | grep "uniproxy" | grep -v grep | grep -v "uniproxy.sh" || echo "uniproxy: stopped"
        fi
        if (command -v nft >/dev/null 2>&1 && nft list table inet uniproxy >/dev/null 2>&1) \
            || (command -v iptables >/dev/null 2>&1 && { iptables -t nat -L UNIPROXY_OUT -n >/dev/null 2>&1 || iptables -t nat -L UNIPROXY -n >/dev/null 2>&1; }); then
            echo "tproxy: ENABLED"
        else
            echo "tproxy: disabled"
        fi
        ;;
    autostart)
        shift
        handle_autostart "$@"
        ;;
    reset-password)
        [ -x "$BIN" ] || { echo "[error] uniproxy binary not found or not executable: $BIN" >&2; exit 1; }
        "$BIN" --reset-password --state "$STATE" || exit 1
        is_wd_running && /bin/sh "$SELF" restart
        echo "admin password has been reset to default: admin"
        ;;
    *)
        usage >&2; exit 1 ;;
esac

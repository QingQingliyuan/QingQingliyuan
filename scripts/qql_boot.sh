#!/system/bin/sh
# QingQingliyuan overlay bootstrap: sh /data/adb/AXIOM/qql_boot.sh [bp3|bp4]  (default bp4)
# bp3 = 主之路最新 main 断点解密3(method 6)   bp4 = 新支路最新 QingQingliyuan.tf.v*（同为断点解密3，method 6）
Q=/data/adb/AXIOM/qql
D=/data/local/tmp/qql-logfix
INI=/data/adb/AXIOM/config/dfm.ini
V=${1:-bp4}
mkdir -p "$D" "$Q"
[ -f "$INI.bak-lcs-20270101-pre-bpswitch" ] || cp "$INI" "$INI.bak-lcs-20270101-pre-bpswitch"
if [ "$V" = "bp3" ]; then
  M=6; BIN="$Q/QingQingliyuan.tf.main-v86"
else
  V=bp4; M=6
  # 新支路取目录里版本号最高的 QingQingliyuan.tf.v<数字>（CI 产物按此命名放入）
  BIN=""
  best=-1
  for f in "$Q"/QingQingliyuan.tf.v[0-9]*; do
    [ -f "$f" ] || continue
    n=${f##*/QingQingliyuan.tf.v}
    case "$n" in *[!0-9]*) continue;; esac
    if [ "$n" -gt "$best" ]; then best=$n; BIN=$f; fi
  done
  [ -n "$BIN" ] || BIN="$Q/QingQingliyuan.tf.v99"
fi
[ -f "$BIN" ] || { echo "missing $BIN"; exit 3; }
sed -i "s/^decrypt_method=.*/decrypt_method=$M/" "$INI"
if grep -q "^breakpoint_vec=" "$INI"; then sed -i "s/^breakpoint_vec=.*/breakpoint_vec=1/" "$INI"; else echo "breakpoint_vec=1" >> "$INI"; fi
if ! dmesg 2>/dev/null | grep -q "TwT\]: module init success"; then
  f=$(find /data/adb -maxdepth 4 -name "TwTLoader*" 2>/dev/null | head -n 1)
  [ -n "$f" ] || { echo "loader not found"; exit 2; }
  cp "$f" "$D/twtloader_copy.sh"; chmod 755 "$D/twtloader_copy.sh"
  # 优先注入最小 sepolicy 规则后直接加载，避免切换全局 SELinux 状态 (setenforce 0/1)
  # ksud sepolicy patch 每次只接受一条规则，逐条注入。
  for rule in "allow su kernel system module_load" "allow su shell_data_file file execute"; do
    if command -v ksud >/dev/null 2>&1; then
      ksud sepolicy patch "$rule" >/dev/null 2>&1 || true
    elif command -v magiskpolicy >/dev/null 2>&1; then
      magiskpolicy --live "$rule" >/dev/null 2>&1 || true
    fi
  done
  "$Q/twt_pty" "$D/twt_pty_boot.log"
  if ! dmesg 2>/dev/null | grep -q "TwT\]: module init success"; then
    # sepolicy 规则未放行时回退到短暂的 setenforce 0/1（默认开启，保证可用；设
    # QQLY_NO_SETENFORCE_FALLBACK=1 可强制不走回退）。
    if [ "${QQLY_NO_SETENFORCE_FALLBACK:-0}" != "1" ]; then
      echo "qql_boot: twt_pty load failed under enforcing SELinux, falling back to setenforce toggle"
      setenforce 0; "$Q/twt_pty" "$D/twt_pty_boot.log"; setenforce 1
    else
      echo "qql_boot: twt_pty load failed under enforcing SELinux (QQLY_NO_SETENFORCE_FALLBACK=1)"
    fi
  fi
  dmesg | grep -E "TwT\]: (module init success|success)" | tail -2
fi
cp -f "$Q/QingQingliyuan.sh" "$D/QingQingliyuan.sh"; chmod 755 "$D/QingQingliyuan.sh"
# 先 TERM 让旧实例走正常退出路径卸载 TwT 硬件断点（否则驱动 BRP 槽位泄漏 → ENOSPC），等它退出再启动
pkill -TERM -f QingQingliyuan.tf 2>/dev/null
i=0
while pgrep -f QingQingliyuan.tf >/dev/null 2>&1 && [ $i -lt 24 ]; do sleep 0.25; i=$((i+1)); done
pgrep -f QingQingliyuan.tf >/dev/null 2>&1 && { echo "qql_boot: old instance still alive, SIGKILL"; pkill -9 -f QingQingliyuan.tf; sleep 1; }
cd "$D" || exit 1
export QQLY_DRIVER_MODE=twt
export QQLY_ELF="$BIN"
echo "qql_boot: variant=$V method=$M elf=$BIN"
nohup ./QingQingliyuan.sh >"$D/stdout.log" 2>&1 &
sleep 3
ps -A | grep QingQingliyuan | head -2

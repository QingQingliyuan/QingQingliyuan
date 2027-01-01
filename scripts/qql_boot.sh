#!/system/bin/sh
# QingQingliyuan overlay bootstrap: sh /data/adb/AXIOM/qql_boot.sh [bp3|bp4]  (default bp4)
# bp3 = 主之路最新 main@0650b39 断点解密3(method 6)   bp4 = 新支路最新 v99 断点解密4(method 7)
Q=/data/adb/AXIOM/qql
D=/data/local/tmp/qql-logfix
INI=/data/adb/AXIOM/config/dfm.ini
V=${1:-bp4}
mkdir -p "$D" "$Q"
[ -f "$INI.bak-lcs-20270101-pre-bpswitch" ] || cp "$INI" "$INI.bak-lcs-20270101-pre-bpswitch"
if [ "$V" = "bp3" ]; then M=6; BIN="$Q/QingQingliyuan.tf.main-v86"; else V=bp4; M=7; BIN="$Q/QingQingliyuan.tf.v99"; fi
[ -f "$BIN" ] || { echo "missing $BIN"; exit 3; }
sed -i "s/^decrypt_method=.*/decrypt_method=$M/" "$INI"
if grep -q "^breakpoint_vec=" "$INI"; then sed -i "s/^breakpoint_vec=.*/breakpoint_vec=1/" "$INI"; else echo "breakpoint_vec=1" >> "$INI"; fi
if ! dmesg 2>/dev/null | grep -q "TwT\]: module init success"; then
  f=$(find /data/adb -maxdepth 4 -name "TwTLoader*" 2>/dev/null | head -n 1)
  [ -n "$f" ] || { echo "loader not found"; exit 2; }
  cp "$f" "$D/twtloader_copy.sh"; chmod 755 "$D/twtloader_copy.sh"
  setenforce 0; "$Q/twt_pty" "$D/twt_pty_boot.log"; setenforce 1
  dmesg | grep -E "TwT\]: (module init success|success)" | tail -2
fi
cp -f "$Q/QingQingliyuan.sh" "$D/QingQingliyuan.sh"; chmod 755 "$D/QingQingliyuan.sh"
pkill -f QingQingliyuan.tf; sleep 1
cd "$D" || exit 1
export QQLY_DRIVER_MODE=twt
export QQLY_ELF="$BIN"
echo "qql_boot: variant=$V method=$M elf=$BIN"
nohup ./QingQingliyuan.sh >"$D/stdout.log" 2>&1 &
sleep 3
ps -A | grep QingQingliyuan | head -2

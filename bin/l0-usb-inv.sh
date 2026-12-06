#!/bin/sh
# l0-usb-inv.sh — съём USB-инвентаря узла для реестра const/devices.md (приказ 2026-12-06)
echo "== host: $(hostname) $(date -Iseconds 2>/dev/null || date) =="
echo "-- lsusb --"
lsusb 2>/dev/null || echo "(нет lsusb — установите usbutils; ниже съём через /sys)"
echo "-- tree --"
lsusb -t 2>/dev/null
echo "-- devnodes --"
ls -la /dev/ttyACM* /dev/ttyUSB* /dev/hidraw* /dev/usb/ 2>/dev/null
echo "-- sys id:product --"
for d in /sys/bus/usb/devices/*-*; do
  [ -f "$d/idVendor" ] && echo "$(cat "$d/idVendor"):$(cat "$d/idProduct") $(cat "$d/manufacturer" 2>/dev/null) $(cat "$d/product" 2>/dev/null)"
done

#!/usr/bin/env bash
# Runs on ai.lan as sarm. Fetches and extracts exact Debian 12 .deb packages into disposable workspace.
set -euo pipefail
WORK=/mnt/array/qnex/squfs-r1r2-02
DEBS="$WORK/debs"
EX="$DEBS/extracted"

if [ -f "$EX/boot/vmlinuz-6.1.0-50-amd64" ] && [ -f "$EX/bin/busybox" ]; then
    echo "DEBS-ALREADY-PRESENT"
    exit 0
fi

mkdir -p "$DEBS" "$EX"
cd "$DEBS"
if [ ! -s Packages ]; then
    curl -sS http://deb.debian.org/debian/dists/bookworm/main/binary-amd64/Packages.gz | gzip -dc > Packages
fi

python3 - << 'PY'
import re
txt = open("Packages", encoding="utf-8", errors="replace").read()
want = {
    "linux-image-6.1.0-50-amd64": "6.1.176-1",
    "linux-headers-6.1.0-50-common": "6.1.176-1",
    "linux-headers-6.1.0-50-amd64": "6.1.176-1",
    "linux-kbuild-6.1": "6.1.176-1",
    "linux-compiler-gcc-12-x86": "6.1.176-1",
    "busybox-static": None,
}
found = {}
for block in txt.split("\n\n"):
    m = re.search(r"^Package: (.+)$", block, re.M)
    f = re.search(r"^Filename: (.+)$", block, re.M)
    v = re.search(r"^Version: (.+)$", block, re.M)
    if m and f and m.group(1) in want:
        if want[m.group(1)] is None or (v and v.group(1) == want[m.group(1)]):
            found[m.group(1)] = (f.group(1), v.group(1))
missing = [k for k in want if k not in found]
if missing:
    raise SystemExit(f"Missing packages: {missing}")
with open("resolved-urls.txt", "w") as out:
    for k in want:
        fn, ver = found[k]
        out.write(f"http://deb.debian.org/debian/{fn}\n")
        print(f"{k}={ver}")
PY

while read -r url; do
    fn=$(basename "$url")
    [ -s "$fn" ] || curl -sSLO "$url"
done < resolved-urls.txt

for d in *.deb; do
    dpkg-deb -x "$d" "$EX"
done
test -f "$EX/boot/vmlinuz-6.1.0-50-amd64"
test -f "$EX/bin/busybox"
echo "FETCH-DEBS-OK"

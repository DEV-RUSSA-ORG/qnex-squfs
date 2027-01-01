#!/usr/bin/env bash
# Runs on ai.lan as sarm. Fetches and SHA256-verifies Debian 12 .deb packages into disposable workspace.
set -euo pipefail
WORK=${WORK:-/mnt/array/qnex/squfs-r1r2-03}
DEBS="$WORK/debs"
EX="$DEBS/extracted"
mkdir -p "$DEBS" "$EX" "$WORK/logs"

if [ -f "$EX/boot/config-6.1.0-50-amd64" ] && [ -f "$EX/bin/busybox" ]; then
    echo "DEBS-ALREADY-PRESENT"
    exit 0
fi

cd "$DEBS"
curl -sS https://deb.debian.org/debian/dists/bookworm/InRelease -o InRelease
gpgv --keyring /usr/share/keyrings/debian-archive-keyring.gpg --output InRelease.cleartext InRelease 2>/dev/null
WANT_PKG=$(awk '/^SHA256:/{s=1;next} /^[A-Za-z]/{s=0} s && /main\/binary-amd64\/Packages\.xz$/ {print $1}' InRelease.cleartext)
curl -sS https://deb.debian.org/debian/dists/bookworm/main/binary-amd64/Packages.xz -o Packages.xz
GOT_PKG=$(sha256sum Packages.xz | awk '{print $1}')
echo "Packages.xz expected=$WANT_PKG actual=$GOT_PKG" | tee -a "$WORK/logs/kernel-checksums.log"
[ -n "$WANT_PKG" ] && [ "$WANT_PKG" = "$GOT_PKG" ]
xz -dc Packages.xz > Packages

python3 - << 'PY' | tee -a "$WORK/logs/kernel-checksums.log"
import re
txt = open("Packages", encoding="utf-8", errors="replace").read()
want = {
    "linux-image-6.1.0-50-amd64": "6.1.176-1",
    "busybox-static": None,
}
found = {}
for block in txt.split("\n\n"):
    m = re.search(r"^Package: (.+)$", block, re.M)
    f = re.search(r"^Filename: (.+)$", block, re.M)
    v = re.search(r"^Version: (.+)$", block, re.M)
    s = re.search(r"^SHA256: (.+)$", block, re.M)
    if m and f and s and m.group(1) in want:
        if want[m.group(1)] is None or (v and v.group(1) == want[m.group(1)]):
            found[m.group(1)] = (f.group(1), v.group(1), s.group(1))
missing = [k for k in want if k not in found]
if missing:
    raise SystemExit(f"Missing packages: {missing}")
with open("resolved-debs.txt", "w") as out:
    with open("SHA256SUMS.debs", "w") as sums:
        for k in want:
            fn, ver, sha = found[k]
            base = fn.split("/")[-1]
            out.write(f"https://deb.debian.org/debian/{fn}\n")
            sums.write(f"{sha}  {base}\n")
            print(f"{k}={ver} sha256={sha}")
PY

while read -r url; do
    fn=$(basename "$url")
    [ -s "$fn" ] || curl -sSLO "$url"
done < resolved-debs.txt
sha256sum -c SHA256SUMS.debs | tee -a "$WORK/logs/kernel-checksums.log"

for d in *.deb; do
    dpkg-deb -x "$d" "$EX"
done
test -f "$EX/boot/config-6.1.0-50-amd64"
test -f "$EX/bin/busybox"
echo "FETCH-DEBS-OK"

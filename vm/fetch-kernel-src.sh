#!/usr/bin/env bash
# Runs inside the kernel-builder container on ai.lan (preparation stage only; network allowed here).
# Verifies Debian bookworm InRelease GPG signature, Sources.xz SHA256, and linux 6.1.176-1 source tarball SHA256.
set -euo pipefail
WORK=${WORK:-/work}
KDIR="$WORK/ksrc"
mkdir -p "$KDIR/pool" "$WORK/logs"
LOG="$WORK/logs/kernel-checksums.log"
: > "$LOG"

BASE=https://deb.debian.org/debian
cd "$KDIR/pool"

echo "=== [1/4] Fetch and GPG-verify bookworm InRelease ===" | tee -a "$LOG"
curl -sS "$BASE/dists/bookworm/InRelease" -o InRelease
gpgv --keyring /usr/share/keyrings/debian-archive-keyring.gpg InRelease 2>&1 | tee -a "$LOG"
gpgv --keyring /usr/share/keyrings/debian-archive-keyring.gpg --output InRelease.cleartext InRelease 2>/dev/null

echo "=== [2/4] Verify Sources.xz against InRelease SHA256 ===" | tee -a "$LOG"
curl -sS "$BASE/dists/bookworm/main/source/Sources.xz" -o Sources.xz
WANT_SRC=$(awk '/^SHA256:/{s=1;next} /^[A-Za-z]/{s=0} s && /main\/source\/Sources\.xz$/ {print $1}' InRelease.cleartext)
GOT_SRC=$(sha256sum Sources.xz | awk '{print $1}')
echo "Sources.xz expected=$WANT_SRC actual=$GOT_SRC" | tee -a "$LOG"
[ -n "$WANT_SRC" ] && [ "$WANT_SRC" = "$GOT_SRC" ]
xz -dc Sources.xz > Sources

echo "=== [3/4] Extract linux 6.1.176-1 checksums from authenticated Sources ===" | tee -a "$LOG"
python3 - << 'PY' | tee -a "$LOG"
import re, hashlib, urllib.request, os
txt = open("Sources", encoding="utf-8").read()
blocks = [b for b in txt.split("\n\n") if re.search(r"^Package: linux$", b, re.M) and re.search(r"^Version: 6\.1\.176-1$", b, re.M)]
if len(blocks) != 1:
    raise SystemExit(f"Expected 1 linux 6.1.176-1 stanza, got {len(blocks)}")
b = blocks[0]
sec = re.search(r"^Checksums-Sha256:\n((?: .+\n)+)", b, re.M).group(1)
lines = []
for line in sec.strip().splitlines():
    h, sz, fn = line.split()
    if fn in ("linux_6.1.176-1.dsc", "linux_6.1.176.orig.tar.xz", "linux_6.1.176-1.debian.tar.xz"):
        lines.append(f"{h}  {fn}")
open("SHA256SUMS.pinned", "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
PY

curl -sS "$BASE/dists/bookworm/main/binary-amd64/Packages.xz" -o Packages.xz
WANT_PKG=$(awk '/^SHA256:/{s=1;next} /^[A-Za-z]/{s=0} s && /main\/binary-amd64\/Packages\.xz$/ {print $1}' InRelease.cleartext)
GOT_PKG=$(sha256sum Packages.xz | awk '{print $1}')
echo "Packages.xz expected=$WANT_PKG actual=$GOT_PKG" | tee -a "$LOG"
[ -n "$WANT_PKG" ] && [ "$WANT_PKG" = "$GOT_PKG" ]
xz -dc Packages.xz > Packages
python3 - << 'PY' | tee -a "$LOG"
import re
txt = open("Packages", encoding="utf-8", errors="replace").read()
for b in txt.split("\n\n"):
    if re.search(r"^Package: linux-source-6\.1$", b, re.M) and re.search(r"^Version: 6\.1\.176-1$", b, re.M):
        fn = re.search(r"^Filename: (.+)$", b, re.M).group(1)
        sha = re.search(r"^SHA256: (.+)$", b, re.M).group(1)
        open("SHA256SUMS.linux-source-deb", "w").write(f"{sha}  {fn.split('/')[-1]}\n")
        open("linux-source-url.txt", "w").write(f"https://deb.debian.org/debian/{fn}\n")
        print(f"{sha}  {fn}")
        break
else:
    raise SystemExit("linux-source-6.1 6.1.176-1 not found")
PY
curl -sS "$(cat linux-source-url.txt)" -o linux-source-6.1_6.1.176-1_all.deb

echo "=== [4/4] Download and verify linux 6.1.176-1 source artifacts ===" | tee -a "$LOG"
while read -r hash fn; do
    [ -s "$fn" ] || curl -sS "$BASE/pool/main/l/linux/$fn" -o "$fn"
done < SHA256SUMS.pinned
sha256sum -c SHA256SUMS.pinned 2>&1 | tee -a "$LOG"
sha256sum -c SHA256SUMS.linux-source-deb 2>&1 | tee -a "$LOG"
echo "KERNEL-SRC-VERIFIED-OK" | tee -a "$LOG"

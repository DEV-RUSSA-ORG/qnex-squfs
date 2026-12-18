#!/bin/bash
# phase4 kernel-nfsd bring-up inside squfs-phase4 container (run once)
set -u
mkdir -p /exp-kernel /exp-squfs
mountpoint -q /exp-kernel || mount -t tmpfs -o size=4g tmpfs /exp-kernel
mountpoint -q /exp-squfs || mount -t tmpfs -o size=4g tmpfs /exp-squfs
echo '/exp-kernel 127.0.0.1(rw,insecure,no_root_squash,sync,no_subtree_check)' > /etc/exports
rpcbind -w 2>/dev/null || rpcbind 2>/dev/null
sleep 1
/usr/sbin/rpc.mountd -p 20058 &
sleep 1
/usr/sbin/rpc.nfsd -V 3 8 &
sleep 2
exportfs -ra
echo "exports:"; exportfs -v 2>/dev/null | head -3
python3 - <<'EOF'
import socket
for p in (111, 2049, 20058):
    s = socket.socket()
    s.settimeout(1)
    try:
        s.connect(("127.0.0.1", p)); print("port", p, "OPEN")
    except Exception as e:
        print("port", p, "CLOSED", e)
    finally:
        s.close()
EOF

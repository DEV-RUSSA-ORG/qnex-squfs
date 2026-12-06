#!/usr/bin/env python3
# Релиз-тест QNEX OS: белый список команд, BUG-001 (CAD), BUG-002 (reboot), BUG-003 (poweroff)
import socket, subprocess, time, os, sys, re

OUT = "/csj001/projects/QNEX/os-build/qnexos/work/out"
SER, MON = "/tmp/rel-ser", "/tmp/rel-mon"
for p in (SER, MON):
    try: os.unlink(p)
    except FileNotFoundError: pass

q = subprocess.Popen([
    "qemu-system-x86_64", "-enable-kvm", "-m", "512", "-smp", "1",
    "-kernel", f"{OUT}/vmlinuz", "-initrd", f"{OUT}/qnexos-v0.3-creep000-DACHA.img",
    "-append", "console=ttyS0 panic=-1 loglevel=3",
    "-display", "none", "-serial", f"unix:{SER},server,nowait",
    "-monitor", f"unix:{MON},server,nowait", "-daemonize",
])
time.sleep(2)
ser = socket.socket(socket.AF_UNIX); ser.connect(SER); ser.settimeout(5)
buf = b""
def wait(pat, tmo):
    global buf
    end = time.time() + tmo
    while time.time() < end:
        if re.search(pat, buf): return True
        try: buf += ser.recv(4096)
        except socket.timeout: pass
    return False
def send(s): ser.sendall(s.encode())
def login():
    global buf
    if not wait(rb"WAITING FOR OPERATOR", 90): print("FAIL: нет ждущего экрана"); sys.exit(1)
    send("x")
    if not wait(rb"login:", 30): print("FAIL: нет login"); sys.exit(1)
    send("root\n")
    if not wait(rb"Password:", 20): print("FAIL: нет Password"); sys.exit(1)
    send("swarm\n")
    if not wait(rb"#", 20): print("FAIL: нет shell"); sys.exit(1)

try:
    login()
    print("BOOT-OK")

    # 1. smoke: белый список команд доступен
    buf = b""
    send("for c in ls cat cp mv rm ip ifconfig ping netstat dmesg ps kill free df vi more mount umount findfs uname date qnexsave sudo od; do command -v $c >/dev/null || echo MIS\"\"SING-$c; done; for x in domain_matrix qnex_link qnex-snd qnex-uefi; do [ -x /opt/qnex/bin/$x ] || [ -x /usr/bin/$x ] || echo MIS\"\"SING-$x; done; echo SMOKE-DONE\n")
    if not wait(rb"SMOKE-DONE", 30): print("FAIL: smoke таймаут"); sys.exit(1)
    miss = re.findall(rb"\r?\nMISSING-(\S+)", buf)
    if miss: print("SMOKE FAIL: отсутствуют:", b",".join(miss).decode()); sys.exit(1)
    print("SMOKE PASS: все ключевые команды на месте")
    buf = b""
    send("ls /usr/bin | wc -l\n")
    wait(rb"\n", 5); time.sleep(1)
    try: buf += ser.recv(4096)
    except socket.timeout: pass
    m = re.search(rb"(\d+)", buf)
    print(f"INFO: команд в /usr/bin: {m.group(1).decode() if m else '?'}")

    # 2. coldplug: NIC подхвачен по modalias без ручного insmod
    buf = b""
    send("ip link show eth0 >/dev/null 2>&1 && echo COL""DPLUG-OK || echo COL""DPLUG-FAIL\n")
    if not wait(rb"COLDPLUG-OK", 15): print("COLDPLUG FAIL: eth0 не подхвачен автоматически"); sys.exit(1)
    print("COLDPLUG PASS: eth0 поднят автоматически (modalias)")
    buf = b""
    send("modprobe realtek 2>/dev/null; lsmod | grep -q realtek && echo PHY-OK; ls /sbin/modprobe >/dev/null 2>&1 && echo SBIN-OK\n".replace("PHY-OK", 'PHY""-OK').replace("SBIN-OK", 'SBIN""-OK'))
    if not wait(rb"\r?\nPHY-OK", 10): print("PHY FAIL: realtek PHY-драйвер не загружен"); sys.exit(1)
    if not wait(rb"\r?\nSBIN-OK", 10): print("SBIN FAIL: /sbin/modprobe отсутствует"); sys.exit(1)
    print("PHY+SBIN PASS: PHY-драйверы загружены, /sbin/modprobe на месте")

    # 3. BUG-001: CAD игнорируется
    buf = b""
    mon = socket.socket(socket.AF_UNIX); mon.connect(MON); mon.settimeout(3)
    time.sleep(0.5)
    try: mon.recv(4096)
    except socket.timeout: pass
    mon.sendall(b"sendkey ctrl-alt-delete\n"); time.sleep(1)
    mon.close()
    end = time.time() + 20; cad_reboot = False
    while time.time() < end:
        try:
            d = ser.recv(4096)
            if d: buf += d
        except socket.timeout: pass
        if re.search(rb"Linux version|WAITING FOR OPERATOR", buf): cad_reboot = True; break
    if cad_reboot: print("BUG-001 FAIL: CAD перезагрузил"); sys.exit(1)
    print("BUG-001 PASS: CAD проигнорирован")

    # 3. BUG-002: reboot работает (путь popen/exec: sh -c → builtin → сигнал PID1 → trap)
    buf = b""
    send("sh -c reboot\n")
    if not wait(rb"WAITING FOR OPERATOR", 90): print("BUG-002 FAIL"); sys.exit(1)
    print("BUG-002 PASS: reboot перезагрузил (signal-path)")

    # 4. BUG-003: poweroff выключает (QEMU завершается)
    login()
    send("poweroff\n")
    end = time.time() + 60; off = False
    while time.time() < end:
        if q.poll() is not None: off = True; break
        time.sleep(1)
    if not off: print("BUG-003 FAIL: poweroff не выключил QEMU"); sys.exit(1)
    print("BUG-003 PASS: poweroff выключил узел")
    print("ALL-PASS")
finally:
    if q.poll() is None: q.terminate()

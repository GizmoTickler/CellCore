#!/usr/bin/env bash
# Drives the SSH server built into cellcored with the real OpenSSH (and, when
# installed, Dropbear) clients. Everything runs in private user, mount, network
# and pid namespaces with its own /etc, /root and /tmp: nothing on this machine is
# touched. CELLCORE_BIN: use this built daemon for the ssh-drain helper.
set -euo pipefail

if [ "${1:-}" != inside ]; then
  cd "$(dirname "${BASH_SOURCE[0]}")/../.."
  cargo test --locked -p cellcored --no-run
  bin=$(cargo test --locked -p cellcored --no-run --message-format=json 2>/dev/null |
    python3 -c 'import sys,json
for l in sys.stdin:
    d=json.loads(l)
    if d.get("executable") and d.get("profile",{}).get("test"): print(d["executable"])' | tail -n 1)
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  cp "$bin" "$work/cellcored-test"
  cp "${BASH_SOURCE[0]}" "$work/test.sh"
  if [ -n "${CELLCORE_BIN:-}" ]; then cp "$CELLCORE_BIN" "$work/cellcored"; export CELLCORE_BIN="$work/cellcored"; fi
  ns=(unshare --mount --net --pid --fork --mount-proc)
  [ "$(id -u)" = 0 ] || ns=(unshare --user --map-root-user --mount --net --pid --fork --mount-proc)
  "${ns[@]}" bash "$work/test.sh" inside "$work"
  exit
fi

W=$2
P=2222
ip link set lo up
ip addr add 10.9.9.9/32 dev lo # an address the server treats as a stranger's
fail() { echo "FAIL: $*" >&2; cat "$W"/*.log >&2 || true; exit 1; }
ok() { echo "ok   $*"; }
same() { [ "$2" = "$3" ] || fail "$1: expected [$3], got [$2]"; ok "$1"; }

getent passwd root > "$W/passwd"; sed -i 's|:[^:]*:[^:]*$|:/root:/bin/sh|' "$W/passwd"
cp /etc/ld.so.cache "$W/" 2>/dev/null || true
ls -l /etc/alternatives >/dev/null 2>&1 && cp -dR /etc/alternatives "$W/"
mount -t tmpfs tmpfs /etc; mount -t tmpfs tmpfs /root; mount -t tmpfs tmpfs /run
[ -f "$W/ld.so.cache" ] && cp "$W/ld.so.cache" /etc/; [ -d "$W/alternatives" ] && cp -dR "$W/alternatives" /etc/
cp "$W/passwd" /etc/passwd; echo 'root:x:0:' > /etc/group; echo "127.0.0.1 localhost" > /etc/hosts
mkdir -p /etc/dropbear /etc/init.d /etc/cellcore /tmp/cellcore
rm -f /tmp/cellcore/ssh-serving
for k in shell forced open other; do ssh-keygen -q -t ed25519 -N '' -C $k -f "$W/$k"; done
{
  cat "$W/shell.pub"
  printf 'command="echo forced:$SSH_ORIGINAL_COMMAND",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty %s\n' "$(cat "$W/forced.pub")"
  printf 'permitopen="127.0.0.1:7001" %s\n' "$(cat "$W/open.pub")"
} > /etc/dropbear/authorized_keys
echo '{"port":'$P',"passwordAuth":false,"rootPasswordAuth":false}' > /etc/cellcore/ssh.json

# Stands in for dropbear: something else on the port, behind an init script.
cat > "$W/other.py" <<S
import os,socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",$P)); s.listen(8)
open("/run/other.pid","w").write(str(os.getpid()))
while True:
    c,_=s.accept(); c.sendall(b"SSH-2.0-OtherServer\\r\\n"); c.close()
S
cat > /etc/init.d/dropbear <<S
#!/bin/sh
case \$1 in
start) if [ ! -f /run/other.pid ]; then setsid python3 $W/other.py </dev/null >/dev/null 2>&1 & fi ;;
stop) kill "\$(cat /run/other.pid 2>/dev/null)" 2>/dev/null; rm -f /run/other.pid ;;
esac
exit 0
S
printf '#!/bin/sh\nexit 0\n' > /etc/init.d/dropbear-lan-watchdog
chmod +x /etc/init.d/*

banner() { python3 -c '
import socket,sys
try:
    s=socket.create_connection(("127.0.0.1",int(sys.argv[1])),3); s.settimeout(3); print(s.recv(64).split(b"\r")[0].decode())
except OSError: print("nobody")' $P; }
until_banner() { for _ in $(seq 1 "${2:-60}"); do case "$(banner)" in *"$1"*) return 0 ;; esac; sleep 0.5; done; fail "waiting for $1, got $(banner)"; }
export CELLCORE_SSH_TEST=1
serve() { "$W/cellcored-test" serve_for_script --ignored --nocapture > "$W/serve.log" 2>&1 & S=$!; until_banner CellCore; }
opts=(-F none -p $P -o IdentitiesOnly=yes -o IdentityAgent=none -o UserKnownHostsFile="$W/known" -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR)
x() { local k=$1; shift; timeout 60 ssh "${opts[@]}" -i "$W/$k" root@127.0.0.1 "$@"; }

/etc/init.d/dropbear start; until_banner OtherServer
serve; ok "takes the port over from the other server"
[ "$(stat -c %s /etc/dropbear/dropbear_ed25519_host_key)" = 83 ] || fail "host key"

same "runs a command" "$(x shell 'echo hi; echo $HOME $USER')" "$(printf 'hi\n/root root')"
set +e; x shell 'echo err >&2; exit 7' 2> "$W/err"; rc=$?; set -e
same "exit status and stderr" "$rc $(cat "$W/err")" "7 err"
start=$(date +%s%N); for _ in 1 2 3 4 5; do x shell true; done
[ $(( ($(date +%s%N) - start) / 1000000 )) -lt 5000 ] || fail "logins are slow"; ok "five quick logins"
same "reads standard input" "$(printf 'a\nb\n' | x shell 'wc -l' | tr -d ' ')" 2
same "a background program does not hold the session" "$(timeout 15 ssh "${opts[@]}" -i "$W/shell" root@127.0.0.1 'sleep 100 & echo started')" started
x shell 'echo $PPID; env' > "$W/env"; ! grep -q CELLCORE "$W/env" || fail "daemon environment leaks"; ok "clean environment"
same "terminal" "$(x shell -tt 'stty size; tty | cut -c1-9' < /dev/null | tr -d '\r' | tail -n 1)" "/dev/pts/"
printf 'echo in-$((40+2))\nexit 3\n' > "$W/in"; set +e; x shell -tt < "$W/in" > "$W/tty"; rc=$?; set -e
grep -q in-42 "$W/tty" && [ $rc = 3 ] || fail "login shell ($rc)"; ok "login shell"

head -c 60000000 /dev/urandom > "$W/big"; sum=$(sha256sum < "$W/big")
same "60 MB through and back" "$(x shell cat < "$W/big" | sha256sum)" "$sum"
same "slow reader" "$( (x shell cat < "$W/big") | (sleep 3; sha256sum) )" "$sum"
rss() { awk '/VmRSS/{print $2}' "/proc/$(pgrep -f 'cellcored-test serve_for_script' | tail -n 1)/status"; }
before=$(rss)
head -c 400000000 /dev/zero | timeout 6 ssh "${opts[@]}" -i "$W/shell" root@127.0.0.1 'sleep 5' > /dev/null 2>&1 & sleep 4; during=$(rss); wait %+ 2>/dev/null || true
[ $((during - before)) -lt 12000 ] || fail "a program that does not read costs $((during - before)) KiB"; ok "a program that does not read costs little memory ($((during - before)) KiB)"

scp "${opts[@]/#-p/-P}" -q -i "$W/shell" "$W/big" root@127.0.0.1:/root/up && same "scp up (sftp)" "$(sha256sum < /root/up)" "$sum"
scp "${opts[@]/#-p/-P}" -q -i "$W/shell" root@127.0.0.1:up "$W/down" && same "scp down, relative path" "$(sha256sum < "$W/down")" "$sum"
scp "${opts[@]/#-p/-P}" -q -O -i "$W/shell" "$W/big" root@127.0.0.1:/root/old && same "scp -O" "$(sha256sum < /root/old)" "$sum"
mkdir -p "$W/tree/sub dir"; echo 1 > "$W/tree/sub dir/a"; chmod 640 "$W/tree/sub dir/a"; ln -s a "$W/tree/sub dir/l"
scp "${opts[@]/#-p/-P}" -q -r -p -i "$W/shell" "$W/tree" root@127.0.0.1:/root/
same "scp -r -p" "$(stat -c %a '/root/tree/sub dir/a')" 640
cat > "$W/batch" <<B
mkdir /root/d
put $W/env /root/d/one
rename /root/d/one /root/d/two
ln -s two /root/d/link
chmod 600 /root/d/two
ls -l /root/d
-get /root/d/missing
rm /root/d/link
rm /root/d/two
rmdir /root/d
B
sftp "${opts[@]/#-p/-P}" -b "$W/batch" -i "$W/shell" root@127.0.0.1 > "$W/sftp.out" 2>&1 || fail "sftp: $(cat "$W/sftp.out")"
grep -q 'link' "$W/sftp.out" && [ ! -e /root/d ] || fail "sftp batch"; ok "sftp batch"

same "restricted key runs its command only" "$(x forced 'cat /etc/passwd')" "forced:cat /etc/passwd"
CMD="$(x forced "exit 1" 2>/dev/null)"; same "restricted key ignores what was asked" "$CMD" "forced:exit 1"
same "restricted key without a command" "$(x forced < /dev/null)" "forced:"
same "restricted key cannot use sftp" "$(sftp "${opts[@]/#-p/-P}" -i "$W/forced" root@127.0.0.1 < /dev/null 2>&1 | grep -c 'Received message too long\|Connection closed' | sed 's/[1-9]/yes/')" yes
! x other true 2>/dev/null || fail "unknown key"; ok "unknown key is refused"
! timeout 20 ssh "${opts[@]}" -i "$W/shell" nobody@127.0.0.1 true 2>/dev/null || fail "other user"; ok "other users are refused"
! timeout 20 ssh "${opts[@]}" -o PreferredAuthentications=password,keyboard-interactive root@127.0.0.1 true 2>/dev/null || fail "password"; ok "no passwords"

python3 -m http.server 7001 --bind 127.0.0.1 --directory "$W/tree" > /dev/null 2>&1 & python3 -m http.server 7002 --bind 127.0.0.1 --directory "$W/tree" > /dev/null 2>&1 &
get() { python3 -c 'import sys,urllib.request as u
try: print(u.urlopen(sys.argv[1],timeout=8).status)
except Exception: print("no")' "$1"; }
tunnel() { timeout 40 ssh "${opts[@]}" -o ExitOnForwardFailure=yes -N "$@" 2>/dev/null & T=$!; sleep 1.5; }
tunnel -i "$W/shell" -L 7101:127.0.0.1:7002 -R 7102:127.0.0.1:7001 -D 7103 root@127.0.0.1
same "-L" "$(get http://127.0.0.1:7101/)" 200
same "-R" "$(get http://127.0.0.1:7102/)" 200
same "-D" "$(python3 - <<'PY'
import socket,struct
s=socket.create_connection(("127.0.0.1",7103),5); s.settimeout(5); s.sendall(b"\5\1\0"); s.recv(2)
s.sendall(b"\5\1\0\1"+socket.inet_aton("127.0.0.1")+struct.pack("!H",7001)); s.recv(10)
s.sendall(b"GET / HTTP/1.0\r\n\r\n"); print(s.recv(64).split()[1].decode())
PY
)" 200
kill $T; sleep 1; same "-R ends with the session" "$(get http://127.0.0.1:7102/)" no
tunnel -i "$W/open" -L 7101:127.0.0.1:7001 -L 7104:127.0.0.1:7002 root@127.0.0.1
same "permitopen allows" "$(get http://127.0.0.1:7101/)" 200; same "permitopen forbids" "$(get http://127.0.0.1:7104/)" no; kill $T
tunnel -i "$W/forced" -R 7105:127.0.0.1:7001 root@127.0.0.1; same "restricted key cannot forward" "$(get http://127.0.0.1:7105/)" no; kill $T 2>/dev/null || true

if command -v dbclient > /dev/null; then
  dropbearconvert openssh dropbear "$W/shell" "$W/shell.db" > /dev/null 2>&1
  same "dropbear client" "$(HOME=/root timeout 30 dbclient -y -y -p $P -i "$W/shell.db" root@127.0.0.1 'echo db' 2>/dev/null)" db
else echo "skip dropbear client (not installed)"; fi

python3 - $P <<'PY' || fail "hostile input"
import os,random,socket,struct,sys
port=int(sys.argv[1]); random.seed(7)
hello=b"SSH-2.0-x\r\n"
def kex():
    lists=[b"curve25519-sha256",b"ssh-ed25519"]+[b"chacha20-poly1305@openssh.com"]*2+[b"hmac-sha2-256"]*2+[b"none"]*2+[b""]*2
    p=b"\x14"+os.urandom(16)+b"".join(struct.pack("!I",len(l))+l for l in lists)+b"\0"*5
    return p
def frame(p,pad=None):
    n=8-(len(p)+5)%8; n+=8 if n<4 else 0; n=n if pad is None else pad
    return struct.pack("!IB",len(p)+n+1,n%256)+p+os.urandom(min(n,255))
cases=[b"",b"\0"*5000,b"GET / HTTP/1.0\r\n\r\n",b"SSH-1.5-old\r\n",b"A"*100000,hello+b"\xff"*64,hello+struct.pack("!I",0)+b"\0"*32,hello+struct.pack("!I",35000)+b"\0"*36000,hello+frame(kex(),0),hello+frame(b"")]
for i in range(1500):
    k=bytearray(kex())
    for _ in range(random.randint(0,12)): k[random.randrange(len(k))]=random.randrange(256)
    k=bytes(k[:random.randint(1,len(k))]) if i%3==0 else bytes(k)
    b=hello+frame(k)
    for t in (30,31,21,5,50,80,90,94,98): 
        if random.random()<.4: b+=frame(bytes([t])+struct.pack("!I",random.choice([0,1,32,33,2**31,2**32-1]))+os.urandom(random.choice([0,3,32,64,1200])))
    cases.append(b)
for c in cases:
    s=socket.create_connection(("127.0.0.1",port),5); s.settimeout(0.01)
    try: s.sendall(c); s.recv(4096)
    except OSError: pass
    s.close()
PY
kill -0 $S || fail "hostile input ended the server"
y() { timeout 30 ssh "${opts[@]}" -i "$W/$1" root@10.9.9.9 "$2" 2>/dev/null; }
for _ in $(seq 1 12); do ! y other true || fail "unknown key"; done
same "failed logins do not lock an address out" "$(y shell 'echo in')" in
python3 - $P <<'PY' || fail "connection limits"
import socket,sys,time
def c():
    s=socket.create_connection(("10.9.9.9",int(sys.argv[1])),5); s.settimeout(3)
    try: return s if s.recv(64).startswith(b"SSH-") else None
    except OSError: return None
held=[c() for _ in range(4)]; assert all(held), "first four"
assert c() is None, "a fifth waiting stranger"
t=time.time(); held[0].settimeout(40)
while held[0].recv(4096): pass
assert 25<time.time()-t<36, time.time()-t
time.sleep(1); assert c(), "free again"
PY
ok "strangers are limited and time out"; same "still works after 1500 hostile connections" "$(x shell 'echo alive')" alive

# A program started over SSH outlives the daemon that served it.
x shell 'for i in $(seq 1 40); do echo line $i; sleep 0.1; done; echo done > /root/finished' > /dev/null 2>&1 &
sleep 1.5; kill -TERM $S; wait $S 2>/dev/null || true
same "the port is free after a stop" "$(banner)" nobody
if [ -n "${CELLCORE_BIN:-}" ]; then sleep 5; same "a running program survives" "$(cat /root/finished)" done; fi

# The watchdog brings the other server back, and hands over again.
echo $P > /tmp/cellcore/ssh-serving;
CELLCORE_SSH_WATCHDOG=1 "$W/cellcored-test" serve_for_script --ignored --nocapture > "$W/watch.log" 2>&1 & WD=$!
until_banner OtherServer 80; ok "the watchdog starts the other server"
serve; ok "and the daemon takes over again"
kill -STOP $S; until_banner OtherServer 2 2>/dev/null & sleep 1; kill -CONT $S
sleep 12; same "no false alarm" "$(banner)" "SSH-2.0-CellCore"
echo '{"port":'$P',"passwordAuth":true,"rootPasswordAuth":true}' > /etc/cellcore/ssh.json
until_banner OtherServer 140; ok "password login hands SSH back"
sleep 1; grep -q 'password login is on' "$W/serve.log" || fail "reason not logged"
kill $S $WD 2>/dev/null || true
echo "SSH tests passed"

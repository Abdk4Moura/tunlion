# Probe 8: while split routes stand, does an IP_BOUND_IF socket reach the internet?
T set exit-node "$PEER_NAME"
for i in $(seq 1 100); do sleep 2; h=$(netstat -rn -f inet | grep -cE '^(0/1|128\.0/1) '); [ "$h" = 2 ] && break; done
echo "halves=$h at ${i}x2s"; date -u
route -n get -ifscope en0 1.1.1.1 2>&1 | grep -E "interface|gateway|route to"
route -n get 1.1.1.1 2>&1 | grep -E "interface|gateway"
/usr/bin/python3 - <<'PY'
import socket, struct
idx = socket.if_nametoindex("en0")
def q(bound, connect_first):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    if connect_first: s.connect(("1.1.1.1", 53))
    if bound: s.setsockopt(socket.IPPROTO_IP, 25, idx)
    pkt = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    try:
        (s.send(pkt) if connect_first else s.sendto(pkt, ("1.1.1.1", 53)))
        d = s.recv(512); return "answer %d bytes src %s" % (len(d), s.getsockname()[0])
    except Exception as e:
        return "fail %s" % e
for b in (False, True):
    for c in (False, True):
        print("bound=%s connect_first=%s -> %s" % (b, c, q(b, c)))
PY
T set exit-node none; sleep 10
netstat -rn -f inet | grep -cE '^(0/1|128\.0/1) '
grep -aE "exit route|transport dead|exit: [0-9]+ of" "$CFG/daemon.log" | tail -8 | cut -c1-200

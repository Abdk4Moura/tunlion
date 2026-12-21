#!/usr/bin/env python3
"""Line-oriented control channel between the emulator gate and the app's VPN test."""
import socket
import sys

port = int(sys.argv[1])
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", port))
server.listen(1)
print(f"LISTEN {port}", flush=True)
conn, _ = server.accept()
reader = conn.makefile("r", encoding="utf-8", newline="\n")
writer = conn.makefile("w", encoding="utf-8", newline="\n")
ready = reader.readline().strip()
print("READY " + ready, flush=True)
for line in sys.stdin:
    command = line.strip()
    if not command:
        continue
    writer.write(command + "\n")
    writer.flush()
    response = reader.readline()
    if not response:
        print("EOF", flush=True)
        break
    print("RESP " + response.strip(), flush=True)
    if command == "stop":
        break
conn.close()
server.close()

#!/usr/bin/env python3
"""Static HTTP server for the VPN gate that signals readiness after listen().

http.server.HTTPServer.server_bind calls socket.getfqdn on the bind address
before listen(). In the exit target's isolated network namespace that reverse
lookup can block on DNS for seconds, leaving a bound but non-listening socket
that refuses connections. This server binds, listens, writes the ready line,
and only then serves.
"""
import argparse
import functools
import http.server
import socketserver


class Handler(http.server.SimpleHTTPRequestHandler):
    pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--directory", required=True)
    parser.add_argument("--ready", required=True)
    args = parser.parse_args()
    handler = functools.partial(Handler, directory=args.directory)
    server = Server((args.bind, args.port), handler)
    with open(args.ready, "w") as ready:
        ready.write("ready\n")
        ready.flush()
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

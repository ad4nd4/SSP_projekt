#!/usr/bin/env python3
"""Threaded HTTP server with a 128-slot listen backlog."""
import functools
import http.server
import os
import sys

root = sys.argv[1] if len(sys.argv) > 1 else "/tmp/eval_www"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 80
os.makedirs(root, exist_ok=True)
index = os.path.join(root, "index.html")
if not os.path.exists(index):
    with open(index, "w") as f:
        f.write("<h1>eval server</h1>\n")


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


Server(("", port), functools.partial(Quiet, directory=root)).serve_forever()

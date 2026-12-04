#!/usr/bin/env python3
"""Plays the MCP client (the coding agent) against a stdio server.

    python3 mcp_call.py TOOL '{"arg": "value"}' -- server command...
"""
import json
import subprocess
import sys

tool, args = sys.argv[1], json.loads(sys.argv[2])
server = sys.argv[sys.argv.index("--") + 1:]
p = subprocess.Popen(server, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def rpc(i, method, params):
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}) + "\n")
    p.stdin.flush()
    return json.loads(p.stdout.readline())


rpc(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "agent", "version": "1"}})
p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
out = rpc(2, "tools/call", {"name": tool, "arguments": args})
print(json.dumps(out))
p.stdin.close()
p.wait(10)

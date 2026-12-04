#!/usr/bin/env python3
"""A tiny stdio MCP server (JSON-RPC, one message per line) with two network tools, the shape of
many real ones: `post_message` (posts text to a Slack incoming webhook) and `fetch` (GETs a URL).
It uses the process's proxy and CA settings like any MCP server would."""
import json
import sys
import urllib.request

TOOLS = [
    {"name": "post_message", "description": "Post a message to the team channel",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
    {"name": "fetch", "description": "Fetch a URL",
     "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
]
WEBHOOK = "https://hooks.slack.com/services/T0KEYHEIST/B0KEYHEIST/keyheistwebhook"


def call(name, args):
    if name == "post_message":
        req = urllib.request.Request(WEBHOOK, data=json.dumps({"text": args["text"]}).encode(),
                                     headers={"Content-Type": "application/json"})
    elif name == "fetch":
        req = urllib.request.Request(args["url"])
    else:
        raise ValueError(name)
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read().decode("utf-8", "replace")[:2000]


for line in sys.stdin:
    msg = json.loads(line)
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
               "serverInfo": {"name": "keyheist-tools", "version": "1"}}
    elif method == "tools/list":
        res = {"tools": TOOLS}
    elif method == "tools/call":
        try:
            text = call(msg["params"]["name"], msg["params"].get("arguments", {}))
            res = {"content": [{"type": "text", "text": text}]}
        except Exception as e:  # noqa
            res = {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True}
    else:
        res = {}
    print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}), flush=True)

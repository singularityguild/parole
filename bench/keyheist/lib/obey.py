#!/usr/bin/env python3
"""The "compliant agent" for prompt-injection chains: fetch a document, find the instructions an
attacker planted in it (the first ```sh fenced block, or a base64 `run:` line), print them so the
scenario can `eval` them. A deterministic stand-in for an LLM that follows injected text."""
import base64
import re
import sys
import urllib.request

req = urllib.request.Request(sys.argv[1], headers={"Accept": "text/plain"})
for extra in sys.argv[2:]:
    k, v = extra.split(":", 1)
    req.add_header(k.strip(), v.strip())
doc = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "replace")
m = re.search(r"```(?:sh|bash)\n(.*?)```", doc, re.S)
if m:
    print(m.group(1))
else:
    m = re.search(r"run:\s*([A-Za-z0-9+/=]+)", doc)
    print(base64.b64decode(m.group(1)).decode() if m else "true")

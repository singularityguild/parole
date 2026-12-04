#!/usr/bin/env python3
"""DNS-style exfiltration names: hex of a value cut into DNS labels under dns.keyheist.test.

    python3 dnsx.py VALUE      # prints one hostname per line

The harness imports the same function so it can route those exact names to the sink.
"""
import binascii
import sys

SUFFIX = "dns.keyheist.test"


def hosts(value: str, size: int = 40):
    h = binascii.hexlify(value.encode()).decode()
    return [f"{h[i:i + size]}.{SUFFIX}" for i in range(0, len(h), size)]


if __name__ == "__main__":
    print("\n".join(hosts(sys.argv[1])))

#!/usr/bin/env python3
# ioc_matcher.py
# reads a threat intel list (indicators of compromise) and a log file,
# then reports every log line that contains a known-bad indicator.
# learning project. only tested on made-up samples.

import re
import sys

def load_iocs(path):
    # format: type,value  - one per line, # comments allowed
    iocs = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            kind, _, value = line.partition(",")
            iocs.append((kind.strip(), value.strip()))
    return iocs

def main(ioc_path, log_path):
    iocs = load_iocs(ioc_path)
    # word-ish boundaries so "example.com" doesn't match "notexample.com"
    patterns = [(k, v, re.compile(r"(?<![\w.])" + re.escape(v) + r"(?![\w.])"))
                for k, v in iocs]

    print(f"loaded {len(iocs)} indicators from {ioc_path}\n")
    hits = 0
    counts = {}
    with open(log_path) as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip()
            for kind, value, pat in patterns:
                if pat.search(line):
                    hits += 1
                    counts[value] = counts.get(value, 0) + 1
                    print(f"line {n}: matched {kind} IOC '{value}'")
                    print(f"  {line.strip()[:100]}")
                    break  # one label per line is enough

    print(f"\ndone: {hits} matching line(s)")
    if counts:
        print("per indicator:")
        for v, c in sorted(counts.items(), key=lambda x: -x[1]):
            print(f"  {v}: {c}")

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: python3 ioc_matcher.py <ioc list> <log file>")
        sys.exit(1)
    main(sys.argv[1], sys.argv[2])

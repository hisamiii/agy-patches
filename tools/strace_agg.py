#!/usr/bin/env python3
"""Aggregate strace write traffic by file path. usage: strace_agg.py FILE"""
import re, sys, collections
fdmap = {}
bytes_by = collections.Counter()
calls_by = collections.Counter()
opens_by = collections.Counter()
unfinished = {}
rx_open = re.compile(r'openat\(AT_FDCWD, "([^"]+)", ([A-Z_|]+)[^)]*\)\s+= (\d+)')
rx_w = re.compile(r'\b(write|pwrite64)\((\d+), .*\)\s+= (\d+)')
for ln in open(sys.argv[1], errors="replace"):
    parts = ln.split(" ", 2)
    if len(parts) < 3:
        continue
    pid, rest = parts[0], parts[2]
    if "<unfinished ...>" in rest:
        unfinished[pid] = rest.split("<unfinished")[0]
        continue
    m = re.match(r"<\.\.\. (\w+) resumed>(.*)", rest)
    if m and pid in unfinished:
        rest = unfinished.pop(pid) + m.group(2)
    m = rx_open.search(rest)
    if m:
        path = m.group(1)
        path = re.sub(r"/home/q/\.cache/agy-ssd-bench/[^/]+/home", "~", path)
        fdmap[m.group(3)] = path
        opens_by[path] += 1
        continue
    m = rx_w.search(rest)
    if m:
        p = fdmap.get(m.group(2), f"fd{m.group(2)}")
        bytes_by[p] += int(m.group(3))
        calls_by[p] += 1
tot = sum(bytes_by.values())
print(f"total write bytes: {tot}")
for p, b in bytes_by.most_common(25):
    print(f"{b:>12} {calls_by[p]:>7} writes {opens_by[p]:>5} opens  {p}")

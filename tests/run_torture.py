#!/usr/bin/env python3
"""Differential run of gcc.c-torture/execute: tests that pass with clang must pass with pycc."""
import os, sys, subprocess, glob, concurrent.futures as cf, json

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, 'third_party/gcc/gcc/testsuite/gcc.c-torture/execute')
OUT = os.path.join(ROOT, 'build/torture')
PYCC = os.path.join(ROOT, 'bin/pycc')
FLAGS = ['-w', '-std=gnu17', '-fno-builtin' if False else '-w']


def run(cc, src, exe):
    try:
        r = subprocess.run([cc] + FLAGS + [src, '-o', exe, '-lm'], capture_output=True, timeout=120, cwd=OUT)
    except subprocess.TimeoutExpired:
        return 'compile-timeout', ''
    if r.returncode != 0:
        return 'compile-fail', (r.stdout + r.stderr).decode('latin-1')[-600:]
    try:
        r = subprocess.run([exe], capture_output=True, timeout=20, cwd=OUT)
    except subprocess.TimeoutExpired:
        return 'run-timeout', ''
    return ('pass' if r.returncode == 0 else 'run-fail(%d)' % r.returncode), ''


def one(src):
    name = os.path.basename(src)[:-2]
    cache = os.path.join(OUT, name + '.clang')
    if os.path.exists(cache):
        cres = open(cache).read()
    else:
        cres, _ = run('clang', src, os.path.join(OUT, name + '.cexe'))
        open(cache, 'w').write(cres)
    if cres != 'pass':
        return name, 'skip', cres, ''
    pres, info = run(PYCC, src, os.path.join(OUT, name + '.pexe'))
    return name, pres, cres, info


def main():
    os.makedirs(OUT, exist_ok=True)
    args = sys.argv[1:]
    files = sorted(glob.glob(os.path.join(SRC, '*.c')))
    if args:
        files = [f for f in files if any(a in os.path.basename(f) for a in args)]
    res = {}
    with cf.ThreadPoolExecutor(10) as ex:
        for name, pres, cres, info in ex.map(one, files):
            res[name] = pres
            if pres not in ('pass', 'skip'):
                print('%-30s %s %s' % (name, pres, info.strip().splitlines()[-1] if info.strip() else ''), flush=True)
    n = sum(1 for v in res.values() if v != 'skip')
    p = sum(1 for v in res.values() if v == 'pass')
    print('\n%d/%d passed (%d skipped: fail with clang too)' % (p, n, len(res) - n))

main()

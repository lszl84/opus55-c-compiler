#!/usr/bin/env python3
"""Run TinyCC's tests2 suite with pycc. Usage: run_tcc_tests.py [-j N] [pattern...]"""
import os, sys, subprocess, glob, re, tempfile, concurrent.futures as cf

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, 'third_party/tinycc/tests/tests2')
PYCC = os.path.join(ROOT, 'bin/pycc')
OUT = os.path.join(ROOT, 'build/tcctests')

SKIP = {
    '34_array_assignment',      # not standard C (skipped by tcc too)
    '98_al_ax_extend', '99_fastcall', '85_asm-outside-function', '127_asm_goto',  # x86 only
    '113_btdll', '112_backtrace', '114_bound_signal', '115_bound_setjmp', '116_bound_setjmp2',
    '117_builtins', '126_bound_global', '132_bound_test',   # tcc bound checking / backtrace
    '144_tls', '146_tls_extern', '147_tls_shared', '148_linker_symbols',  # skipped on OSX by tcc
    '141_riscv_asm', '145_winarm64_interlocked', '95_bitfields_ms',
    '159_eh_frame_dwarf', '160_r_eh_frame',
    '60_errors_and_warnings', '96_nodata_wanted', '139_arm64_errors', '158_const_member_assignment',
    '125_atomic_misc', '128_run_atexit',   # -dt (tcc-internal multi-snippet tests)
    '138_arm64_encoding', '140_arm64_extasm',   # tcc's own assembler syntax tests
    '104_inline',   # needs ELF weak-undefined symbols (clang on macOS fails to link it too)
    '120_alias',    # asm labels assume no leading underscore unless tcc's __leading_underscore is defined
    '70_floating_point_literals',  # expected output contains TCC-only binary float literals (#ifdef __TINYC__)
}
ARGS = {'31_args': ['arg1', 'arg2', 'arg3', 'arg4', 'arg5'],
        '46_grep': ['[^* ]*[:a:d: ]+\\:\\*-/: $', os.path.join(SRC, '46_grep.c')]}
FLAGS = {'22_floating_point': ['-lm'], '24_math_library': ['-lm'], '106_versym': ['-pthread'],
         '124_atomic_counter': ['-pthread'], '76_dollars_in_identifiers': []}
EXTRA_SRC = {'104_inline': ['104+_inline.c'], '120_alias': ['120+_alias.c']}
NORUN = {'42_function_pointer', '120_alias', '106_versym', '108_constructor'}


def run_one(name):
    c = os.path.join(SRC, name + '.c')
    exe = os.path.join(OUT, name + '.exe')
    srcs = [c] + [os.path.join(SRC, x) for x in EXTRA_SRC.get(name, [])]
    cmd = [PYCC] + srcs + FLAGS.get(name, []) + ['-o', exe]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=300, cwd=OUT, errors='replace')
    except subprocess.TimeoutExpired:
        return name, 'TIMEOUT-COMPILE', ''
    out = r.stdout + r.stderr
    if r.returncode != 0:
        output = out
    else:
        try:
            r2 = subprocess.run([exe] + ARGS.get(name, []), capture_output=True, timeout=30, cwd=SRC)
            output = out + r2.stdout.decode('latin-1') + r2.stderr.decode('latin-1')
        except subprocess.TimeoutExpired:
            return name, 'TIMEOUT-RUN', ''
    output = output.replace(SRC + '/', '')
    exp_path = os.path.join(SRC, name + '.expect')
    exp = open(exp_path, encoding='latin-1').read() if os.path.exists(exp_path) else ''
    norm = lambda s: [re.sub(r'\s+', ' ', l).strip() for l in s.strip().splitlines() if not re.match(r'^\S+:\d+:( \d+:)? warning:', l)]
    if norm(exp) == norm(output):
        return name, 'PASS', ''
    if r.returncode != 0:
        return name, 'FAIL-COMPILE', out[-3000:]
    return name, 'FAIL', output[-3000:]


def main():
    args = sys.argv[1:]
    jobs = 8
    if args and args[0] == '-j':
        jobs = int(args[1]); args = args[2:]
    os.makedirs(OUT, exist_ok=True)
    names = sorted(os.path.basename(p)[:-2] for p in glob.glob(os.path.join(SRC, '*_*.c')) if '+' not in p)
    names = [n for n in names if re.match(r'^\d+_', n) and n not in SKIP]
    if args:
        names = [n for n in names if any(a in n for a in args)]
    res = []
    with cf.ThreadPoolExecutor(jobs) as ex:
        for name, st, info in ex.map(run_one, names):
            res.append((name, st))
            print('%-40s %s' % (name, st), flush=True)
            if st != 'PASS' and len(names) <= 3:
                print(info)
    npass = sum(1 for _, s in res if s == 'PASS')
    print('\n%d/%d passed' % (npass, len(res)))
    fails = [n for n, s in res if s != 'PASS']
    if fails:
        print('failed:', ' '.join(fails))

main()

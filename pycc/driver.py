"""gcc/clang-compatible command line driver."""
import os
import sys
import subprocess
import tempfile

from .lexer import CompileError

HERE = os.path.dirname(os.path.abspath(__file__))
SDK = '/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk'
VERSION = '0.1'


def find_sdk():
    env = os.environ.get('SDKROOT')
    if env and os.path.isdir(env):
        return env
    if os.path.isdir(SDK):
        return SDK
    try:
        return subprocess.check_output(['xcrun', '--show-sdk-path'], text=True).strip()
    except Exception:
        return SDK


def default_min_os(sdk):
    env = os.environ.get('MACOSX_DEPLOYMENT_TARGET')
    v = None
    if env:
        v = env
    else:
        try:
            import json
            with open(os.path.join(sdk, 'SDKSettings.json')) as f:
                v = json.load(f).get('Version')
        except Exception:
            v = None
    if not v:
        return (11, 0)
    parts = v.split('.')
    try:
        return (int(parts[0]), int(parts[1]) if len(parts) > 1 else 0)
    except ValueError:
        return (11, 0)


class Options:
    def __init__(self):
        self.inputs = []          # (path, lang)
        self.output = None
        self.mode = 'link'        # 'E', 'S', 'c', 'link', 'M'
        self.defines = []         # ('D', text) or ('U', name)
        self.include_dirs = []
        self.iquote = []
        self.isystem = []
        self.idirafter = []
        self.framework_dirs = []
        self.includes = []        # -include files
        self.imacros = []
        self.lib_dirs = []
        self.link_args = []       # in order: -l, objects, -Wl args...
        self.std = None
        self.std_version = 201710
        self.gnu = True
        self.shared = False
        self.dynamiclib = False
        self.bundle = False
        self.static = False
        self.verbose = False
        self.dep_mode = None      # 'M', 'MM'
        self.dep_file = None
        self.dep_targets = []
        self.dep_phony = False
        self.dep_md = False
        self.nostdinc = False
        self.nostdlib = False
        self.nostartfiles = False
        self.sysroot = None
        self.min_os = None
        self.warnings = True
        self.werror_implicit = True
        self.lang = None
        self.pthread = False
        self.undefined = []
        self.pipe = False
        self.print_only = None
        self.E_keep_comments = False
        self.dump_macros = False
        self.no_line_markers = False


def parse_args(argv):
    o = Options()
    i = 0
    n = len(argv)
    lang = None

    def nextarg():
        nonlocal i
        i += 1
        if i >= n:
            raise SystemExit('pycc: error: argument to %s is missing' % argv[i - 1])
        return argv[i]

    while i < n:
        a = argv[i]
        if a == '-o':
            o.output = nextarg()
        elif a.startswith('-o') and len(a) > 2:
            o.output = a[2:]
        elif a == '-c':
            o.mode = 'c'
        elif a == '-E':
            o.mode = 'E'
        elif a == '-S':
            o.mode = 'S'
        elif a == '-P':
            o.no_line_markers = True
        elif a == '-C' or a == '-CC':
            pass
        elif a.startswith('-D'):
            v = a[2:] or nextarg()
            o.defines.append(('D', v))
        elif a.startswith('-U'):
            v = a[2:] or nextarg()
            o.defines.append(('U', v))
        elif a.startswith('-I'):
            v = a[2:] or nextarg()
            o.include_dirs.append(v)
        elif a == '-iquote':
            o.iquote.append(nextarg())
        elif a == '-isystem':
            o.isystem.append(nextarg())
        elif a == '-idirafter':
            o.idirafter.append(nextarg())
        elif a == '-include':
            o.includes.append(nextarg())
        elif a == '-imacros':
            o.imacros.append(nextarg())
        elif a == '-isysroot' or a == '--sysroot':
            o.sysroot = nextarg()
        elif a.startswith('--sysroot='):
            o.sysroot = a.split('=', 1)[1]
        elif a.startswith('-F'):
            v = a[2:] or nextarg()
            o.framework_dirs.append(v)
            o.link_args.append('-F' + v)
        elif a == '-framework':
            o.link_args.extend(['-framework', nextarg()])
        elif a.startswith('-L'):
            v = a[2:] or nextarg()
            o.lib_dirs.append(v)
        elif a.startswith('-l'):
            v = a[2:] or nextarg()
            o.link_args.append('-l' + v)
        elif a.startswith('-Wl,'):
            o.link_args.extend(x for x in a[4:].split(',') if x != '')
        elif a == '-Xlinker':
            o.link_args.append(nextarg())
        elif a.startswith('-Wp,'):
            parts = a[4:].split(',')
            j = 0
            while j < len(parts):
                p = parts[j]
                if p.startswith('-D'):
                    o.defines.append(('D', p[2:]))
                elif p.startswith('-U'):
                    o.defines.append(('U', p[2:]))
                elif p in ('-MD', '-MMD'):
                    o.dep_md = True
                    o.dep_mode = 'M' if p == '-MD' else 'MM'
                    if j + 1 < len(parts):
                        o.dep_file = parts[j + 1]
                        j += 1
                j += 1
        elif a.startswith('-Wa,'):
            pass
        elif a == '-Werror=implicit-function-declaration' or a == '-Werror=implicit':
            o.werror_implicit = True
        elif a in ('-Wno-implicit-function-declaration', '-Wno-error=implicit-function-declaration', '-Wno-implicit'):
            o.werror_implicit = False
        elif a == '-w':
            o.warnings = False
        elif a.startswith('-W'):
            pass
        elif a.startswith('-std=') or a.startswith('--std='):
            o.std = a.split('=', 1)[1]
        elif a == '-ansi':
            o.std = 'c89'
        elif a.startswith('-O') or a.startswith('-g') or a.startswith('-f') or a.startswith('-m'):
            if a.startswith('-mmacosx-version-min=') or a.startswith('-mmacos-version-min='):
                v = a.split('=', 1)[1].split('.')
                o.min_os = (int(v[0]), int(v[1]) if len(v) > 1 else 0)
            elif a == '-fsyntax-only':
                o.mode = 'syntax'
            elif a in ('-fno-builtin',):
                pass
        elif a == '-pthread' or a == '-pthreads':
            o.pthread = True
        elif a == '-shared':
            o.shared = True
        elif a == '-dynamiclib':
            o.dynamiclib = True
        elif a == '-bundle':
            o.bundle = True
        elif a == '-static':
            o.static = True
        elif a == '-rdynamic':
            o.link_args.append('-export_dynamic')
        elif a in ('-install_name', '-current_version', '-compatibility_version', '-exported_symbols_list',
                   '-unexported_symbols_list', '-undefined', '-rpath', '-bundle_loader', '-force_load',
                   '-headerpad', '-seg1addr', '-dylib_file', '-sectcreate', '-alias_list', '-umbrella',
                   '-order_file', '-read_only_relocs', '-weak_framework', '-weak_library', '-segprot', '-e'):
            o.link_args.append(a)
            cnt = 3 if a in ('-sectcreate', '-segprot') else 1
            for _ in range(cnt):
                o.link_args.append(nextarg())
        elif a in ('-headerpad_max_install_names', '-dead_strip', '-flat_namespace', '-search_paths_first',
                   '-dead_strip_dylibs', '-multiply_defined', '-twolevel_namespace', '-no_pie', '-bind_at_load',
                   '-all_load', '-ObjC', '-export_dynamic', '-prebind'):
            o.link_args.append(a)
        elif a == '-arch':
            arch = nextarg()
            if arch not in ('arm64', 'aarch64'):
                sys.stderr.write('pycc: warning: unsupported arch %s ignored\n' % arch)
        elif a == '-x':
            lang = nextarg()
            if lang == 'none':
                lang = None
        elif a == '-v':
            o.verbose = True
        elif a in ('--version', '-dumpversion', '-dumpfullversion', '-dumpmachine', '-print-search-dirs',
                   '-print-libgcc-file-name', '-print-multi-os-directory', '-print-prog-name', '-print-file-name'):
            o.print_only = a
            if a in ('-print-prog-name', '-print-file-name'):
                o.print_only = (a, nextarg())
        elif a.startswith('-print-file-name=') or a.startswith('-print-prog-name='):
            o.print_only = (a.split('=')[0], a.split('=', 1)[1])
        elif a in ('-M', '-MM'):
            o.dep_mode = a[1:]
            o.mode = 'E' if o.mode == 'link' else o.mode
            o.mode = 'M'
        elif a in ('-MD', '-MMD'):
            o.dep_mode = 'M' if a == '-MD' else 'MM'
            o.dep_md = True
        elif a == '-MF':
            o.dep_file = nextarg()
        elif a in ('-MT', '-MQ'):
            o.dep_targets.append(nextarg())
        elif a == '-MP':
            o.dep_phony = True
        elif a == '-MG':
            pass
        elif a == '-dM':
            o.dump_macros = True
        elif a in ('-nostdinc', '-nostdinc++'):
            o.nostdinc = True
        elif a == '-nostdlib':
            o.nostdlib = True
        elif a == '-nostartfiles':
            o.nostartfiles = True
        elif a in ('-pedantic', '-pedantic-errors', '-pipe', '-Qunused-arguments', '-traditional-cpp',
                   '-no-integrated-as', '-integrated-as', '-save-temps', '-pg', '-p', '-Q', '-H',
                   '-no-cpp-precomp', '-trigraphs', '-fverbose-asm', '-static-libgcc', '-dD', '-dN', '-dI'):
            pass
        elif a == '--param' or a == '-target' or a == '--target' or a == '-Xclang' or a == '-Xpreprocessor' or a == '-Xassembler':
            v = nextarg()
            if a == '-Xpreprocessor' and v.startswith('-D'):
                o.defines.append(('D', v[2:]))
        elif a.startswith('--target=') or a.startswith('-target='):
            pass
        elif a == '-':
            o.inputs.append(('-', lang or 'c'))
        elif a.startswith('-'):
            sys.stderr.write('pycc: warning: argument unused during compilation: %s\n' % a)
        else:
            lg = lang
            if lg is None:
                ext = os.path.splitext(a)[1].lower()
                if ext in ('.c', '.h'):
                    lg = 'c'
                elif ext == '.i':
                    lg = 'cpp-output'
                elif ext == '.s':
                    lg = 'assembler'
                elif ext == '.sx' or a.endswith('.S'):
                    lg = 'assembler-with-cpp'
                else:
                    lg = 'object'
            if lg == 'object':
                o.link_args.append(a)
            o.inputs.append((a, lg))
        i += 1
    if o.std:
        s = o.std.lower()
        o.gnu = s.startswith('gnu')
        num = s.replace('gnu', '').replace('iso9899:', '').replace('c', '')
        table = {'89': 199409, '90': 199409, '199409': 199409, '99': 199901, '9x': 199901, '1999': 199901,
                 '11': 201112, '1x': 201112, '2011': 201112, '17': 201710, '18': 201710, '2017': 201710,
                 '2018': 201710, '2x': 202311, '23': 202311, '2y': 202400, '2024': 202311}
        o.std_version = table.get(num, 201710)
        if num in ('89', '90'):
            o.std_version = 199409
            o.c89 = True
    return o


def predefined_macros(o):
    with open(os.path.join(HERE, 'predef.h')) as f:
        text = f.read()
    extra = []
    v = o.std_version
    if v >= 199901 or True:
        extra.append('#define __STDC_VERSION__ %dL' % (v if v != 199409 else 199409))
    if v == 199409 and getattr(o, 'c89', False):
        extra[-1] = ''
        extra.append('#define __STRICT_ANSI__ 1' if not o.gnu else '')
    if not o.gnu:
        extra.append('#define __STRICT_ANSI__ 1')
    extra.append('')
    extra.append('#define __STDC_NO_ATOMICS__ 1')
    extra.append('#define __STDC_NO_VLA__ 0' if False else '')
    extra.append('#define __STDC_IEC_559__ 1')
    if o.min_os:
        mv = o.min_os[0] * 10000 + o.min_os[1] * 100
        text = text.replace('__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__ 270300', '__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__ %d' % mv)
        text = text.replace('__ENVIRONMENT_OS_VERSION_MIN_REQUIRED__ 270300', '__ENVIRONMENT_OS_VERSION_MIN_REQUIRED__ %d' % mv)
    if o.pthread:
        extra.append('#define _REENTRANT 1')
    return text + '\n'.join(extra) + '\n'


def make_pp(o, sdk):
    from .preprocessor import Preprocessor
    sysdirs = []
    if not o.nostdinc:
        sysdirs = [os.path.join(HERE, 'include'), '/usr/local/include', os.path.join(sdk, 'usr/include')]
    fw = list(o.framework_dirs)
    if not o.nostdinc:
        fw += [os.path.join(sdk, 'System/Library/Frameworks'), os.path.join(sdk, 'System/Library/SubFrameworks')]
    opts = {
        'include_dirs': o.include_dirs,
        'iquote': o.iquote,
        'isystem': o.isystem,
        'sys_include_dirs': sysdirs + o.idirafter,
        'framework_dirs': fw,
        'warn_redef': o.warnings,
    }
    pp = Preprocessor(opts)
    pp.define_text(predefined_macros(o), '<built-in>')
    cmd = []
    for kind, d in o.defines:
        if kind == 'D':
            if '=' in d:
                name, val = d.split('=', 1)
                cmd.append('#define %s %s' % (name, val))
            else:
                cmd.append('#define %s 1' % d)
        else:
            cmd.append('#undef %s' % d)
    if cmd:
        pp.define_text('\n'.join(cmd) + '\n', '<command line>')
    return pp


def preprocess(o, sdk, path, asm_mode=False):
    pp = make_pp(o, sdk)
    if asm_mode:
        pp.opts['asm_mode'] = True
        pp.define_text('#define __ASSEMBLER__ 1\n', '<built-in>')
    if path == '-':
        data = sys.stdin.buffer.read()
        tmp = tempfile.NamedTemporaryFile(suffix='.c', delete=False)
        tmp.write(data)
        tmp.close()
        path = tmp.name
    # -include files are processed before the main file
    pp.start(path)
    for inc in reversed(o.includes):
        p = inc
        if not os.path.exists(p):
            r = pp.find_include(inc, False)
            if r:
                p = r[0]
        pp.push_file(p, -1)
    toks = pp.tokens()
    return pp, toks


def compile_file(o, sdk, path, outpath):
    from .parser import Parser
    from .codegen import CodeGen
    pp, toks = preprocess(o, sdk, path)
    popts = {'std_version': o.std_version, 'no_warnings': not o.warnings,
             'allow_implicit': not o.werror_implicit or o.std_version < 199901}
    p = Parser(toks, popts)
    p.parse()
    if o.mode == 'syntax':
        return pp
    cg = CodeGen(p, {'min_os': o.min_os or (11, 0)})
    obj = cg.run()
    if p.toplevel_asm:
        from .inline_asm import toplevel_asm
        toplevel_asm(cg, p.toplevel_asm)
    obj.write(outpath)
    return pp


def write_deps(o, pp, target, depfile, src):
    deps = [src] + [d for d in pp.deps if d != src and os.path.abspath(d) != os.path.abspath(src)]
    if o.dep_mode == 'MM':
        sysroots = [os.path.join(HERE, 'include'), '/Library/Developer', '/usr/include', '/usr/local/include', '/Applications/Xcode']
        deps = [d for d in deps if not any(os.path.abspath(d).startswith(s) for s in sysroots)]
    targets = o.dep_targets or [target]
    lines = ['%s: %s' % (' '.join(targets), ' \\\n  '.join(deps))]
    if o.dep_phony:
        for d in deps[1:]:
            lines.append('\n%s:' % d)
    text = '\n'.join(lines) + '\n'
    if depfile in (None, '-'):
        sys.stdout.write(text)
    else:
        with open(depfile, 'w') as f:
            f.write(text)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    o = parse_args(argv)
    sdk = o.sysroot or find_sdk()
    if o.min_os is None:
        o.min_os = default_min_os(sdk)
    if o.print_only:
        po = o.print_only
        if po == '--version':
            print('pycc version %s (Python C compiler for arm64-apple-darwin)' % VERSION)
            print('Target: arm64-apple-darwin')
            return 0
        if po in ('-dumpversion', '-dumpfullversion'):
            print('4.2.1')
            return 0
        if po == '-dumpmachine':
            print('arm64-apple-darwin')
            return 0
        if isinstance(po, tuple):
            print(po[1])
            return 0
        print('')
        return 0
    if o.verbose and not o.inputs:
        sys.stderr.write('pycc version %s (gcc version 4.2.1 compatible)\nTarget: arm64-apple-darwin\nThread model: posix\n' % VERSION)
        return 0
    if not o.inputs:
        sys.stderr.write('pycc: error: no input files\n')
        return 1
    if o.verbose:
        sys.stderr.write('pycc version %s (gcc version 4.2.1 compatible)\nTarget: arm64-apple-darwin\n' % VERSION)
    try:
        return run(o, sdk)
    except CompileError as e:
        sys.stderr.write(str(e) + '\n')
        return 1
    except RecursionError:
        sys.stderr.write('pycc: error: nesting too deep (recursion limit)\n')
        return 1


def run(o, sdk):
    srcs = [(p, l) for (p, l) in o.inputs if l != 'object']
    if o.mode in ('E', 'M'):
        from .preprocessor import format_tokens
        out = sys.stdout
        if o.output and o.mode == 'E':
            out = open(o.output, 'w', encoding='latin-1')
        for path, lang in srcs:
            pp, toks = preprocess(o, sdk, path, asm_mode=lang.startswith('assembler'))
            if o.mode == 'M':
                tgt = os.path.splitext(os.path.basename(path))[0] + '.o'
                write_deps(o, pp, tgt, o.dep_file or o.output, path)
                continue
            if o.dump_macros:
                for name, m in sorted(pp.macros.items()):
                    if m.builtin:
                        continue
                    if m.func:
                        params = ', '.join(p if p != '__VA_ARGS__' else '...' for p in m.params)
                        if m.va and m.va != '__VA_ARGS__':
                            params = params.replace(m.va, m.va + '...')
                        head = '%s(%s)' % (name, params)
                    else:
                        head = name
                    body = ''
                    for k, t in enumerate(m.body):
                        if k and t.space:
                            body += ' '
                        body += t.text
                    out.write('#define %s %s\n' % (head, body))
                continue
            format_tokens(toks, out, not o.no_line_markers)
            if o.dep_md:
                tgt = o.dep_targets[0] if o.dep_targets else os.path.splitext(os.path.basename(path))[0] + '.o'
                df = o.dep_file or os.path.splitext(o.output or os.path.basename(path))[0] + '.d'
                write_deps(o, pp, tgt, df, path)
        if out is not sys.stdout:
            out.close()
        return 0
    objs = []
    tmpfiles = []
    rc = 0
    if o.mode in ('c', 'S', 'syntax') and o.output and len(srcs) > 1:
        sys.stderr.write("pycc: error: cannot specify -o when generating multiple output files\n")
        return 1
    for path, lang in srcs:
        base = os.path.splitext(os.path.basename(path))[0] if path != '-' else 'stdin'
        if o.mode in ('c', 'S', 'syntax'):
            outp = o.output or (base + ('.o' if o.mode != 'S' else '.s'))
        else:
            fd, outp = tempfile.mkstemp(suffix='.o', prefix='pycc-')
            os.close(fd)
            tmpfiles.append(outp)
        if lang in ('assembler', 'assembler-with-cpp'):
            r = assemble(o, sdk, path, outp, lang == 'assembler-with-cpp')
            if r:
                return r
            objs.append(outp)
            continue
        try:
            pp = compile_file(o, sdk, path, outp)
        except CompileError as e:
            sys.stderr.write(str(e) + '\n')
            for t in tmpfiles:
                try:
                    os.unlink(t)
                except OSError:
                    pass
            if o.mode in ('c',) and os.path.exists(outp) and False:
                os.unlink(outp)
            return 1
        if o.dep_md:
            tgt = o.dep_targets[0] if o.dep_targets else outp
            df = o.dep_file or os.path.splitext(outp)[0] + '.d'
            write_deps(o, pp, tgt, df, path)
        objs.append(outp)
    if o.mode in ('c', 'S', 'syntax'):
        return 0
    # link
    r = link(o, sdk, objs)
    for t in tmpfiles:
        try:
            os.unlink(t)
        except OSError:
            pass
    return r


def assemble(o, sdk, path, outp, cpp):
    src = path
    if cpp:
        from .preprocessor import format_tokens
        pp, toks = preprocess(o, sdk, path, asm_mode=True)
        fd, tmp = tempfile.mkstemp(suffix='.s')
        with os.fdopen(fd, 'w', encoding='latin-1') as f:
            format_tokens(toks, f)
        src = tmp
    r = subprocess.call(['as', '-arch', 'arm64', '-o', outp, src])
    return r


def find_compiler_rt():
    import glob
    for pat in ('/Library/Developer/CommandLineTools/usr/lib/clang/*/lib/darwin/libclang_rt.osx.a',
                '/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/clang/*/lib/darwin/libclang_rt.osx.a'):
        r = sorted(glob.glob(pat))
        if r:
            return r[-1]
    return None


def link(o, sdk, objs):
    out = o.output or 'a.out'
    ver = o.min_os or (11, 0)
    sdkver = '%d.%d' % ver
    try:
        import json
        with open(os.path.join(sdk, 'SDKSettings.json')) as f:
            sdkv = json.load(f).get('Version', sdkver)
    except Exception:
        sdkv = sdkver
    cmd = ['ld', '-arch', 'arm64', '-platform_version', 'macos', '%d.%d' % ver, sdkv, '-syslibroot', sdk]
    if o.shared or o.dynamiclib:
        cmd.append('-dylib')
    elif o.bundle:
        cmd.append('-bundle')
    else:
        cmd.append('-dynamic')
    cmd += ['-o', out]
    for d in o.lib_dirs:
        cmd.append('-L' + d)
    cmd += ['-L/usr/local/lib']
    # objects (in command-line order) interleaved with libraries
    obj_iter = iter(objs)
    srcs_seen = 0
    # o.link_args holds explicit object files and -l etc in order; compiled objects go first
    compiled = [x for x in objs if x not in o.link_args]
    # options that clang's driver places before the inputs
    args = list(o.link_args)
    front = []
    i = 0
    rest = []
    while i < len(args):
        if args[i] in ('-bundle_loader', '-install_name', '-compatibility_version', '-current_version', '-exported_symbols_list', '-unexported_symbols_list', '-undefined', '-rpath') and i + 1 < len(args):
            front += args[i:i + 2]
            i += 2
            continue
        rest.append(args[i])
        i += 1
    cmd += front
    cmd += compiled
    cmd += rest
    if not o.nostdlib:
        cmd.append('-lSystem')
        rt = find_compiler_rt()
        if rt:
            cmd.append(rt)
    if o.verbose:
        sys.stderr.write(' '.join(cmd) + '\n')
    r = subprocess.call(cmd)
    return r

"""C preprocessor (C11/C17/C23 + common GNU/clang extensions)."""
import os
import time
from .lexer import (Tok, lex, CompileError, ID, NUM, STR, CHR, PUNCT, OTHER, EOF,
                    FILE_END, PLACEMARKER, PRAGMA, ARGEND)

EMPTY_HS = frozenset()


class Macro:
    __slots__ = ('name', 'func', 'params', 'va', 'body', 'builtin', 'file', 'line')

    def __init__(self, name, func, params, va, body, builtin=None):
        self.name = name
        self.func = func
        self.params = params
        self.va = va          # name of variadic parameter or None
        self.body = body
        self.builtin = builtin

    def same(self, o):
        if self.func != o.func or self.params != o.params or self.va != o.va:
            return False
        if len(self.body) != len(o.body):
            return False
        for a, b in zip(self.body, o.body):
            if a.text != b.text or (a.space != b.space and b is not o.body[0]):
                return False
        return True


class Frame:
    __slots__ = ('path', 'dirname', 'dir_index', 'cond_depth', 'guard_state', 'guard_name')

    def __init__(self, path, dir_index, cond_depth):
        self.path = path
        self.dirname = os.path.dirname(path)
        self.dir_index = dir_index
        self.cond_depth = cond_depth
        self.guard_state = 0
        self.guard_name = None


_lex_cache = {}

# attribute / builtin / feature tables for __has_* queries
KNOWN_ATTRIBUTES = set('''
aligned packed unused used noreturn const pure deprecated weak alias visibility format
format_arg nonnull malloc always_inline noinline cold hot section constructor destructor
warn_unused_result sentinel may_alias transparent_union cleanup mode nothrow returns_nonnull
alloc_size fallthrough noescape availability gnu_inline artificial flatten leaf nodebug
no_instrument_function weak_import visibility unavailable error warning vector_size
externally_visible optimize target noclone no_sanitize no_sanitize_address
no_sanitize_undefined designated_init uninitialized maybe_unused nodiscard
'''.split())
KNOWN_C_ATTRIBUTES = {'deprecated': 201904, 'fallthrough': 201904, 'maybe_unused': 201904,
                      'nodiscard': 202003, 'noreturn': 202202, '_Noreturn': 202202,
                      'unsequenced': 0, 'reproducible': 0}

KNOWN_BUILTINS = set('''
__builtin_expect __builtin_constant_p __builtin_offsetof __builtin_va_start __builtin_va_end
__builtin_va_arg __builtin_va_copy __builtin_va_list __builtin_types_compatible_p
__builtin_choose_expr __builtin_unreachable __builtin_trap __builtin_abort __builtin_alloca
__builtin_bswap16 __builtin_bswap32 __builtin_bswap64 __builtin_clz __builtin_clzl
__builtin_clzll __builtin_ctz __builtin_ctzl __builtin_ctzll __builtin_popcount
__builtin_popcountl __builtin_popcountll __builtin_ffs __builtin_ffsl __builtin_ffsll
__builtin_memcpy __builtin_memset __builtin_memmove __builtin_memcmp __builtin_strlen
__builtin_strcmp __builtin_strcpy __builtin_strncpy __builtin_strcat __builtin_strchr
__builtin_huge_val __builtin_huge_valf __builtin_huge_vall __builtin_inf __builtin_inff __builtin_infl
__builtin_nan __builtin_nanf __builtin_nanl __builtin_isnan __builtin_isinf __builtin_isfinite
__builtin_signbit __builtin_fabs __builtin_fabsf __builtin_fabsl __builtin_copysign
__builtin_add_overflow __builtin_sub_overflow __builtin_mul_overflow
__builtin_sadd_overflow __builtin_saddl_overflow __builtin_saddll_overflow
__builtin_uadd_overflow __builtin_uaddl_overflow __builtin_uaddll_overflow
__builtin_ssub_overflow __builtin_ssubl_overflow __builtin_ssubll_overflow
__builtin_usub_overflow __builtin_usubl_overflow __builtin_usubll_overflow
__builtin_smul_overflow __builtin_smull_overflow __builtin_smulll_overflow
__builtin_umul_overflow __builtin_umull_overflow __builtin_umulll_overflow
__builtin_frame_address __builtin_return_address __builtin_prefetch __builtin_assume
__builtin_object_size __builtin_isgreater __builtin_isgreaterequal __builtin_isless
__builtin_islessequal __builtin_islessgreater __builtin_isunordered __builtin_fpclassify
__builtin_isnormal __builtin_isinf_sign __builtin_classify_type __builtin_LINE __builtin_FILE
__builtin_FUNCTION __builtin_assume_aligned __builtin_clrsb __builtin_parity __builtin_parityl __builtin_parityll
__sync_synchronize __sync_fetch_and_add __sync_fetch_and_sub __sync_fetch_and_or
__sync_fetch_and_and __sync_fetch_and_xor __sync_add_and_fetch __sync_sub_and_fetch
__sync_or_and_fetch __sync_and_and_fetch __sync_xor_and_fetch __sync_bool_compare_and_swap
__sync_val_compare_and_swap __sync_lock_test_and_set __sync_lock_release
__atomic_load_n __atomic_store_n __atomic_exchange_n __atomic_compare_exchange_n
__atomic_fetch_add __atomic_fetch_sub __atomic_fetch_and __atomic_fetch_or __atomic_fetch_xor
__atomic_add_fetch __atomic_sub_fetch __atomic_and_fetch __atomic_or_fetch __atomic_xor_fetch
__atomic_thread_fence __atomic_signal_fence __atomic_load __atomic_store __atomic_exchange
__atomic_compare_exchange __atomic_always_lock_free __atomic_is_lock_free __atomic_test_and_set __atomic_clear
__builtin_stdc_bit_width
'''.split())

KNOWN_FEATURES = {'c_static_assert', 'c_alignas', 'c_alignof', 'c_generic_selections',
                  'c_thread_local_disabled', 'attribute_deprecated_with_message',
                  'attribute_unavailable_with_message', 'c_atomic_disabled'}


class Preprocessor:
    def __init__(self, opts):
        self.opts = opts
        self.macros = {}
        self.quote_dirs = list(opts.get('iquote', []))
        self.bracket_dirs = list(opts.get('include_dirs', [])) + list(opts.get('isystem', [])) + list(opts.get('sys_include_dirs', []))
        self.framework_dirs = list(opts.get('framework_dirs', []))
        self.stack = []
        self.frames = []
        self.cond = []    # list of [taking, taken_any, seen_else]
        self.once = set()
        self.guards = {}   # path -> guard macro
        self.counter = 0
        self.in_if = False
        self.include_cache = {}
        self.deps = []
        self.dep_set = set()
        self.pushed_macros = {}
        self.warnings = []
        t = time.localtime()
        self.date = '"%s %2d %d"' % (time.strftime('%b', t), t.tm_mday, t.tm_year)
        self.time = '"%s"' % time.strftime('%H:%M:%S', t)
        self._init_builtins()

    # ------------------------------------------------------------------
    def error(self, tok, msg):
        if tok is not None:
            raise CompileError('%s:%d: error: %s' % (tok.file, tok.line, msg))
        raise CompileError('error: ' + msg)

    def warn(self, tok, msg):
        import sys
        if tok is not None:
            sys.stderr.write('%s:%d: warning: %s\n' % (tok.file, tok.line, msg))
        else:
            sys.stderr.write('warning: %s\n' % msg)

    def _init_builtins(self):
        for name in ('__FILE__', '__LINE__', '__COUNTER__', '__DATE__', '__TIME__', '__TIMESTAMP__',
                     '__INCLUDE_LEVEL__', '__BASE_FILE__', '__FILE_NAME__'):
            self.macros[name] = Macro(name, False, [], None, [], builtin=name)
        for name in ('__has_include', '__has_include_next', '__has_attribute', '__has_builtin',
                     '__has_feature', '__has_extension', '__has_c_attribute', '__has_cpp_attribute',
                     '__has_declspec_attribute', '__is_identifier', '__has_warning', '_Pragma',
                     '__building_module', '__has_embed', '__is_target_arch', '__is_target_os',
                     '__is_target_vendor', '__is_target_environment'):
            self.macros[name] = Macro(name, True, ['x'], None, [], builtin=name)

    def define_text(self, text, fname='<command line>'):
        toks = lex(text, fname)
        self.stack.append(Tok(EOF, '', False, True, fname, 0))
        self.stack.append(Tok(FILE_END, '', False, True, fname, 0))
        self.stack.extend(reversed(toks))
        self.frames.append(Frame(fname, -1, len(self.cond)))
        while True:
            t = self.next()
            if t.kind == EOF:
                break
        self.stack.pop()

    # ------------------------------------------------------------------
    def read_file(self, path):
        toks = _lex_cache.get(path)
        if toks is None:
            try:
                with open(path, 'rb') as f:
                    data = f.read()
            except OSError as e:
                raise CompileError('error: cannot open %s: %s' % (path, e.strerror))
            src = data.decode('latin-1')
            toks = lex(src, path)
            _lex_cache[path] = toks
        return toks

    def push_file(self, path, dir_index, tok=None):
        if len(self.frames) > 200:
            self.error(tok, '#include nested too deeply')
        toks = self.read_file(path)
        if path not in self.dep_set:
            self.dep_set.add(path)
            self.deps.append(path)
        self.stack.append(Tok(FILE_END, '', False, True, path, 0))
        self.stack.extend(reversed(toks))
        fr = Frame(path, dir_index, len(self.cond))
        self.frames.append(fr)
        return fr

    def start(self, path):
        self.base_file = path
        self.stack.append(Tok(EOF, '', False, True, path, 0))
        self.push_file(path, -1)

    # ------------------------------------------------------------------
    def next(self):
        stack = self.stack
        macros = self.macros
        while True:
            t = stack.pop()
            k = t.kind
            if k == ID:
                m = macros.get(t.text)
                if m is not None:
                    if t.hide is None or t.text not in t.hide:
                        if self.expand(t, m):
                            continue
                elif self.in_if and t.text == 'defined':
                    stack.append(self.read_defined(t))
                    continue
                return t
            if k == PUNCT:
                if t.bol and t.text == '#' and t.hide is None:
                    self.directive(t)
                    continue
                return t
            if k == FILE_END:
                self.end_file(t)
                continue
            if k == PLACEMARKER:
                continue
            if k == EOF:
                stack.append(t)
                if self.cond:
                    self.error(t, 'unterminated conditional directive')
            return t

    def end_file(self, t):
        fr = self.frames.pop()
        if len(self.cond) > fr.cond_depth:
            self.error(Tok(0, '', 0, 0, fr.path, 0), 'unterminated conditional directive in ' + fr.path)
        # include guard detection
        if fr.guard_state == 3 and fr.guard_name:
            self.guards[fr.path] = fr.guard_name

    def read_line(self):
        """Read the remaining raw tokens of the current directive line."""
        out = []
        stack = self.stack
        while True:
            t = stack[-1]
            if t.bol or t.kind in (FILE_END, EOF, ARGEND):
                return out
            out.append(stack.pop())

    def skip_line(self):
        stack = self.stack
        while True:
            t = stack[-1]
            if t.bol or t.kind in (FILE_END, EOF):
                return
            stack.pop()

    # ------------------------------------------------------------------
    # macro expansion
    def expand(self, t, m):
        if m.builtin is not None:
            return self.expand_builtin(t, m)
        stack = self.stack
        if not m.func:
            hs = (t.hide | {m.name}) if t.hide else frozenset((m.name,))
            body = m.body
            if not body:
                # still have to preserve spacing for the next token
                if stack and t.space:
                    nt = stack[-1]
                    if nt.kind not in (FILE_END, EOF, ARGEND) and not nt.space and not nt.bol:
                        nt = nt.copy()
                        nt.space = True
                        stack[-1] = nt
                return True
            if m.va == '##':
                out = self.subst(m, body, {}, hs, t)
                if not out:
                    return True
                out[0] = out[0].copy()
                out[0].space = t.space
                stack.extend(reversed(out))
                return True
            out = []
            line = t.line
            fname = t.file
            for b in body:
                c = Tok(b.kind, b.text, b.space, False, fname, line, hs if b.hide is None else (b.hide | hs))
                out.append(c)
            out[0].space = t.space
            stack.extend(reversed(out))
            return True
        # function-like: need '('
        i = len(stack) - 1
        while True:
            nt = stack[i]
            if nt.kind == FILE_END:
                # a '(' might come after the end of an included file - don't cross
                return False
            break
        if nt.kind != PUNCT or nt.text != '(':
            return False
        stack.pop()
        args, rparen = self.collect_args(t, m)
        hs = t.hide & rparen.hide if (t.hide and rparen.hide) else EMPTY_HS
        hs = hs | {m.name}
        out = self.subst(m, m.body, args, hs, t)
        if out:
            out[0] = out[0].copy()
            out[0].space = t.space
        stack.extend(reversed(out))
        return True

    def collect_args(self, mt, m):
        stack = self.stack
        args = []
        cur = []
        depth = 0
        nparams = len(m.params)
        while True:
            t = stack.pop()
            k = t.kind
            if k == EOF or k == ARGEND:
                self.error(mt, 'unterminated argument list invoking macro "%s"' % m.name)
            if k == FILE_END:
                self.end_file(t)
                continue
            if k == PUNCT:
                c = t.text
                if c == '#' and t.bol and t.hide is None:
                    # directive inside macro arguments
                    self.directive(t)
                    continue
                if c == '(':
                    depth += 1
                elif c == ')':
                    if depth == 0:
                        args.append(cur)
                        break
                    depth -= 1
                elif c == ',' and depth == 0:
                    if m.va is None or len(args) < nparams - 1:
                        args.append(cur)
                        cur = []
                        continue
            if t.bol:
                t = t.copy()
                t.bol = False
                t.space = True
            cur.append(t)
        rparen = t
        if nparams == 0:
            if len(args) == 1 and not args[0]:
                args = []
        if len(args) != nparams:
            if m.va is not None and len(args) == nparams - 1:
                args.append([])
            elif nparams == 1 and len(args) == 0:
                args.append([])
            else:
                self.error(mt, 'macro "%s" passed %d arguments, but takes %d' % (m.name, len(args), nparams))
        d = {}
        for p, a in zip(m.params, args):
            d[p] = a
        return d, rparen

    def expand_arg(self, toks):
        """Fully macro-expand an argument token list in isolation."""
        if not toks:
            return []
        # fast path: no identifiers that are macros
        macros = self.macros
        for t in toks:
            if t.kind == ID and (t.text in macros or (self.in_if and t.text == 'defined')):
                break
        else:
            return toks
        stack = self.stack
        stack.append(Tok(ARGEND, '', False, False, '', 0))
        stack.extend(reversed(toks))
        out = []
        while True:
            t = self.next()
            if t.kind == ARGEND:
                break
            if t.kind == EOF:
                self.error(t, 'internal: EOF in argument expansion')
            out.append(t)
        return out

    def stringize(self, toks, hashtok):
        parts = []
        for i, t in enumerate(toks):
            if i and t.space:
                parts.append(' ')
            if t.kind in (STR, CHR):
                parts.append(t.text.replace('\\', '\\\\').replace('"', '\\"'))
            elif t.kind == PLACEMARKER:
                continue
            else:
                parts.append(t.text)
        s = '"' + ''.join(parts) + '"'
        return Tok(STR, s, hashtok.space, False, hashtok.file, hashtok.line)

    def paste(self, lhs, rhs, where):
        if lhs.kind == PLACEMARKER:
            return [rhs]
        if rhs.kind == PLACEMARKER:
            return [lhs]
        text = lhs.text + rhs.text
        toks = lex(text, where.file, where.line)
        if len(toks) != 1:
            # GCC errors out here; be lenient and keep the tokens separate
            if not toks:
                return [Tok(PLACEMARKER, '', False, False, where.file, where.line)]
            self.warn(where, 'pasting "%s" and "%s" does not give a valid preprocessing token' % (lhs.text, rhs.text))
            res = [lhs, rhs]
            return res
        t = toks[0]
        t.space = lhs.space
        t.bol = False
        t.file = where.file
        t.line = where.line
        t.hide = lhs.hide
        return [t]

    def subst(self, m, body, args, hs, mt):
        out = []
        i = 0
        n = len(body)
        expanded = {}
        va = m.va
        paste_next = False
        line = mt.line
        fname = mt.file

        def is_param(tok):
            return tok.kind == ID and tok.text in args

        while i < n:
            t = body[i]
            k = t.kind
            if k == PUNCT and t.text == '#' and i + 1 < n and is_param(body[i + 1]):
                s = self.stringize(args[body[i + 1].text], t)
                s.line = line
                s.file = fname
                if paste_next:
                    last = out.pop()
                    out.extend(self.paste(last, s, mt))
                    paste_next = False
                else:
                    out.append(s)
                i += 2
                continue
            if k == PUNCT and t.text == '##':
                if i == 0 or i == n - 1:
                    i += 1
                    continue
                paste_next = True
                i += 1
                continue
            if k == ID and va is not None and t.text == '__VA_OPT__' and i + 1 < n and body[i + 1].text == '(':
                # find matching paren
                depth = 0
                j = i + 1
                while j < n:
                    if body[j].text == '(':
                        depth += 1
                    elif body[j].text == ')':
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                inner = body[i + 2:j]
                vaexp = expanded.get(va)
                if vaexp is None:
                    vaexp = expanded[va] = self.expand_arg(args[va])
                if any(x.kind != PLACEMARKER for x in vaexp):
                    res = self.subst(m, inner, args, hs, mt)
                    if res:
                        res[0] = res[0].copy()
                        res[0].space = t.space
                else:
                    res = []
                if not res:
                    res = [Tok(PLACEMARKER, '', False, False, fname, line)]
                if paste_next:
                    last = out.pop()
                    out.extend(self.paste(last, res[0], mt))
                    out.extend(res[1:])
                    paste_next = False
                else:
                    out.extend(res)
                i = j + 1
                continue
            if k == ID and t.text in args:
                raw_ctx = paste_next or (i + 1 < n and body[i + 1].kind == PUNCT and body[i + 1].text == '##')
                a = args[t.text]
                if raw_ctx:
                    toks = [x.copy() for x in a]
                    if paste_next and t.text == va and out and out[-1].kind == PUNCT and out[-1].text == ',':
                        # GNU comma swallowing: , ## __VA_ARGS__
                        paste_next = False
                        if not a:
                            out.pop()
                            i += 1
                            continue
                        toks[0].space = t.space if False else toks[0].space
                        for x in toks:
                            x.hide = hs if x.hide is None else (x.hide | hs)
                        out.extend(toks)
                        i += 1
                        continue
                    if not toks:
                        toks = [Tok(PLACEMARKER, '', t.space, False, fname, line)]
                else:
                    e = expanded.get(t.text)
                    if e is None:
                        e = expanded[t.text] = self.expand_arg(a)
                    toks = [x.copy() for x in e]
                if toks:
                    toks[0].space = t.space
                for x in toks:
                    x.hide = hs if x.hide is None else (x.hide | hs)
                    x.line = line
                    x.file = fname
                if paste_next:
                    paste_next = False
                    if toks:
                        last = out.pop()
                        out.extend(self.paste(last, toks[0], mt))
                        out.extend(toks[1:])
                else:
                    out.extend(toks)
                i += 1
                continue
            c = Tok(k, t.text, t.space, False, fname, line, hs)
            if paste_next:
                paste_next = False
                last = out.pop()
                res = self.paste(last, c, mt)
                for x in res:
                    if x.hide is None:
                        x.hide = hs
                out.extend(res)
            else:
                out.append(c)
            i += 1
        # remove placemarkers
        if any(x.kind == PLACEMARKER for x in out):
            res = []
            sp = False
            for x in out:
                if x.kind == PLACEMARKER:
                    sp = sp or x.space
                    continue
                if sp and not x.space:
                    x.space = True
                sp = False
                res.append(x)
            out = res
        return out

    # ------------------------------------------------------------------
    def num_tok(self, t, v):
        return Tok(NUM, str(v), t.space, False, t.file, t.line, t.hide)

    def expand_builtin(self, t, m):
        name = m.builtin
        stack = self.stack
        if not m.func:
            if name == '__LINE__':
                r = self.num_tok(t, t.line)
            elif name == '__FILE__':
                r = Tok(STR, '"' + t.file.replace('\\', '\\\\') + '"', t.space, False, t.file, t.line)
            elif name == '__FILE_NAME__':
                r = Tok(STR, '"' + os.path.basename(t.file) + '"', t.space, False, t.file, t.line)
            elif name == '__BASE_FILE__':
                r = Tok(STR, '"' + self.base_file + '"', t.space, False, t.file, t.line)
            elif name == '__COUNTER__':
                r = self.num_tok(t, self.counter)
                self.counter += 1
            elif name == '__DATE__':
                r = Tok(STR, self.date, t.space, False, t.file, t.line)
            elif name == '__TIME__':
                r = Tok(STR, self.time, t.space, False, t.file, t.line)
            elif name == '__TIMESTAMP__':
                r = Tok(STR, '"' + time.asctime() + '"', t.space, False, t.file, t.line)
            elif name == '__INCLUDE_LEVEL__':
                r = self.num_tok(t, max(0, len(self.frames) - 1))
            else:
                return False
            stack.append(r)
            return True
        # function-like builtins
        if stack[-1].kind != PUNCT or stack[-1].text != '(':
            return False
        stack.pop()
        # raw argument tokens up to matching paren
        toks = []
        depth = 0
        while True:
            a = stack.pop()
            if a.kind in (EOF, ARGEND):
                self.error(t, 'unterminated argument list for ' + name)
            if a.kind == FILE_END:
                self.end_file(a)
                continue
            if a.kind == PUNCT:
                if a.text == '(':
                    depth += 1
                elif a.text == ')':
                    if depth == 0:
                        break
                    depth -= 1
            toks.append(a)
        if name == '_Pragma':
            ex = self.expand_arg(toks)
            if not ex or ex[0].kind != STR:
                self.error(t, '_Pragma takes a parenthesized string literal')
            s = ex[0].text
            if s[0] == 'L':
                s = s[1:]
            s = s[1:-1].replace('\\"', '"').replace('\\\\', '\\')
            ptoks = lex(s, t.file, t.line)
            self.do_pragma(t, ptoks)
            return True
        if name in ('__has_include', '__has_include_next'):
            fname, angled = self.include_name(toks, t)
            found = self.find_include(fname, angled, name == '__has_include_next')
            stack.append(self.num_tok(t, 1 if found else 0))
            return True
        ex = self.expand_arg(toks)
        arg = ''.join(x.text for x in ex).strip()
        if name in ('__has_attribute', '__has_cpp_attribute', '__has_c_attribute'):
            a = arg
            if '::' in a:
                ns, a = a.split('::', 1)
                if ns not in ('gnu', 'clang', '__gnu__'):
                    stack.append(self.num_tok(t, 0))
                    return True
            a = a.strip('_') if a.startswith('__') and a.endswith('__') else a
            if name == '__has_c_attribute':
                v = KNOWN_C_ATTRIBUTES.get(a, 0)
                if '::' in arg:
                    v = 1 if a in KNOWN_ATTRIBUTES else 0
            else:
                v = 1 if a in KNOWN_ATTRIBUTES else 0
            stack.append(self.num_tok(t, v))
            return True
        if name == '__has_builtin':
            stack.append(self.num_tok(t, 1 if arg in KNOWN_BUILTINS else 0))
            return True
        if name in ('__has_feature', '__has_extension'):
            stack.append(self.num_tok(t, 1 if arg in KNOWN_FEATURES else 0))
            return True
        if name == '__is_identifier':
            from .parser import KEYWORDS
            stack.append(self.num_tok(t, 0 if arg in KEYWORDS else 1))
            return True
        if name == '__has_embed':
            fname, angled = self.include_name(toks, t)
            if toks[0].kind == STR:
                rest = toks[1:]
            else:
                j = 0
                while toks[j].text != '>':
                    j += 1
                rest = toks[j + 1:]
            params = self.embed_params(rest, t)
            unknown = [p for p in params if p not in ('limit', 'prefix', 'suffix', 'if_empty')]
            data = self.embed_data(fname, angled, params, t)
            v = 0 if (data is None or unknown) else (2 if not data else 1)
            stack.append(self.num_tok(t, v))
            return True
        if name == '__is_target_arch':
            stack.append(self.num_tok(t, 1 if arg in ('arm64', 'aarch64') else 0))
            return True
        if name == '__is_target_os':
            stack.append(self.num_tok(t, 1 if arg in ('macos', 'darwin', 'macosx') else 0))
            return True
        if name == '__is_target_vendor':
            stack.append(self.num_tok(t, 1 if arg == 'apple' else 0))
            return True
        stack.append(self.num_tok(t, 0))
        return True

    def read_defined(self, t):
        stack = self.stack
        a = stack.pop()
        paren = False
        if a.kind == PUNCT and a.text == '(':
            paren = True
            a = stack.pop()
        if a.kind != ID:
            self.error(t, 'operator "defined" requires an identifier')
        if paren:
            r = stack.pop()
            if r.text != ')':
                self.error(t, 'missing ")" after "defined"')
        return self.num_tok(t, 1 if a.text in self.macros else 0)

    # ------------------------------------------------------------------
    # directives
    def directive(self, hashtok):
        stack = self.stack
        t = stack[-1]
        if t.bol or t.kind in (FILE_END, EOF):
            return  # null directive
        stack.pop()
        name = t.text
        fr = self.frames[-1] if self.frames else None
        if fr is not None and fr.guard_state == 2:
            fr.guard_state = 4  # something after the guard's #endif
        if t.kind == NUM:
            # line marker (# 123 "file"), already handled by the lexer
            self.skip_line()
            return
        if name == 'define':
            self.do_define(t)
        elif name == 'undef':
            line = self.read_line()
            if not line or line[0].kind != ID:
                self.error(t, 'macro name missing')
            self.macros.pop(line[0].text, None)
        elif name in ('include', 'include_next', 'import'):
            self.do_include(t, name)
        elif name == 'embed':
            self.do_embed(t)
        elif name == 'if':
            line = self.read_line()
            v = self.eval_if(line, t)
            self.push_cond(v, t)
        elif name == 'ifdef' or name == 'ifndef':
            line = self.read_line()
            if not line or line[0].kind != ID:
                self.error(t, 'no macro name given in #%s directive' % name)
            d = line[0].text in self.macros
            if name == 'ifndef' and fr is not None and fr.guard_state == 0 and len(self.cond) == fr.cond_depth:
                fr.guard_state = 1
                fr.guard_name = line[0].text
            elif fr is not None and fr.guard_state == 0:
                fr.guard_state = 4
            self.push_cond(d if name == 'ifdef' else not d, t)
        elif name in ('elif', 'elifdef', 'elifndef', 'else'):
            if not self.cond:
                self.error(t, '#%s without #if' % name)
            if fr is not None and fr.guard_state == 1 and len(self.cond) == fr.cond_depth + 1:
                fr.guard_state = 4
            c = self.cond[-1]
            if c[2]:
                self.error(t, '#%s after #else' % name)
            if name == 'else':
                c[2] = True
            self.read_line()
            # we were in the taken branch; skip the rest
            c[0] = False
            self.skip_group(t)
        elif name == 'endif':
            if not self.cond:
                self.error(t, '#endif without #if')
            self.cond.pop()
            self.read_line()
            if fr is not None and fr.guard_state == 1 and len(self.cond) == fr.cond_depth:
                fr.guard_state = 2
                # check whether this is the end of the file
                if stack[-1].kind == FILE_END:
                    fr.guard_state = 3
        elif name == 'error':
            line = self.read_line()
            msg = ' '.join(x.text for x in line)
            self.error(t, '#error ' + msg)
        elif name == 'warning':
            line = self.read_line()
            self.warn(t, '#warning ' + ' '.join(x.text for x in line))
        elif name == 'pragma':
            line = self.read_line()
            self.do_pragma(t, line)
        elif name == 'line':
            line = self.read_line()  # handled by lexer
        elif name in ('ident', 'sccs', 'assert', 'unassert'):
            self.read_line()
        else:
            if self.opts.get('asm_mode'):
                self.read_line()
                return
            self.error(t, 'invalid preprocessing directive #%s' % name)
        if fr is not None and fr.guard_state == 0:
            fr.guard_state = 4

    def push_cond(self, v, t):
        self.cond.append([bool(v), bool(v), False])
        if not v:
            self.skip_group(t)

    def skip_group(self, t):
        """Skip tokens until the matching #elif/#else/#endif of the innermost conditional."""
        stack = self.stack
        depth = 0
        while True:
            tok = stack.pop()
            k = tok.kind
            if k == EOF or k == FILE_END:
                stack.append(tok)
                self.error(t, 'unterminated conditional directive')
            if k == PUNCT and tok.bol and tok.text == '#':
                d = stack[-1]
                if d.bol or d.kind != ID:
                    continue
                name = d.text
                if name in ('if', 'ifdef', 'ifndef'):
                    depth += 1
                    continue
                if depth > 0:
                    if name == 'endif':
                        depth -= 1
                    continue
                c = self.cond[-1]
                if name in ('else', 'elif', 'elifdef', 'elifndef'):
                    fr = self.frames[-1]
                    if fr.guard_state == 1 and len(self.cond) == fr.cond_depth + 1:
                        fr.guard_state = 4
                if name == 'endif':
                    stack.pop()
                    self.skip_line()
                    self.cond.pop()
                    fr = self.frames[-1]
                    if fr.guard_state == 1 and len(self.cond) == fr.cond_depth:
                        fr.guard_state = 2
                        if stack[-1].kind == FILE_END:
                            fr.guard_state = 3
                    return
                if name == 'else':
                    stack.pop()
                    if c[2]:
                        self.error(d, '#else after #else')
                    c[2] = True
                    self.skip_line()
                    if not c[1]:
                        c[0] = c[1] = True
                        return
                    continue
                if name in ('elif', 'elifdef', 'elifndef'):
                    stack.pop()
                    if c[2]:
                        self.error(d, '#elif after #else')
                    if c[1]:
                        self.skip_line()
                        continue
                    line = self.read_line()
                    if name == 'elif':
                        v = self.eval_if(line, d)
                    else:
                        if not line or line[0].kind != ID:
                            self.error(d, 'no macro name given')
                        v = line[0].text in self.macros
                        if name == 'elifndef':
                            v = not v
                    if v:
                        c[0] = c[1] = True
                        return
                    continue

    def do_define(self, t):
        line = self.read_line()
        if not line or line[0].kind != ID:
            self.error(t, 'macro names must be identifiers')
        nt = line[0]
        name = nt.text
        if len(line) > 1 and line[1].text == '(' and not line[1].space:
            params = []
            va = None
            i = 2
            while True:
                if i >= len(line):
                    self.error(nt, 'missing ")" in macro parameter list')
                p = line[i]
                if p.text == ')':
                    i += 1
                    break
                if p.text == '...':
                    va = '__VA_ARGS__'
                    params.append(va)
                    i += 1
                    if i >= len(line) or line[i].text != ')':
                        self.error(p, 'missing ")" in macro parameter list')
                    i += 1
                    break
                if p.kind != ID:
                    self.error(p, 'invalid macro parameter')
                params.append(p.text)
                i += 1
                if i < len(line) and line[i].text == '...':
                    va = p.text
                    i += 1
                if i < len(line) and line[i].text == ',':
                    i += 1
                    continue
                if i < len(line) and line[i].text == ')':
                    i += 1
                    break
                self.error(p, 'expected "," or ")" in macro parameter list')
            body = line[i:]
            m = Macro(name, True, params, va, self.clean_body(body))
        else:
            m = Macro(name, False, [], None, self.clean_body(line[1:]))
            if any(b.kind == PUNCT and b.text == '##' for b in m.body):
                m.va = '##'   # marker: object-like macro with token pasting
        old = self.macros.get(name)
        if old is not None and old.builtin is None and not old.same(m) and not self.opts.get('quiet_redef'):
            if not nt.file.startswith('<') and self.opts.get('warn_redef', True):
                import sys
                sys.stderr.write('%s:%d: warning: %s redefined\n' % (nt.file, nt.line, name))
        self.macros[name] = m

    def clean_body(self, body):
        res = []
        for i, b in enumerate(body):
            c = b.copy()
            c.bol = False
            c.hide = None
            res.append(c)
        if res:
            res[0].space = False
        return res

    def include_name(self, line, t):
        if not line:
            self.error(t, '#include expects "FILENAME" or <FILENAME>')
        f = line[0]
        if f.kind == STR and f.text.startswith('"'):
            return f.text[1:-1], False
        if f.kind == PUNCT and f.text == '<':
            parts = []
            for x in line[1:]:
                if x.kind == PUNCT and x.text == '>':
                    break
                if x.space and parts:
                    parts.append(' ')
                parts.append(x.text)
            else:
                self.error(t, 'missing terminating > character')
            return ''.join(parts), True
        # macro-expanded form
        ex = self.expand_arg(line)
        if not ex:
            self.error(t, '#include expects "FILENAME" or <FILENAME>')
        if ex[0].kind == STR:
            return ex[0].text[1:-1], False
        if ex[0].text == '<':
            parts = []
            for x in ex[1:]:
                if x.text == '>':
                    break
                parts.append(x.text)
            return ''.join(parts), True
        self.error(t, '#include expects "FILENAME" or <FILENAME>')

    def find_include(self, fname, angled, next_=False):
        """Return (path, dir_index) or None."""
        if os.path.isabs(fname):
            return (fname, -1) if os.path.isfile(fname) else None
        cur = self.frames[-1] if self.frames else None
        alldirs = self.quote_dirs + self.bracket_dirs
        if next_ and cur is not None and cur.dir_index < 0 and len(self.frames) <= 1 + (1 if self.frames[0].path.startswith('<') else 0):
            next_ = False   # #include_next in the primary source file acts like #include
        if next_ and cur is not None:
            start = cur.dir_index + 1
            if cur.dir_index < 0:
                # file was not found via search path: behave like GCC and search the
                # directories after the one the file lives in
                start = 0
                d = cur.dirname
                for i, dd in enumerate(alldirs):
                    if os.path.normpath(dd) == os.path.normpath(d):
                        start = i + 1
                        break
            key = (fname, start)
            r = self.include_cache.get(key)
            if r is not None:
                return r
            for i in range(start, len(alldirs)):
                p = os.path.join(alldirs[i], fname)
                if os.path.isfile(p):
                    r = (p, i)
                    break
            self.include_cache[key] = r
            return r
        if not angled and cur is not None:
            p = os.path.join(cur.dirname, fname) if cur.dirname else fname
            if os.path.isfile(p):
                return (p, -1)
        start = 0 if not angled else len(self.quote_dirs)
        key = (fname, start)
        if key in self.include_cache:
            return self.include_cache[key]
        r = None
        for i in range(start, len(alldirs)):
            p = os.path.join(alldirs[i], fname)
            if os.path.isfile(p):
                r = (p, i)
                break
        if r is None and '/' in fname:
            fw, rest = fname.split('/', 1)
            for d in self.framework_dirs:
                for sub in ('Headers', 'PrivateHeaders'):
                    p = os.path.join(d, fw + '.framework', sub, rest)
                    if os.path.isfile(p):
                        r = (p, len(alldirs))
                        break
                if r:
                    break
        self.include_cache[key] = r
        return r

    def do_include(self, t, kind):
        line = self.read_line()
        fname, angled = self.include_name(line, t)
        r = self.find_include(fname, angled, kind == 'include_next')
        if r is None:
            self.error(t, "'%s' file not found" % fname)
        path, idx = r
        path = os.path.normpath(path)
        if path in self.once:
            return
        if kind == 'import':
            self.once.add(path)
        g = self.guards.get(path)
        if g is not None and g in self.macros:
            return
        self.push_file(path, idx, t)

    def embed_params(self, toks, t):
        """Parse #embed parameters: returns dict name -> token list."""
        params = {}
        i = 0
        while i < len(toks):
            x = toks[i]
            if x.kind != ID:
                self.error(t, 'invalid #embed parameter')
            name = x.text
            if i + 1 < len(toks) and toks[i + 1].text == ':' and i + 2 < len(toks) and toks[i + 2].text == ':':
                name = toks[i + 3].text
                i += 3
            name = name.strip('_') if name.startswith('__') else name
            i += 1
            arg = []
            if i < len(toks) and toks[i].text == '(':
                depth = 0
                while i < len(toks):
                    y = toks[i]
                    if y.text == '(':
                        depth += 1
                        if depth == 1:
                            i += 1
                            continue
                    elif y.text == ')':
                        depth -= 1
                        if depth == 0:
                            i += 1
                            break
                    arg.append(y)
                    i += 1
            params[name] = arg
        return params

    def embed_data(self, fname, angled, params, t):
        r = self.find_include(fname, angled)
        if r is None:
            return None
        with open(r[0], 'rb') as f:
            data = f.read()
        if 'limit' in params:
            ex = self.expand_arg(params['limit'])
            ev = IfEval(ex, self, t)
            n, _ = ev.expr()
            data = data[:max(0, n)]
        if r[0] not in self.dep_set:
            self.dep_set.add(r[0])
            self.deps.append(r[0])
        return data

    def do_embed(self, t):
        line = self.read_line()
        fname, angled = self.include_name(line, t)
        # parameters follow the file name
        if line[0].kind == STR:
            rest = line[1:]
        else:
            j = 0
            while line[j].text != '>':
                j += 1
            rest = line[j + 1:]
        params = self.embed_params(rest, t)
        data = self.embed_data(fname, angled, params, t)
        if data is None:
            self.error(t, "'%s' file not found" % fname)
        out = []
        if data:
            out.extend(x.copy() for x in params.get('prefix', []))
            for k, b in enumerate(data):
                if k:
                    out.append(Tok(PUNCT, ',', False, False, t.file, t.line))
                out.append(Tok(NUM, str(b), k > 0, False, t.file, t.line))
            out.extend(x.copy() for x in params.get('suffix', []))
        else:
            out.extend(x.copy() for x in params.get('if_empty', []))
        for x in out:
            x.bol = False
        self.stack.extend(reversed(out))

    def do_pragma(self, t, line):
        if not line:
            return
        w = line[0].text
        if w == 'once':
            self.once.add(os.path.normpath(self.frames[-1].path))
            return
        if w in ('push_macro', 'pop_macro'):
            # #pragma push_macro("NAME")
            name = None
            for x in line:
                if x.kind == STR:
                    name = x.text[1:-1]
            if name:
                if w == 'push_macro':
                    self.pushed_macros.setdefault(name, []).append(self.macros.get(name))
                else:
                    lst = self.pushed_macros.get(name)
                    if lst:
                        m = lst.pop()
                        if m is None:
                            self.macros.pop(name, None)
                        else:
                            self.macros[name] = m
            return
        if w == 'GCC' and len(line) > 1:
            w2 = line[1].text
            if w2 in ('system_header', 'diagnostic', 'poison', 'dependency', 'visibility', 'push_options', 'pop_options', 'optimize', 'target'):
                if w2 != 'visibility':
                    return
            if w2 == 'warning':
                return
            if w2 == 'error':
                self.error(t, '#pragma GCC error')
        if w in ('clang', 'mark', 'ident', 'STDC', 'omp', 'unroll', 'nounroll', 'comment', 'message', 'region', 'endregion', 'warning'):
            return
        # pass to the parser (pack, weak, redefine_extname, visibility, ...)
        p = Tok(PRAGMA, '#pragma', True, True, t.file, t.line)
        p.val = [x.copy() for x in line]
        self.stack.append(p)

    # ------------------------------------------------------------------
    # #if expression evaluation
    def eval_if(self, line, t):
        stack = self.stack
        stack.append(Tok(ARGEND, '', False, False, '', 0))
        stack.extend(reversed(line))
        self.in_if = True
        toks = []
        try:
            while True:
                x = self.next()
                if x.kind == ARGEND:
                    break
                if x.kind == EOF:
                    self.error(t, 'internal: EOF in #if')
                toks.append(x)
        finally:
            self.in_if = False
        if not toks:
            self.error(t, '#if with no expression')
        ev = IfEval(toks, self, t)
        v, _ = ev.expr()
        if ev.i < len(toks):
            self.error(t, 'token "%s" is not valid in preprocessor expressions' % toks[ev.i].text)
        return v != 0

    # ------------------------------------------------------------------
    def tokens(self):
        """Return all fully preprocessed tokens (ending with EOF)."""
        out = []
        append = out.append
        nxt = self.next
        while True:
            t = nxt()
            append(t)
            if t.kind == EOF:
                return out


M64 = (1 << 64) - 1


def _to_signed(v):
    v &= M64
    return v - (1 << 64) if v >> 63 else v


def parse_char_value(text, tok=None):
    """Return integer value of a character constant"""
    from .cliterals import char_value
    return char_value(text)


class IfEval:
    """Evaluate #if expressions. Values are (int, unsigned_flag)."""

    def __init__(self, toks, pp, t):
        self.toks = toks
        self.i = 0
        self.pp = pp
        self.t = t

    def peek(self):
        if self.i < len(self.toks):
            return self.toks[self.i].text
        return None

    def err(self, msg):
        self.pp.error(self.t, msg)

    def primary(self, ev=True):
        if self.i >= len(self.toks):
            self.err('expected value in expression')
        t = self.toks[self.i]
        self.i += 1
        if t.kind == NUM:
            s = t.text.lower().replace("'", '')
            uns = False
            while s and s[-1] in 'ul':
                if s[-1] == 'u':
                    uns = True
                s = s[:-1]
            if s.endswith('wb'):
                s = s[:-2]
            try:
                if s.startswith('0x'):
                    v = int(s[2:], 16)
                elif s.startswith('0b'):
                    v = int(s[2:], 2)
                elif s.startswith('0') and len(s) > 1:
                    v = int(s, 8)
                else:
                    v = int(s)
            except ValueError:
                self.err('invalid integer constant "%s" in #if' % t.text)
            if v > 0x7fffffffffffffff:
                uns = True
            return v & M64 if uns else v, uns
        if t.kind == CHR:
            v = parse_char_value(t.text)
            return v, False
        if t.kind == ID:
            if t.text == 'true':
                return 1, False
            if t.text == '__has_include' or t.text == '__has_include_next':
                self.err('__has_include misuse')
            # function-like macro call of undefined macro?
            if self.peek() == '(' and False:
                pass
            return 0, False
        if t.kind == PUNCT:
            c = t.text
            if c == '(':
                v = self.expr(ev)
                if self.peek() != ')':
                    self.err('missing ")" in expression')
                self.i += 1
                return v
            if c in ('-', '+', '~', '!'):
                v, u = self.unary(ev)
                if c == '-':
                    return ((-v) & M64, True) if u else (_to_signed(-v), False)
                if c == '+':
                    return v, u
                if c == '~':
                    return ((~v) & M64, True) if u else (~v, False)
                return (0 if v else 1), False
        self.err('token "%s" is not valid in preprocessor expressions' % t.text)

    def unary(self, ev=True):
        return self.primary(ev)

    _prec = {'*': 10, '/': 10, '%': 10, '+': 9, '-': 9, '<<': 8, '>>': 8,
             '<': 7, '>': 7, '<=': 7, '>=': 7, '==': 6, '!=': 6, '&': 5, '^': 4, '|': 3,
             '&&': 2, '||': 1}

    def binary(self, minp, ev):
        lv, lu = self.unary(ev)
        while True:
            op = self.peek()
            p = self._prec.get(op)
            if p is None or p < minp:
                return lv, lu
            self.i += 1
            if op == '&&':
                rv, ru = self.binary(p + 1, ev and lv != 0)
                lv, lu = (1 if (lv and rv) else 0), False
                continue
            if op == '||':
                rv, ru = self.binary(p + 1, ev and lv == 0)
                lv, lu = (1 if (lv or rv) else 0), False
                continue
            rv, ru = self.binary(p + 1, ev)
            if op in ('<<', '>>'):
                u = lu
            else:
                u = lu or ru
            if u:
                a, b = lv & M64, rv & M64
            else:
                a, b = lv, rv
            if op == '*':
                r = a * b
            elif op == '/' or op == '%':
                if b == 0:
                    if ev:
                        self.err('division by zero in preprocessor expression')
                    r = 0
                elif op == '/':
                    r = abs(a) // abs(b)
                    if (a < 0) != (b < 0):
                        r = -r
                else:
                    r = abs(a) % abs(b)
                    if a < 0:
                        r = -r
            elif op == '+':
                r = a + b
            elif op == '-':
                r = a - b
            elif op == '<<':
                r = a << (b & 63) if b >= 0 else a >> (-b)
            elif op == '>>':
                r = a >> (b & 63) if b >= 0 else a << (-b)
            elif op == '<':
                r, u = int(a < b), False
            elif op == '>':
                r, u = int(a > b), False
            elif op == '<=':
                r, u = int(a <= b), False
            elif op == '>=':
                r, u = int(a >= b), False
            elif op == '==':
                r, u = int(a == b), False
            elif op == '!=':
                r, u = int(a != b), False
            elif op == '&':
                r = a & b
            elif op == '^':
                r = a ^ b
            elif op == '|':
                r = a | b
            if u:
                r &= M64
            else:
                r = _to_signed(r)
            lv, lu = r, u

    def expr(self, ev=True):
        v = self.cond(ev)
        while self.peek() == ',':
            self.i += 1
            v = self.cond(ev)
        return v

    def cond(self, ev=True):
        c = self.binary(1, ev)
        if self.peek() == '?':
            self.i += 1
            a = self.expr(ev and c[0] != 0)
            if self.peek() != ':':
                self.err("expected ':' in conditional expression")
            self.i += 1
            b = self.cond(ev and c[0] == 0)
            u = a[1] or b[1]
            r = a[0] if c[0] else b[0]
            return (r & M64 if u else r), u
        return c


_wordch = set('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$.')


def _need_space(prev, t):
    """Would writing prev and t adjacently change the tokenization?"""
    a = prev.text
    b = t.text
    if not a or not b:
        return False
    ca = a[-1]
    cb = b[0]
    pk = prev.kind
    if pk == NUM:
        if cb in _wordch or (cb in '+-' and ca in 'eEpP'):
            return True
        return False
    if pk == ID:
        if cb in _wordch and cb != '.':
            return True
        if t.kind in (STR, CHR) and a in ('L', 'u', 'U', 'u8'):
            return True
        return False
    if pk == PUNCT:
        if t.kind == NUM:
            return ca == '.' or (a in ('+', '-') and False)
        if t.kind in (PUNCT, OTHER):
            from .lexer import lex
            r = lex(a + b, '')
            return len(r) != 2 or r[0].text != a
    return False


def format_tokens(toks, out, line_markers=True):
    """Write preprocessed tokens as text (for -E)."""
    write = out.write
    cur_file = None
    cur_line = 0
    first = True
    prev = None
    for t in toks:
        if t.kind == EOF:
            break
        if t.kind == PRAGMA:
            write('\n#pragma ' + ' '.join(x.text for x in t.val) + '\n')
            cur_line += 1
            prev = None
            continue
        if not line_markers:
            if t.file != cur_file or t.line != cur_line:
                if not first:
                    write('\n')
                cur_file = t.file
                cur_line = t.line
                write(t.text)
                first = False
                prev = t
                continue
        elif t.file != cur_file or t.line < cur_line or t.line > cur_line + 8:
            if not first:
                write('\n')
            write('# %d "%s"\n' % (t.line, t.file))
            cur_file = t.file
            cur_line = t.line
            if t.space:
                write(' ')
            write(t.text)
            first = False
            prev = t
            continue
        elif t.line > cur_line:
            write('\n' * (t.line - cur_line))
            cur_line = t.line
            if t.space:
                write(' ')
            write(t.text)
            prev = t
            continue
        if t.space or (prev is not None and _need_space(prev, t)):
            write(' ')
        write(t.text)
        prev = t
        first = False
    write('\n')

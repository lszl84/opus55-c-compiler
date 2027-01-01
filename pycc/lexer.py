"""Preprocessing-token lexer."""
import re

# token kinds
ID, NUM, STR, CHR, PUNCT, OTHER, EOF, FILE_END, PLACEMARKER, PRAGMA, ARGEND = range(11)


class CompileError(Exception):
    pass


class Tok:
    __slots__ = ('kind', 'text', 'space', 'bol', 'hide', 'file', 'line', 'val')

    def __init__(self, kind, text, space, bol, file, line, hide=None):
        self.kind = kind
        self.text = text
        self.space = space
        self.bol = bol
        self.file = file
        self.line = line
        self.hide = hide
        self.val = None

    def copy(self):
        t = Tok(self.kind, self.text, self.space, self.bol, self.file, self.line, self.hide)
        t.val = self.val
        return t

    def __repr__(self):
        return 'Tok(%r,%s:%d)' % (self.text, self.file, self.line)


_PUNCTS = ['%:%:', '...', '<<=', '>>=', '->', '++', '--', '<<', '>>', '<=', '>=', '==', '!=',
           '&&', '||', '*=', '/=', '%=', '+=', '-=', '&=', '^=', '|=', '##', '<:', ':>', '<%', '%>', '%:']
_DIGRAPH = {'<:': '[', ':>': ']', '<%': '{', '%>': '}', '%:': '#', '%:%:': '##'}

_tok_re = re.compile(
    r'([ \t\f\v\r]+|/\*.*?\*/|//[^\n]*)'            # 1 whitespace / comment
    r'|(\n)'                                          # 2 newline
    r'|((?:u8|u|U|L)?"(?:[^"\\\n]|\\.)*")'            # 3 string
    r"|((?:u8|u|U|L)?'(?:[^'\\\n]|\\.)*')"            # 4 char
    r'|([A-Za-z_$\x80-\U0010ffff][\w$\x80-\U0010ffff]*)'  # 5 identifier
    r"|(\.?[0-9](?:[eEpP][+-]|[\w.]|'(?=\w))*)"       # 6 pp-number
    r'|(' + '|'.join(re.escape(p) for p in _PUNCTS) + r'|[\[\](){}.&*+\-~!/%<>^|?:;=,#])'  # 7 punct
    r'|(.)',                                          # 8 other
    re.S)

_splice_re = re.compile(r'\\[ \t]*\r?\n')


def lex(src, filename, line_base=1):
    """Lex a whole source text into a list of pp tokens (without EOF)."""
    if '\r' in src:
        src = src.replace('\r\n', '\n')
    splices = None
    if '\\' in src:
        # remember positions of line splices so that line numbers stay right
        parts = []
        splices = []
        pos = 0
        outlen = 0
        for m in _splice_re.finditer(src):
            seg = src[pos:m.start()]
            parts.append(seg)
            outlen += len(seg)
            splices.append(outlen)
            pos = m.end()
        if splices:
            parts.append(src[pos:])
            src = ''.join(parts)
        else:
            splices = None
    toks = []
    append = toks.append
    line = line_base
    fname = filename
    bol = True
    space = False
    pos = 0
    n = len(src)
    match = _tok_re.match
    splice_idx = 0
    nspl = len(splices) if splices else 0
    # for #line handling at lex time
    line_start_tok = 0
    while pos < n:
        m = match(src, pos)
        g = m.lastindex
        text = m.group(g)
        if splices is not None:
            end = m.end()
            while splice_idx < nspl and splices[splice_idx] < end:
                # a splice inside or right at this token; count as a newline later
                splice_idx += 1
                line += 1
        pos = m.end()
        if g == 1:
            if text[0] == '/' and text[1] == '*':
                c = text.count('\n')
                if c:
                    line += c
            space = True
            continue
        if g == 2:
            # check for #line directive in the just-finished line
            if len(toks) - line_start_tok >= 2:
                t0 = toks[line_start_tok]
                if t0.text == '#' and t0.bol and t0.kind == PUNCT:
                    t1 = toks[line_start_tok + 1]
                    idx = None
                    if t1.kind == NUM and t1.text.isdigit():
                        idx = line_start_tok + 1
                    elif t1.kind == ID and t1.text == 'line' and len(toks) - line_start_tok >= 3 and toks[line_start_tok + 2].kind == NUM and toks[line_start_tok + 2].text.isdigit():
                        idx = line_start_tok + 2
                    if idx is not None:
                        newline = int(toks[idx].text)
                        if idx + 1 < len(toks) and toks[idx + 1].kind == STR:
                            s = toks[idx + 1].text
                            fname = s[1:-1].replace('\\\\', '\\')
                        line = newline - 1
            line += 1
            bol = True
            space = False
            line_start_tok = len(toks)
            continue
        if g == 5:
            kind = ID
        elif g == 6:
            kind = NUM
        elif g == 7:
            kind = PUNCT
            if text in _DIGRAPH:
                text = _DIGRAPH[text]
        elif g == 3:
            kind = STR
        elif g == 4:
            kind = CHR
        else:
            if text == '\\':
                # stray backslash (e.g. backslash-space-newline handled above) -> whitespace
                space = True
                continue
            kind = OTHER
        append(Tok(kind, text, space, bol, fname, line))
        bol = False
        space = False
    return toks


def lex_one(text):
    toks = lex(text, '<paste>')
    return toks

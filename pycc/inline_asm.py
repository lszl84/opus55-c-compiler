"""Inline assembly support (subset)."""
from .lexer import CompileError


def gen_inline_asm(cg, n):
    tmpl, outputs, inputs, clobbers, labels, volatile = n.val
    t = tmpl.strip()
    if not t and not outputs and not inputs:
        return
    raise CompileError('%s:%d: error: inline assembly not supported yet: %r' % (n.tok.file, n.tok.line, tmpl))

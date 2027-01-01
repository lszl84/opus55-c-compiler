"""Decoding of C character and string literals."""
from .lexer import CompileError

_simple = {'n': 10, 't': 9, 'r': 13, 'a': 7, 'b': 8, 'f': 12, 'v': 11, 'e': 27, 'E': 27,
           '\\': 92, "'": 39, '"': 34, '?': 63}


def decode_escapes(body, wide):
    """Decode the body of a literal (between quotes). Returns list of code units/points.
    For narrow literals, source chars are latin-1 code points == bytes.
    For wide literals, source UTF-8 sequences are decoded to code points."""
    out = []
    i = 0
    n = len(body)
    if wide:
        # re-decode raw source bytes as UTF-8 to get code points
        try:
            body = body.encode('latin-1').decode('utf-8')
        except (UnicodeDecodeError, UnicodeEncodeError):
            pass
        n = len(body)
    while i < n:
        c = body[i]
        if c != '\\':
            out.append(ord(c))
            i += 1
            continue
        i += 1
        if i >= n:
            break
        c = body[i]
        if c in _simple:
            out.append(_simple[c])
            i += 1
        elif c == 'x':
            j = i + 1
            while j < n and body[j] in '0123456789abcdefABCDEF':
                j += 1
            v = int(body[i + 1:j] or '0', 16)
            out.append(v)
            i = j
        elif c in '01234567':
            j = i
            while j < n and j < i + 3 and body[j] in '01234567':
                j += 1
            out.append(int(body[i:j], 8))
            i = j
        elif c == 'u' or c == 'U':
            ln = 4 if c == 'u' else 8
            v = int(body[i + 1:i + 1 + ln], 16)
            i += 1 + ln
            if wide:
                out.append(v)
            else:
                out.extend(chr(v).encode('utf-8'))
        else:
            out.append(ord(c))
            i += 1
    return out


def char_value(text):
    """Value of a character constant token text (int)."""
    prefix = ''
    i = 0
    while text[i] != "'":
        prefix += text[i]
        i += 1
    body = text[i + 1:-1]
    vals = decode_escapes(body, prefix != '' and prefix != 'u8')
    if not vals:
        raise CompileError('empty character constant')
    if prefix == '':
        if len(vals) == 1:
            v = vals[0] & 0xff
            return v - 256 if v >= 128 else v   # char is signed
        # multi-char constant: big-endian packing like gcc
        v = 0
        for x in vals:
            v = ((v << 8) | (x & 0xff)) & 0xffffffff
        return v - (1 << 32) if v >= (1 << 31) else v
    if prefix == 'u8':
        return vals[0] & 0xff
    if prefix == 'u':
        return vals[0] & 0xffff
    if prefix == 'L':
        v = vals[0] & 0xffffffff
        return v - (1 << 32) if v >= (1 << 31) else v
    return vals[0] & 0xffffffff


def string_prefix(text):
    i = text.index('"')
    return text[:i], text[i + 1:-1]

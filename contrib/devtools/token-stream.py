#!/usr/bin/env python3
"""Refactor step 4's proof: the C++ token stream of every file, with comments and whitespace left out, is the same in two
git revisions.

  token-stream.py compare OLD NEW [PATHSPEC...]   every C/C++ file under PATHSPEC (default src) in either revision;
                                                    exit 0 if the file lists and every stream are equal, 1 if not
  token-stream.py dump FILE                         one token per line (to look at a difference)
  token-stream.py selftest                          the tool against known pairs: must see what matters, nothing else

A token is an identifier, a pp-number, a string or char literal (raw strings included, prefix kept), or a punctuator
by maximal munch. Phases 1 and 2 come first, as the compiler does them: trigraphs are replaced (the build is
-std=c++11, so GCC converts them; ??/ is a backslash), then line splices (backslash-newline) are joined, so a // comment
gaining a trailing backslash swallows the next line (security's Q4 condition 1). Each preprocessor directive
ends with a <EOL> token, so a change to a directive's extent (what a #define covers) is a difference. Comments are
dropped; a comment between two tokens counts as whitespace, as in the compiler (a /**/ inside a directive is still one
logical line).

compare also refuses (reports as a problem) any line new in NEW that ends in a backslash inside a comment or holds a
trigraph anywhere: step 4 changes comments only, and those are the two ways a comment edit reaches code.
"""
import re
import subprocess
import sys

PUNCT = sorted("""%:%: ... <<= >>= ->* <=> :: -> ++ -- << >> <= >= == != && || += -= *= /= %= &= |= ^= .* ## <: :> <% %> %:
{ } [ ] ( ) ; : ? . + - * / % ^ & | ~ ! = < > , #""".split(), key=len, reverse=True)
RE_IDENT = re.compile(r'[A-Za-z_][A-Za-z_0-9]*')
RE_PPNUM = re.compile(r"\.?[0-9](?:[eEpP][+-]|'[0-9A-Za-z_]|[0-9A-Za-z_.])*")
RE_PREFIX = re.compile(r'(?:u8|u|U|L)?R?(?=["])|(?:u8|u|U|L)(?=[\'])')
EXTS = ('.cpp', '.h', '.c', '.cc', '.hpp', '.ipp')
TRIGRAPHS = {'=': '#', '/': '\\', "'": '^', '(': '[', ')': ']', '!': '|', '<': '{', '>': '}', '-': '~'}
RE_TRIGRAPH = re.compile(r"\?\?([=/'()!<>-])")


class LexError(Exception):
    pass


def tokens(text):
    """The file's tokens, a list of str."""
    text = text.replace('\r\n', '\n')
    text = RE_TRIGRAPH.sub(lambda m: TRIGRAPHS[m.group(1)], text)   # trigraphs (phase 1)
    text = text.replace('\\\n', '')   # line splices (phase 2)
    out = []
    i, n = 0, len(text)
    at_line_start = True   # only whitespace/comments since the last newline
    in_directive = False
    while i < n:
        c = text[i]
        if c == '\n':
            if in_directive:
                out.append('<EOL>')
                in_directive = False
            at_line_start = True
            i += 1
            continue
        if c in ' \t\f\v':
            i += 1
            continue
        if text.startswith('//', i):
            j = text.find('\n', i)
            i = n if j < 0 else j
            continue
        if text.startswith('/*', i):
            j = text.find('*/', i + 2)
            if j < 0:
                raise LexError('unterminated comment at offset %d' % i)
            i = j + 2   # a comment is whitespace (a newline inside it does not end a directive)
            continue
        m = RE_PREFIX.match(text, i)
        if m and m.end() < n and text[m.end()] in '"\'':
            prefix = m.group(0)
            j = m.end()
            if prefix.endswith('R') and text[j] == '"':
                k = text.find('(', j)
                delim = text[j + 1:k]
                end = text.find(')' + delim + '"', k)
                if k < 0 or end < 0 or len(delim) > 16:
                    raise LexError('bad raw string at offset %d' % i)
                out.append(text[i:end + len(delim) + 2])
                i = end + len(delim) + 2
            else:
                i = lit_end(text, i, j)
                out.append(text[m.start():i])
            at_line_start = False
            continue
        if c in '"\'':
            j = lit_end(text, i, i)
            out.append(text[i:j])
            i = j
            at_line_start = False
            continue
        m = RE_PPNUM.match(text, i)
        if m:
            out.append(m.group(0))
            i = m.end()
            at_line_start = False
            continue
        m = RE_IDENT.match(text, i)
        if m:
            out.append(m.group(0))
            i = m.end()
            at_line_start = False
            continue
        for p in PUNCT:
            if text.startswith(p, i):
                if at_line_start and p in ('#', '%:'):
                    in_directive = True
                out.append(p)
                i += len(p)
                break
        else:
            out.append(c)   # stray character (e.g. '@' or '$'): kept as a token
            i += 1
        at_line_start = False
    if in_directive:
        out.append('<EOL>')
    return out


def lit_end(text, start, j):
    """End offset of the string or char literal whose quote is at j."""
    q = text[j]
    k = j + 1
    while k < len(text):
        ch = text[k]
        if ch == '\\':
            k += 2
            continue
        if ch == q:
            return k + 1
        if ch == '\n':
            raise LexError('newline in literal at offset %d' % start)
        k += 1
    raise LexError('unterminated literal at offset %d' % start)


def git(*args):
    return subprocess.run(('git',) + args, check=True, stdout=subprocess.PIPE).stdout


def files_at(rev, pathspec):
    names = git('ls-tree', '-r', '--name-only', rev, '--', *pathspec).decode().split('\n')
    return {f for f in names if f.endswith(EXTS)}


def compare(old, new, pathspec):
    fo, fn = files_at(old, pathspec), files_at(new, pathspec)
    bad = 0
    for f in sorted(fo - fn):
        print('ONLY IN %s: %s' % (old, f))
        bad += 1
    for f in sorted(fn - fo):
        print('ONLY IN %s: %s' % (new, f))
        bad += 1
    same = 0
    for f in sorted(fo & fn):
        a = git('show', '%s:%s' % (old, f)).decode('utf-8', 'surrogateescape')
        b = git('show', '%s:%s' % (new, f)).decode('utf-8', 'surrogateescape')
        if a == b:
            same += 1
            continue
        lines_old = set(a.split('\n'))
        for nLine, line in enumerate(b.split('\n'), 1):
            if line in lines_old:
                continue
            if RE_TRIGRAPH.search(line) or (line.rstrip().endswith('\\') and re.search(r'//|/\*|^\s*\*', line)):
                print('REFUSED: %s:%d: a new line ending in a backslash in a comment, or holding a trigraph: %s'
                      % (f, nLine, line.strip()[:100]))
                bad += 1
        ta, tb = tokens(a), tokens(b)
        if ta == tb:
            same += 1
            continue
        k = next((x for x in range(min(len(ta), len(tb))) if ta[x] != tb[x]), min(len(ta), len(tb)))
        print('DIFFERS: %s at token %d: %r vs %r (context %s)' % (f, k, ta[k:k + 1], tb[k:k + 1],
                                                                 ' '.join(ta[max(0, k - 8):k])))
        bad += 1
    print('%d files compared, %d with equal token streams, %d problems' % (len(fo & fn), same, bad))
    return 1 if bad else 0


def selftest():
    base = '''#include <a.h>   // x
#define F(x) ((x) + 1) /* y */
static const char* s = "S1X-1: kept"; // S1X-1 gone
int f(int a) { return a+ +a; } /* multi
line */ int g;
auto r = R"d(raw // not a comment)d";
int n = 1'000;
'''
    same = [
        base.replace('// x', '').replace('// S1X-1 gone', '// the rule'),
        base.replace('/* multi\nline */', '/* one */'),
        base.replace('return a+ +a;', 'return a +  + a;'),
        base.replace('/* y */', '/* y\n z */'),   # a comment's newline doesn't end the directive
    ]
    differ = [
        base.replace('"S1X-1: kept"', '"kept"'),                       # a string literal
        base.replace('#define F(x) ((x) + 1)', '#define F(x) ((x)\n + 1)'),   # a directive's extent
        base.replace('return a+ +a;', 'return a++a;'),                 # maximal munch
        base.replace('raw // not a comment', 'raw'),                    # inside a raw string
        base.replace("1'000", '1000'),                                  # a digit separator
        base.replace('int g;', 'int h;'),
        base.replace('// x', '// x\n#define G'),                        # a new directive
        base.replace('// S1X-1 gone\nint f', '// the rule \\\nint f'),     # a comment gaining a trailing backslash
        base.replace('// S1X-1 gone\nint f', '// the rule ??/\nint f'),    # ... or a trailing ??/ (security, Q4)
    ]
    t0 = tokens(base)
    ok = True
    for k, s in enumerate(same):
        if tokens(s) != t0:
            print('SELFTEST FAIL: same[%d] reported different' % k)
            ok = False
    for k, s in enumerate(differ):
        if tokens(s) == t0:
            print('SELFTEST FAIL: differ[%d] reported equal' % k)
            ok = False
    print('selftest %s (%d same, %d differ)' % ('ok' if ok else 'FAILED', len(same), len(differ)))
    return 0 if ok else 1


if __name__ == '__main__':
    a = sys.argv[1:]
    if a[:1] == ['selftest']:
        sys.exit(selftest())
    if a[:1] == ['dump'] and len(a) == 2:
        print('\n'.join(tokens(open(a[1], encoding='utf-8', errors='surrogateescape').read())))
        sys.exit(0)
    if a[:1] == ['compare'] and len(a) >= 3:
        sys.exit(compare(a[1], a[2], a[3:] or ['src']))
    print(__doc__)
    sys.exit(2)

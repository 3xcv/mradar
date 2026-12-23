"""VQL, the Mradar query language: a filter, then optional pipeline stages. Compiles to parameterised SQL.

    source = "sysmon" and event_id = 10 and target endswith "\\lsass.exe" and access in ("0x1010", "0x1fffff")
    action = "logon_failure" | count by src_ip, user
    command_line contains ("-enc", "-encodedcommand") and not parent_process endswith "\\explorer.exe" | top 10 host
    mimikatz                                    (bare words search the text fields)
    raw.ServiceFileName contains "%COMSPEC%"     (any original field, by name)

String comparisons ignore case. Operators: = != > >= < <= contains startswith endswith matches (regex) in exists.
A list after contains/startswith/endswith matches any of its values. Stages: count [by f, ...], top N f,
fields f, ..., sort f [asc|desc], head N.
"""
import re

from .normalize import FIELDS

COLUMNS = ("id",) + FIELDS + ("raw_sha256", "batch_id")
TEXT_SEARCH = ("message", "command_line", "target", "details", "process", "parent_process")
OPS = ("=", "!=", ">=", "<=", ">", "<")
WORD_OPS = ("contains", "startswith", "endswith", "matches", "in", "exists")
TOKEN = re.compile(r"""\s*(?:("(?:[^"]|"")*")|('(?:[^']|'')*')|(!=|>=|<=|=|>|<|\(|\)|,|\|)|([^\s=!<>(),|"']+))""")


class QueryError(ValueError):
    pass


def tokens(text):
    out, pos = [], 0
    text = text.strip()
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise QueryError(f"cannot read the query at: {text[pos:pos + 20]}")
        dq, sq, sym, word = m.groups()
        if dq is not None:
            out.append(("str", dq[1:-1].replace('""', '"')))
        elif sq is not None:
            out.append(("str", sq[1:-1].replace("''", "'")))
        elif sym is not None:
            out.append(("sym", sym))
        else:
            out.append(("word", word))
        pos = m.end()
    return out


def field_sql(name):
    if name in COLUMNS:
        return name
    m = re.fullmatch(r"raw\.([A-Za-z0-9_@]+)", name)
    if m:
        return f"json_extract(raw, '$.\"{m.group(1)}\"')"
    raise QueryError(f"unknown field '{name}'. Fields: {', '.join(COLUMNS)} or raw.<OriginalField>")


def like_escape(value):
    return str(value).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class Parser:
    def __init__(self, toks):
        self.t, self.i, self.params = toks, 0, []

    def peek(self, kind=None, value=None):
        if self.i >= len(self.t):
            return None
        k, v = self.t[self.i]
        if kind and k != kind or value is not None and (v.lower() if k == "word" else v) != value:
            return None
        return self.t[self.i]

    def take(self, kind=None, value=None, what="more input"):
        tok = self.peek(kind, value)
        if tok is None:
            got = self.t[self.i][1] if self.i < len(self.t) else "the end"
            raise QueryError(f"expected {what}, got {got!r}")
        self.i += 1
        return tok

    def expr(self):
        left = self.term()
        while self.peek("word", "or"):
            self.i += 1
            left = f"({left} OR {self.term()})"
        return left

    def term(self):
        left = self.factor()
        while True:
            if self.peek("word", "and"):
                self.i += 1
            elif self.peek() and not self.peek("sym", ")") and not self.peek("sym", "|") and not self.peek("word", "or"):
                pass                                  # implicit AND between terms, like a search box
            else:
                return left
            left = f"({left} AND {self.factor()})"

    def factor(self):
        if self.peek("word", "not"):
            self.i += 1
            return f"(NOT {self.factor()})"
        if self.peek("sym", "("):
            self.i += 1
            inner = self.expr()
            self.take("sym", ")", "')'")
            return inner
        return self.predicate()

    def value(self):
        k, v = self.take(what="a value")
        if k == "sym":
            raise QueryError(f"expected a value, got {v!r}")
        if k == "word" and re.fullmatch(r"-?\d+", v):
            return int(v)
        return v

    def values(self):
        if not self.peek("sym", "("):
            return [self.value()]
        self.i += 1
        vals = [self.value()]
        while self.peek("sym", ","):
            self.i += 1
            vals.append(self.value())
        self.take("sym", ")", "')' to close the list")
        return vals

    def predicate(self):
        k, v = self.take(what="a field or search word")
        nxt = self.peek()
        is_op = nxt and (nxt[0] == "sym" and nxt[1] in OPS or nxt[0] == "word" and nxt[1].lower() in WORD_OPS)
        if k == "str" or not is_op:
            if k == "sym":
                raise QueryError(f"unexpected {v!r}")
            self.params.extend(f"%{like_escape(v)}%" for _ in TEXT_SEARCH)
            return "(" + " OR ".join(f"COALESCE({c} LIKE ? ESCAPE '\\', 0)" for c in TEXT_SEARCH) + ")"
        col = field_sql(v)
        op = self.take()[1].lower()
        if op == "exists":
            return f"({col} IS NOT NULL AND {col} != '')"
        if op == "in":
            vals = self.values()
            self.params.extend(vals)
            return f"COALESCE({col} COLLATE NOCASE IN ({', '.join('?' * len(vals))}), 0)"
        if op in ("contains", "startswith", "endswith"):
            vals = self.values()
            pat = {"contains": "%{}%", "startswith": "{}%", "endswith": "%{}"}[op]
            self.params.extend(pat.format(like_escape(x)) for x in vals)
            return "(" + " OR ".join(f"COALESCE({col} LIKE ? ESCAPE '\\', 0)" for _ in vals) + ")"
        if op == "matches":
            pattern = self.value()
            try:
                re.compile(str(pattern))
            except re.error as e:
                raise QueryError(f"bad regular expression: {e}")
            self.params.append(str(pattern))
            return f"COALESCE({col} REGEXP ?, 0)"
        val = self.value()
        self.params.append(val)
        if op == "!=":
            return f"(NOT COALESCE({col} = ? COLLATE NOCASE, 0))"
        return f"COALESCE({col} {op} ?{' COLLATE NOCASE' if isinstance(val, str) else ''}, 0)"


def parse_stage(toks):
    if not toks:
        raise QueryError("empty pipeline stage after '|'")
    name = toks[0][1].lower()
    words = [v for k, v in toks[1:] if not (k == "sym" and v == ",")]
    if name == "count":
        if words and words[0].lower() == "by":
            if len(words) < 2:
                raise QueryError("count by needs at least one field")
            [field_sql(f) for f in words[1:]]
            return ("count", words[1:])
        return ("count", [])
    if name == "top":
        if len(words) != 2 or not words[0].isdigit():
            raise QueryError("use: top N field")
        field_sql(words[1])
        return ("top", int(words[0]), words[1])
    if name == "fields":
        [field_sql(f) for f in words]
        return ("fields", words)
    if name == "sort":
        if not words:
            raise QueryError("use: sort field [asc|desc]")
        field_sql(words[0])
        return ("sort", words[0], (words[1].lower() if len(words) > 1 else "asc") == "desc")
    if name == "head":
        if len(words) != 1 or not words[0].isdigit():
            raise QueryError("use: head N")
        return ("head", int(words[0]))
    raise QueryError(f"unknown stage '{name}'. Stages: count, top, fields, sort, head")


def compile_filter(text):
    """VQL filter (no pipeline) -> (SQL condition, params). Empty filter matches everything."""
    toks = tokens(text)
    if not toks:
        return "1", []
    p = Parser(toks)
    sql = p.expr()
    if p.i != len(toks):
        raise QueryError(f"unexpected {toks[p.i][1]!r}")
    return sql, p.params


def compile(text):
    toks = tokens(text)
    if ("sym", "|") in toks:
        cut = toks.index(("sym", "|"))
        head, tail = toks[:cut], toks[cut + 1:]
    else:
        head, tail = toks, []
    stages, cur = [], []
    for t in (tail + [("sym", "|")] if ("sym", "|") in toks else []):
        if t == ("sym", "|"):
            stages.append(parse_stage(cur))
            cur = []
        else:
            cur.append(t)
    if head:
        p = Parser(head)
        where = p.expr()
        if p.i != len(head):
            raise QueryError(f"unexpected {head[p.i][1]!r}")
        params = p.params
    else:
        where, params = "1", []
    return where, params, stages


def search(conn, text, start=None, end=None, limit=200):
    """Run a query. Returns {"kind": "events"|"stats", "columns", "rows", "total"}."""
    where, params, stages = compile(text)
    if start is not None:
        where, params = f"({where}) AND ts >= ?", params + [start]
    if end is not None:
        where, params = f"({where}) AND ts < ?", params + [end]
    fields, order, head = None, "ts DESC, id DESC", limit
    for st in stages:
        if st[0] in ("count", "top"):
            by = st[1] if st[0] == "count" else [st[2]]
            if not by:
                n = conn.execute(f"SELECT COUNT(*) FROM events WHERE {where}", params).fetchone()[0]
                return {"kind": "stats", "columns": ["count"], "rows": [[n]], "total": 1}
            cols = ", ".join(field_sql(f) for f in by)
            lim = st[1] if st[0] == "top" else min(head, 1000)
            rows = conn.execute(f"SELECT {cols}, COUNT(*) AS n FROM events WHERE {where} GROUP BY {cols} "
                                f"ORDER BY n DESC LIMIT ?", params + [lim]).fetchall()
            return {"kind": "stats", "columns": list(by) + ["count"], "rows": [list(r) for r in rows], "total": len(rows)}
        if st[0] == "fields":
            fields = st[1]
        elif st[0] == "sort":
            order = f"{field_sql(st[1])} {'DESC' if st[2] else 'ASC'}, id"
        elif st[0] == "head":
            head = min(st[1], limit)
    total = conn.execute(f"SELECT COUNT(*) FROM events WHERE {where}", params).fetchone()[0]
    rows = conn.execute(f"SELECT * FROM events WHERE {where} ORDER BY {order} LIMIT ?", params + [head]).fetchall()
    return {"kind": "events", "columns": fields, "rows": rows, "total": total}

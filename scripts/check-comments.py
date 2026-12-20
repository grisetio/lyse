#!/usr/bin/env python3
import argparse
from concurrent.futures import ThreadPoolExecutor
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tokenize


FIXTURE_DIRS = (
    "tests/eval/suites/",
    "tests/corpus/src/",
    "tests/eval/src/",
    "tests/eval/fast_canary/src/",
    "tests/eval/hard_dev/src/",
    "tests/eval/hard_tier3_mirror/src/",
    "scripts/zword-bench/data/",
)
JUMP_TABLES = Path("guest/crates/lyse-disasm/src/tests/jump_tables")
MESSAGE = "comment banned; encode invariants in code, names, types, lints, tests, or commit messages"


def is_fixture(path):
    if path.as_posix().startswith(FIXTURE_DIRS) or path.as_posix() == "tests/corpus/manifest.toml":
        return True
    return path.parent == JUMP_TABLES and (path.name == "fixtures.rs" or path.suffix in (".c", ".s"))


def line_end(source, start):
    end = source.find("\n", start)
    return len(source) if end < 0 else end


def after(source, token, start):
    end = source.find(token, start)
    if end == -1:
        raise ValueError(f"line {source.count(chr(10), 0, start) + 1}: missing {token!r}")
    return end + len(token)


def quoted_end(source, start, quote, escapes=True):
    pos = start + len(quote)
    while True:
        end = after(source, quote, pos)
        if not escapes:
            return end
        back = end - len(quote)
        while back > pos and source[back - 1] == "\\":
            back -= 1
        if (end - len(quote) - back) % 2 == 0:
            return end
        pos = end - len(quote) + 1


def line_numbers(source, offsets):
    line = 1
    prev = 0
    for pos in offsets:
        line += source.count("\n", prev, pos)
        yield line
        prev = pos


RUST_TOKEN = re.compile(r"""//|/\*|r(#*)"|"|'(?:[^'\\\n]|\\(?:x\w\w|u\{\w+\}|.))'""")
C_TOKEN = re.compile(r"""//|/\*|["']""")
BLOCK_DELIMITER = re.compile(r"/\*|\*/")


def block_end(source, start, nested):
    if not nested:
        return after(source, "*/", start + 2)
    depth = 1
    for match in BLOCK_DELIMITER.finditer(source, start + 2):
        depth += 1 if match[0] == "/*" else -1
        if depth == 0:
            return match.end()
    raise ValueError(f"line {source.count(chr(10), 0, start) + 1}: unclosed block comment")


def slash_comments(source, *, rust=False, java=False):
    if "//" not in source and "/*" not in source:
        return
    tokens = RUST_TOKEN if rust else C_TOKEN
    pos = 0
    while match := tokens.search(source, pos):
        token = match[0]
        start, pos = match.span()
        if token == "//":
            yield start
            pos = line_end(source, pos)
            while not (rust or java) and source[pos - 1] == "\\" and pos < len(source):
                pos = line_end(source, pos + 1)
        elif token == "/*":
            yield start
            pos = block_end(source, start, rust)
        elif java and source.startswith('"""', start):
            pos = quoted_end(source, start, '"""')
        elif token in ('"', "'"):
            pos = quoted_end(source, start, token)
        elif rust and match[1] is not None:
            pos = after(source, '"' + match[1], pos)


def python_comments(source):
    for tok in tokenize.generate_tokens(io.StringIO(source).readline):
        if tok.type == tokenize.COMMENT and not (tok.start == (1, 0) and tok.string.startswith("#!")):
            yield tok.start[0]


def bash_comments(source, *, allow_shebang=True):
    result = subprocess.run(
        ["shfmt", "-ln", "bash", "--to-json"], input=source, text=True, capture_output=True
    )
    if result.returncode:
        raise ValueError(f"shfmt: {result.stderr.strip() or 'failed to parse Bash'}")
    lines = []

    def collect(node):
        if "Hash" in node:
            if not allow_shebang or node["Hash"]["Offset"] != 0 or not source.startswith("#!"):
                lines.append(node["Hash"]["Line"])
        return node

    json.loads(result.stdout, object_hook=collect)
    return sorted(lines)


def nix_comments(source):
    stack = []
    pos = 0
    while pos < len(source):
        mode = stack[-1] if stack else None
        if mode in ('"', "''"):
            if mode == "''" and source.startswith(("''$", "'''", "''\\"), pos):
                pos += 4 if source[pos + 2] == "\\" else 3
            elif source.startswith(mode, pos):
                stack.pop()
                pos += len(mode)
            elif source.startswith("${", pos):
                stack.append("}")
                pos += 2
            elif source.startswith("$$", pos) or (mode == '"' and source[pos] == "\\"):
                pos += 2
            else:
                pos += 1
        elif source[pos] == "#":
            yield pos
            pos = line_end(source, pos)
        elif source.startswith("/*", pos):
            yield pos
            pos = block_end(source, pos, False)
        elif source.startswith("''", pos):
            stack.append("''")
            pos += 2
        elif source[pos] == '"':
            stack.append('"')
            pos += 1
        elif source[pos].isalpha() or source[pos] == "_":
            pos += 1
            while pos < len(source) and (source[pos].isalnum() or source[pos] in "_-'"):
                pos += 1
        else:
            if source[pos] == "{":
                stack.append("}")
            elif source[pos] == "}" and mode == "}":
                stack.pop()
            pos += 1
    if stack:
        raise ValueError(f"unclosed Nix expression, expected {stack[-1]!r}")


def string_comments(source, *, toml=False):
    marker = "#" if toml else ";"
    pos = 0
    while pos < len(source):
        char = source[pos]
        if char == marker:
            yield pos
            pos = line_end(source, pos)
        elif char == '"' or (toml and char == "'"):
            multiline = toml and source.startswith(char * 3, pos)
            pos = quoted_end(source, pos, char * (3 if multiline else 1), char == '"')
            if multiline:
                for _ in range(2):
                    if source.startswith(char, pos):
                        pos += 1
        else:
            pos += 1


YAML_HEADER = re.compile(r"[|>]([+-]?[1-9]?|[1-9][+-])(?=[ \t]|$)")
YAML_PROPERTY = re.compile(r"[&!][^\s,\[\]{}]*")


def yaml_comments(source):
    quote = None
    block = None
    for number, line in enumerate(source.splitlines(), 1):
        indent = len(line) - len(line.lstrip())
        if indent == len(line):
            continue
        if block is not None:
            parent, content = block
            if content is None and indent > parent:
                block = parent, indent
                continue
            if content is not None and indent >= content:
                continue
            block = None
        pos = indent
        parent = indent
        plain = False
        while pos < len(line):
            char = line[pos]
            if quote is not None:
                if (quote == '"' and char == "\\") or (quote == "'" and line.startswith("''", pos)):
                    pos += 2
                    continue
                if char == quote:
                    quote = None
            elif char == "#" and (pos == 0 or line[pos - 1].isspace()):
                yield number
                break
            elif char in "'\"" and not plain:
                quote = char
            elif not plain and (match := YAML_PROPERTY.match(line, pos)):
                pos = match.end()
                continue
            elif char in "|>" and not plain and (match := YAML_HEADER.match(line, pos)):
                increment = match[1].strip("+-")
                block = parent, parent + int(increment) if increment else None
            elif char == ":" and (not plain or pos + 1 == len(line) or line[pos + 1].isspace()):
                parent = len(line) - len(line.lstrip(" \t-?"))
                plain = False
            elif char in "[{,]}" or (char in "-?" and not plain and line[pos + 1:pos + 2].isspace()):
                plain = False
            elif not char.isspace():
                plain = True
            pos += 1


JUST_QUOTES = "'\"`"


def just_string_end(source, pos):
    char = source[pos]
    quote = char * 3 if source.startswith(char * 3, pos) else char
    return quoted_end(source, pos, quote, char != "'")


def just_shell(body):
    parts = []
    pos = 0
    while (start := body.find("{{", pos)) >= 0:
        parts.append(body[pos:start])
        pos = start + 2
        if body.startswith("{{", pos):
            parts.append("{{")
            pos += 2
            continue
        depth = 0
        while pos < len(body):
            if body[pos] in JUST_QUOTES:
                pos = just_string_end(body, pos)
                continue
            if depth == 0 and body.startswith("}}", pos):
                break
            if body[pos] == "{":
                depth += 1
            elif body[pos] == "}":
                depth -= 1
            pos += 1
        else:
            raise ValueError("unclosed Just interpolation")
        parts.append("word" + "\\\n" * body.count("\n", start, pos))
        pos += 2
    parts.append(body[pos:])
    return "".join(parts)


def check_recipe(recipe):
    first, body, script = recipe
    try:
        comments = bash_comments(just_shell(body), allow_shebang=not script)
    except ValueError as exc:
        raise ValueError(f"recipe at line {first}: {exc}") from exc
    return [first + number - 1 for number in comments]


def just_comments(source):
    comments = []
    recipes = []
    pos = 0
    script = False
    while pos < len(source):
        header = False
        if source.startswith("[script", pos):
            script = True
        while pos < len(source) and source[pos] != "\n":
            if source[pos] in JUST_QUOTES:
                pos = just_string_end(source, pos)
                continue
            if source[pos] == "#":
                comments.append(source.count("\n", 0, pos) + 1)
                pos = line_end(source, pos)
                break
            if source[pos] == ":" and not source.startswith(":=", pos):
                header = True
            pos += 1
        pos += 1
        if not header:
            continue
        start = pos
        lines = []
        indent = None
        while pos < len(source) and source[pos] in " \t\n":
            end = line_end(source, pos)
            line = source[pos:end]
            if indent is None and line.strip():
                indent = len(line) - len(line.lstrip())
            line = line[indent:]
            if not script and not (lines and lines[0].startswith("#!")):
                line = line.lstrip("@-+")
            lines.append(line)
            pos = end + 1
        if indent is not None:
            first = source.count("\n", 0, start) + 1
            recipes.append((first, "\n".join(lines) + "\n", script))
        script = False
    with ThreadPoolExecutor(max_workers=4) as pool:
        for found in pool.map(check_recipe, recipes):
            comments.extend(found)
    return sorted(comments)


LEXERS = {
    ".rs": lambda s: line_numbers(s, slash_comments(s, rust=True)),
    ".c": lambda s: line_numbers(s, slash_comments(s)),
    ".h": lambda s: line_numbers(s, slash_comments(s)),
    ".java": lambda s: line_numbers(s, slash_comments(s, java=True)),
    ".py": python_comments,
    ".sh": bash_comments,
    ".nix": lambda s: line_numbers(s, nix_comments(s)),
    ".yml": yaml_comments,
    ".yaml": yaml_comments,
    ".toml": lambda s: line_numbers(s, string_comments(s, toml=True)),
    ".sb": lambda s: line_numbers(s, string_comments(s)),
    "Justfile": just_comments,
}


def lexer_for(path):
    if is_fixture(path):
        return None
    return LEXERS.get("Justfile" if path.name == "Justfile" else path.suffix)


def files(root, paths):
    if paths:
        for path in paths:
            yield Path(os.path.relpath(root / path, root))
    elif (root / ".git").exists():
        tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=root)
        for name in tracked.split(b"\0"):
            if name:
                yield Path(os.fsdecode(name))
    else:
        for path in root.rglob("*"):
            if path.is_file():
                yield path.relative_to(root)


def self_test():
    cases = [
        (".rs", 'let x = r##"// "# /* */"##; let y = "// solve: https://example.org";', []),
        (".rs", 'let x = (b"//", br#"/*"#, c"//", cr#""//"#); /* outer /* inner */ */', [1]),
        (".rs", "#![allow(dead_code)]\n#[test]\nfn f<'a>(s: &'a str) { let c = '\"'; } // x", [3]),
        (".rs", "//! x\n/// y\n/*\n /* */\n*/ // z", [1, 2, 3, 5]),
        (".rs", r"""let c = ('\'', b'/', '\x22', '\u{1f}', '\\'); /*x*/""", [1]),
        (".c", """char c = '"'; f("/*"); // comment\n/* note */""", [1, 2]),
        (".h", '#define URL "http://example.org" /* note */', [1]),
        (".java", 'String s = """\n// text\n"""; // note', [3]),
        (".py", '#!/usr/bin/env python3\n"""# doc"""\nx = f"#{42}" # x\n#! comment', [3, 4]),
        (".py", '  #! not a shebang\n# comment', [1, 2]),
        (".sh", '#!/usr/bin/env bash\necho "${#x} ${x##*/}" # note\n#! comment', [2, 3]),
        (".sh", "  #! not a shebang\ncat <<'EOF'\n# data\nEOF\n# end\n", [1, 5]),
        (".sh", "python3 - \"$sock\" <<'PY' &\n# data\nprint(42)\nPY\npid=$! # bg\n", [5]),
        (".sh", 'echo "$(\n# inner\necho x\n)"\n# last', [2, 5]),
        (".sh", "#\necho ok #\n", [1, 2]),
        (".nix", "''\n# CONFIG_X is not set\n''${x} ''' ''\\n\n${x /* note */}\n'' # note", [4, 5]),
        (".nix", '"# ${ { x = "${ # inside\n1 }"; }.x }" /* tail */', [1, 2]),
        (".nix", r'"\"# \${#} /* data */" # note', [1]),
        (".yaml", "key: | # hdr\n  # data\nnext: >-\n  # data\n# tail", [1, 5]),
        (".yaml", "- run: &cmd |2-\n    # data\n  # note\n- {\"x\":\"1 # data\"}", [3]),
        (".yml", "a: https://example.org/#x\nb: 'it''s #'\nc: \"#\" # x\nd: don't # y", [3, 4]),
        (".toml", "a = '''\n# data\n''' # note\nb = 'x#y'\nc = \"\"\"\n# data\n\"\"\" # tail", [3, 7]),
        (".toml", 'a = """end"""" # x\nb = "\\\"#"', [1]),
        ("Justfile", '[doc("a # b")]\n[script("bash")]\nrun:\n    {{ cmd }} "#"\n    # note\n', [5]),
        ("Justfile", """x := '#'\n# top\nrun:\n    @echo {{ quote("}} # '") }} # shell\n""", [2, 4]),
        ("Justfile", "x := '''\n# data\n'''\nrun:\n    echo '{{{{' # x\n", [5]),
        (".sb", '(allow file-read* (literal "a;b")) ; note\n;; tail', [1, 2]),
    ]
    for kind, source, expected in cases:
        got = list(LEXERS[kind](source))
        if got != expected:
            raise ValueError(f"self-test {kind}: expected {expected}, got {got} for {source!r}")
    for kind, source in [(".sh", "if true; then"), ("Justfile", "bad:\n    echo (\n")]:
        try:
            list(LEXERS[kind](source))
        except ValueError as exc:
            if "shfmt:" not in str(exc):
                raise
        else:
            raise ValueError(f"self-test {kind}: accepted invalid Bash")
    for path in ("tests/eval/gen.py", "tests/eval/replay/fixtures.py", "tests/eval/hard_dev/build.py"):
        if not lexer_for(Path(path)):
            raise ValueError(f"self-test: skipped {path}")
    print("ok   comments (self-test)")


def main():
    parser = argparse.ArgumentParser(description="Reject comments in first-party source files.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("paths", nargs="*", type=Path)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if not args.root.is_dir():
        parser.error(f"not a directory: {args.root}")
    sources = {path: lexer for path in files(args.root, args.paths) if (lexer := lexer_for(path))}

    def check(path):
        try:
            source = (args.root / path).read_text(encoding="utf-8")
            return [f"{path}:{number}: {MESSAGE}" for number in sources[path](source)]
        except (OSError, ValueError, SyntaxError, tokenize.TokenError) as exc:
            return [f"{path}: {exc}"]

    failed = False
    order = sorted(sources, key=lambda path: sources[path] not in (just_comments, bash_comments))
    with ThreadPoolExecutor(max_workers=4) as pool:
        for findings in pool.map(check, order):
            for finding in findings:
                print(finding, file=sys.stderr)
                failed = True
    if failed:
        return 1
    print(f"ok   comments ({len(sources)} files checked)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

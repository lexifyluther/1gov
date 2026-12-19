from __future__ import annotations

import os, re, subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from onegov.display_isolation import run_guarded_argv
from onegov.guard_flags import validate_runner_path_arg
from onegov.guard_shell_tools import check_dev_runner_safe, check_node_dev_safe, check_python_stdlib_module_safe, extract_python_json_tool_args, require_architect_spike_cwd
from onegov.platform_compat import strip_exe_suffix

_SAFE_INLINE_ENV_VARS = frozenset({"CI", "TZ", "LANG", "LC_ALL", "LC_CTYPE", "NO_COLOR", "FORCE_COLOR", "TERM", "PYTHONDONTWRITEBYTECODE", "PYTHONUNBUFFERED", "DEBUG", "VERBOSE"})
_FORBIDDEN_EXP_VARS = frozenset({"ENV", "PATH", "HOME", "IFS", "OLDPWD"})
_RAW_SENSITIVE_ENV_RE = re.compile(
    r"\b(?:ONEGOV_[A-Za-z0-9_]+|BASH_ENV|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_[A-Za-z0-9_]+|PYTHON(?!DONTWRITEBYTECODE\b|UNBUFFERED\b)[A-Za-z0-9_]*|IFS|OLDPWD|NODE_[A-Za-z0-9_]+|NPM_[A-Za-z0-9_]+|"
    r"CARGO_[A-Za-z0-9_]+|GOFLAGS|SHELLOPTS|BASHOPTS|PROMPT_COMMAND|CDPATH|ZDOTDIR|FPATH|XDG_[A-Za-z0-9_]+|RIPGREP_[A-Za-z0-9_]+|LESS(?:OPEN|CLOSE|CHARSET|HISTFILE)|GIT_[A-Za-z0-9_]+)\b"
)
_ARITH_ASSIGN_RE, _PARAM_ASSIGN_RE = re.compile(r"\(\([^)]*[A-Za-z_][A-Za-z0-9_]*\s*(?:[+\-*/%&|^]?=(?!=)|\+\+|--)[^)]*\)\)"), re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?=")
_PY_RUNNER_MODULES, _PY_STDLIB_MODULES = frozenset({"unittest", "pytest", "mypy", "ruff", "flake8"}), frozenset({"json.tool", "py_compile"})
_SAFE_PY_MODULES = _PY_RUNNER_MODULES | _PY_STDLIB_MODULES | frozenset({"onegov.cli"})
_SAFE_PY_SHORT, _PY_EXE_RE = frozenset("uBOEsSIqvV"), re.compile(r"^python\d*(?:\.\d+)*$")
_ASSIGN_KEY_RE, _FUNC_DEF_RE = re.compile(r"\A([A-Za-z_][A-Za-z0-9_]*)="), re.compile(r"(?:^|[\s;&|\n\r({])[^\s;&|()<>='\"`]+\s*\(\s*\)")
_SAFE_PARAM_EXP_RE = re.compile(r"\A([A-Za-z_][A-Za-z0-9_]*)(?:(?::-|-|:\+|\+)[A-Za-z0-9_./+%-]*)?\Z")
_BUNDLED_SCRIPT_NAMES = frozenset({"honesty-gate.py", "stack-worktree.py", "roi-and-gc.py", "breaker-triage.py", "ratchet-verify.py", "codemap-pack.py", "dep-graph.py", "sdd-trace-check.py", "diff-capsule.py", "phase1-seal.py"})

@dataclass(frozen=True)
class WordToken:
    text: str
    has_exp: bool
    has_brace: bool
    has_glob: bool
    raw_assign_key: Optional[str] = None
    raw_assign_val_unsafe: bool = False

@dataclass(frozen=True)
class ParsedSegment:
    words: Tuple[WordToken, ...]
    redirs: Tuple[WordToken, ...]
    has_in_redir: bool
    piped_in: bool
    op_after: str
    in_redirs: Tuple[WordToken, ...] = ()

def iter_posix_unquoted(text: str) -> Iterator[Tuple[int, str, bool]]:
    in_s = in_d = esc = False
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if in_s:
            in_s = ch != "'"
        elif esc:
            esc = False
        elif in_d:
            if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "\\", "$", "`", "\n"):
                i += 2
                continue
            if ch == '"':
                in_d = False
            else:
                yield i, ch, True
        elif ch in ("\\", "'", '"'):
            esc, in_s, in_d = (ch == "\\"), (ch == "'"), (ch == '"')
        else:
            yield i, ch, False
        i += 1

def strip_posix_comments(raw: str) -> str:
    out: List[str] = []
    in_s = in_d = esc = False
    at_ws, i, n = True, 0, len(raw)
    while i < n:
        ch = raw[i]
        if not in_s and not in_d and not esc and at_ws and ch == "#":
            while i < n and raw[i] != "\n":
                i += 1
            continue
        if not in_s and not esc and ch == "\\" and i + 1 < n and raw[i + 1] == "\n":
            i += 2
            continue
        if in_d and not esc and ch == "\\" and i + 1 < n and raw[i + 1] in ('"', "\\", "$", "`"):
            out.extend((ch, raw[i + 1]))
            at_ws = False
            i += 2
            continue
        out.append(ch)
        if in_s:
            in_s, at_ws = (ch != "'"), (False if ch == "'" else at_ws)
        elif esc:
            esc = at_ws = False
        elif in_d:
            in_d, at_ws = (ch != '"'), (False if ch == '"' else at_ws)
        elif ch in ("\\", "'", '"'):
            esc, in_s, in_d, at_ws = (ch == "\\"), (ch == "'"), (ch == '"'), False
        else:
            at_ws = ch in " \t\n;&|()<>"
        i += 1
    return "".join(out)

def has_unquoted_ansi_c_quote(text: str) -> bool:
    return any(not in_d and ch == "$" and text[i : i + 2] == "$'" for i, ch, in_d in iter_posix_unquoted(text))
def _is_dangerous_param_at(text: str, i: int) -> bool:
    end = text.find("}", i + 2)
    m = _SAFE_PARAM_EXP_RE.match(text[i + 2 : end]) if end != -1 else None
    return m is None or m.group(1) in _FORBIDDEN_EXP_VARS or bool(_RAW_SENSITIVE_ENV_RE.fullmatch(m.group(1)))
def has_dangerous_param_exp(text: str) -> bool:
    return any(ch == "$" and text[i : i + 2] == "${" and _is_dangerous_param_at(text, i) for i, ch, _ in iter_posix_unquoted(text))
def has_unquoted_heredoc(text: str) -> bool:
    return any(not in_d and ch == "<" and text[i : i + 2] == "<<" for i, ch, in_d in iter_posix_unquoted(text))
def has_unquoted_arith_or_cr(text: str) -> bool:
    return any((not in_d and (ch == "\r" or text[i : i + 2] == "((")) or (in_d and ch == "$" and text[i : i + 3] == "$((") for i, ch, in_d in iter_posix_unquoted(text))
def _is_valid_double_amp(text: str, i: int) -> bool:
    n = len(text)
    return (text[i : i + 2] == "&&" and text[i : i + 3] != "&&&" and (i == 0 or text[i - 1] != "&")) or (i > 0 and text[i - 1 : i + 1] == "&&" and (i + 1 == n or text[i + 1] != "&") and (i < 2 or text[i - 2] != "&"))
def _is_ro_safe_stderr_redir(cleaned: str, i: int, ch: str) -> bool:
    n = len(cleaned)
    if ch == ">":
        return (i >= 1 and cleaned[i - 1 : i + 10] == "2>/dev/null" and (i == 1 or cleaned[i - 2] in " \t;|&") and (i + 10 == n or cleaned[i + 10] in " \t;|&")) or (i >= 1 and cleaned[i - 1 : i + 3] == "2>&1" and (i == 1 or cleaned[i - 2] in " \t;|&") and (i + 3 == n or cleaned[i + 3] in " \t;|&"))
    return ch == "&" and i >= 2 and cleaned[i - 2 : i + 2] == "2>&1" and (i == 2 or cleaned[i - 3] in " \t;|&") and (i + 2 == n or cleaned[i + 2] in " \t;|&")

def _scan_forbidden_syntax(raw_cmd: str, cleaned: str, *, ro_mode: bool, violations: List[str]) -> bool:
    active = list(iter_posix_unquoted(cleaned))
    unq = "".join(ch if idx in {i for i, _, d in active if not d} else " " for idx, ch in enumerate(cleaned))
    checks = (
        (ro_mode and ("\n" in raw_cmd or "\r" in raw_cmd), "READ_ONLY_FORBIDDEN_SYNTAX: multiline commands are blocked for read-only role (LAW-02.4)"),
        (any(not d and ch == "$" and cleaned[i : i + 2] == "$'" for i, ch, d in active), "FORBIDDEN_ANSI_C_QUOTING: ANSI-C quoting ($'...') is blocked (LAW-03.2)"),
        (ro_mode and any(ch == "$" and cleaned[i : i + 2] == "${" for i, ch, _ in active), "READ_ONLY_FORBIDDEN_EXPANSION: '${...}' blocked for read-only role (LAW-02.4)"),
        ((not ro_mode) and any(ch == "$" and cleaned[i : i + 2] == "${" and _is_dangerous_param_at(cleaned, i) for i, ch, _ in active), "FORBIDDEN_COMPLEX_PARAM_EXP: quoted/complex/sensitive ${...} expansion is blocked (LAW-03.2)"),
        (any(not d and ch == "<" and cleaned[i : i + 2] == "<<" for i, ch, d in active), "FORBIDDEN_HEREDOC: unquoted POSIX heredoc '<<'/'<<<' is blocked (LAW-03.2)"),
        (any((not d and (ch == "\r" or cleaned[i : i + 2] == "((")) or (d and ch == "$" and cleaned[i : i + 3] == "$((") for i, ch, d in active), "FORBIDDEN_ARITH_OR_CR: bash arithmetic ((...)) or raw CR is blocked (LAW-03.2)"),
        (any(ord(c) < 32 and c not in ("\t", "\n") for c in cleaned), "FORBIDDEN_CONTROL_CHAR: C0 control character is blocked (LAW-03.2)"),
        (bool(_FUNC_DEF_RE.search(unq)), "FORBIDDEN_SHELL_FUNC_DEF: shell function definitions are blocked (LAW-03.2)"),
        (any(not d and cleaned[i : i + 2] in ("<(", ">(", "=(") for i, _, d in active), "FORBIDDEN_PROCESS_SUBSTITUTION: process substitution is blocked (LAW-03.2)"),
        (any(cleaned[i : i + 2] == "$(" or ch == "`" for i, ch, _ in active), "FORBIDDEN_CMD_SUBSTITUTION: command substitution $(...)/`...` is blocked (LAW-03.2)"),
    )
    for hit, msg in checks:
        if hit:
            violations.append(msg)
            return True
    safe_braces = {p for i, ch, d in active if not ro_mode and not d and ch == "$" and cleaned[i : i + 2] == "${" for e in (cleaned.find("}", i + 2),) if e != -1 for p in (i + 1, e)}
    for i, ch, d in active:
        if ro_mode:
            if ch == "$":
                violations.append("READ_ONLY_FORBIDDEN_EXPANSION: '$' blocked for read-only role (LAW-02.4)")
                return True
            if not d and ((ch in "\n><(){}" and not _is_ro_safe_stderr_redir(cleaned, i, ch)) or (ch == "&" and not _is_valid_double_amp(cleaned, i) and not _is_ro_safe_stderr_redir(cleaned, i, ch))):
                violations.append(f"READ_ONLY_FORBIDDEN_SYNTAX: '{ch}' blocked for read-only role (LAW-02.4)")
                return True
        elif not d:
            if ch == "\n" or ch in "()" or (ch in "{}" and i not in safe_braces) or cleaned[i : i + 2] in ("|&", ">!") or cleaned[i : i + 3] in (">>|", "&>|", ">&|", ">&!", ">>&"):
                violations.append(f"FORBIDDEN_SHELL_SYNTAX: disallowed shell syntax '{ch}' blocked (LAW-03.2)")
                return True
            if ch == "&" and not _is_valid_double_amp(cleaned, i) and (cleaned[i - 1] if i > 0 else "") != ">" and (cleaned[i + 1] if i + 1 < len(cleaned) else "") != ">":
                violations.append("FORBIDDEN_SHELL_SYNTAX: background '&' blocked (LAW-03.2)")
                return True
    return False

def _read_word_token(seg: str, i: int) -> Tuple[WordToken, int]:
    buf: List[str] = []
    started = has_exp = has_brace = has_glob = saw_q_eq = val_unsafe = False
    in_s = in_d = esc = False
    eq_idx, n = -1, len(seg)
    while i < n:
        ch = seg[i]
        if in_d and ch == "\\" and i + 1 < n and seg[i + 1] in ('"', "\\", "$", "`", "\n"):
            buf.append(seg[i + 1]) if seg[i + 1] != "\n" else None
            i += 2
            continue
        if in_s or in_d or esc:
            if esc:
                buf.append(ch)
                esc = False
            elif (in_s and ch == "'") or (in_d and ch == '"'):
                in_s = in_d = False
            else:
                if in_d and ch in ("$", "`"):
                    has_exp, val_unsafe = True, (val_unsafe or eq_idx != -1)
                buf.append(ch)
        elif ch in " \t\n\r<>" or (ch == "&" and i + 1 < n and seg[i + 1] == ">"):
            break
        else:
            started = True
            if ch == "\\" and i + 1 < n and (seg[i + 1].isalnum() or seg[i + 1] in "._-"):
                buf.append("\\")
            elif ch in ("\\", "'", '"'):
                saw_q_eq |= eq_idx == -1
                esc, in_s, in_d = (ch == "\\"), (ch == "'"), (ch == '"')
            else:
                if ch == "=" and eq_idx == -1:
                    eq_idx = len(buf)
                elif eq_idx != -1 and ch in ("~", "$", "`", "*", "?", "[", "{", "}"):
                    val_unsafe = True
                has_exp |= ch in ("$", "`")
                has_brace |= ch in ("{", "}")
                has_glob |= ch in ("*", "?", "[", "]")
                buf.append(ch)
        i += 1
    if in_s or in_d or esc:
        raise ValueError("unterminated quote or escape")
    text = "".join(buf)
    m = _ASSIGN_KEY_RE.match(text) if (started and eq_idx > 0 and not saw_q_eq) else None
    return (WordToken(text, has_exp, has_brace, has_glob, m.group(1) if m else None, val_unsafe) if started else WordToken("", False, False, False)), i

def _parse_segment_tokens(seg: str, *, ro_mode: bool) -> Tuple[Tuple[WordToken, ...], Tuple[WordToken, ...], Tuple[WordToken, ...], bool]:
    words, redirs, in_redirs, has_in, i, n = [], [], [], False, 0, len(seg)
    while i < n:
        while i < n and seg[i] in " \t\n\r":
            i += 1
        if i >= n:
            break
        if ro_mode and seg[i : i + 11] == "2>/dev/null" and (i + 11 == n or seg[i + 11] in " \t"):
            i += 11
            continue
        if ro_mode and seg[i : i + 4] == "2>&1" and (i + 4 == n or seg[i + 4] in " \t"):
            i += 4
            continue
        fd_j = i
        while fd_j < n and seg[fd_j].isdigit():
            fd_j += 1
        op_i = fd_j if (fd_j < n and seg[fd_j] in "<>") else i
        if op_i < n and (seg[op_i] in "<>" or seg[op_i : op_i + 2] == "&>"):
            ch, nxt = seg[op_i], (seg[op_i + 1] if op_i + 1 < n else "")
            is_dup, is_out = (ch == ">" and nxt == "&"), (ch in ("&", ">") or nxt == ">")
            has_in |= ch == "<"
            j = op_i + (3 if seg[op_i : op_i + 3] == "&>>" else (2 if (ch == "&" or (ch == ">" and nxt in "&>|") or (ch == "<" and nxt in ">&")) else 1))
            while j < n and seg[j] in " \t":
                j += 1
            if j >= n:
                raise ValueError("missing redirection target")
            wt, i = _read_word_token(seg, j)
            if not wt.text:
                raise ValueError("empty redirection target")
            if is_out and wt.text != "/dev/null" and not (is_dup and (wt.text == "-" or wt.text.isdigit())):
                redirs.append(wt)
            if ch == "<" and nxt != "&" and wt.text != "/dev/null":
                in_redirs.append(wt)
            continue
        wt, i = _read_word_token(seg, i)
        words.append(wt)
    return tuple(words), tuple(redirs), tuple(in_redirs), has_in

def lex_and_split_segments(raw_cmd: str, *, ro_mode: bool, violations: List[str]) -> List[ParsedSegment]:
    cleaned = strip_posix_comments(raw_cmd)
    if _scan_forbidden_syntax(raw_cmd, cleaned, ro_mode=ro_mode, violations=violations):
        return []
    raw_segs: List[Tuple[str, bool, str]] = []
    start, next_piped, skip_until, n = 0, False, -1, len(cleaned)
    for i, ch, in_d in iter_posix_unquoted(cleaned):
        if in_d or i < skip_until:
            continue
        prev, nxt = (cleaned[i - 1] if i > 0 else ""), (cleaned[i + 1] if i + 1 < n else "")
        if (ch == "|" and prev == ">" and (i < 2 or cleaned[i - 2] not in (">", "&"))) or (ch == "&" and (prev == ">" or nxt == ">")):
            continue
        if (ch in "&|" and nxt == ch) or ch in "|;":
            op = (ch + ch) if (ch in "&|" and nxt == ch) else ch
            if seg := cleaned[start:i].strip():
                raw_segs.append((seg, next_piped, op))
            start, skip_until, next_piped = i + len(op), i + len(op), (op == "|")
    if tail := cleaned[start:].strip():
        raw_segs.append((tail, next_piped, ""))
    out: List[ParsedSegment] = []
    for seg_txt, piped_in, op_after in raw_segs:
        try:
            words, redirs, in_redirs, has_in = _parse_segment_tokens(seg_txt, ro_mode=ro_mode)
        except ValueError as exc:
            violations.append(f"SHELL_PARSE_ERROR_FAIL_CLOSED: malformed shell syntax ({exc}) (LAW-03.2)")
            return []
        if words or redirs or has_in:
            out.append(ParsedSegment(words=words, redirs=redirs, has_in_redir=has_in, piped_in=piped_in, op_after=op_after, in_redirs=in_redirs))
    return out

def check_raw_env_tamper(raw_cmd: str, violations: List[str]) -> None:
    if m := _RAW_SENSITIVE_ENV_RE.search(raw_cmd):
        violations.append(f"FORBIDDEN_AGENT_SESSION_TAMPER: sensitive env var '{m.group(0)}' is blocked (LAW-03.2)")
    if _ARITH_ASSIGN_RE.search(raw_cmd):
        violations.append("FORBIDDEN_AGENT_SESSION_TAMPER: arithmetic variable assignment is blocked (LAW-03.2)")
    if _PARAM_ASSIGN_RE.search(raw_cmd):
        violations.append("FORBIDDEN_AGENT_SESSION_TAMPER: parameter-expansion assignment is blocked (LAW-03.2)")

def check_inline_env_key(key: str, unsafe_val: bool, violations: List[str]) -> None:
    if key.strip() not in _SAFE_INLINE_ENV_VARS or unsafe_val:
        violations.append(f"FORBIDDEN_AGENT_SESSION_TAMPER: inline env override '{key}' not in safe allowlist (LAW-03.2)")
def _is_1gov_script(path_tok: str, include_scripts: bool) -> bool:
    an, nm = path_tok.replace("\\", "/").lower(), Path(path_tok.replace("\\", "/").lower()).name
    return nm in ("1gov", "cli.py") or an.endswith("onegov/cli.py") or (include_scripts and (nm in _BUNDLED_SCRIPT_NAMES or ("/scripts/" in an and an.endswith(".py"))))
def _extract_path_cands(args: Sequence[str]) -> List[str]:
    vals = (x.split("=", 1)[1] if (x.startswith("-") and "=" in x) else (x[2:] if (x.startswith("-") and not x.startswith("--") and len(x) > 2) else ("" if x.startswith("-") else x)) for x in args)
    return [v for v in vals if v and (v.startswith(("/", "~", "./", "../")) or any(t in v for t in ("/", "\\", "..", "\x00")))]
def _is_probe_harness_runner(script_arg: str, runner_extra_roots: Sequence[Path]) -> bool:
    if not script_arg or not runner_extra_roots or "\x00" in script_arg or script_arg.startswith("~"):
        return False
    p = Path(script_arg)
    try:
        ok = p.is_absolute() and ".." not in p.parts and p.name == "run_tests.py" and not p.is_symlink() and not p.parent.is_symlink() and p.is_file()
    except OSError:
        return False
    return ok and any(Path(os.path.realpath(str(p))) == Path(os.path.realpath(str(rr))) / "run_tests.py" for rr in runner_extra_roots)

def extract_python_1gov_args(toks: List[str], *, include_scripts: bool = False) -> Optional[List[str]]:
    if not toks:
        return None
    exe = strip_exe_suffix(Path(toks[0]).name.lower())
    if exe == "1gov":
        return toks[1:]
    if not _PY_EXE_RE.match(exe):
        return None
    for i in range(1, len(toks)):
        a = toks[i]
        if a == "--":
            return toks[i + 2 :] if (i + 1 < len(toks) and _is_1gov_script(toks[i + 1], include_scripts)) else None
        if a.startswith("-") and not a.startswith("--") and "m" in a[1:]:
            idx = a.index("m")
            mod = a[idx + 1 :] if idx + 1 < len(a) else (toks[i + 1] if i + 1 < len(toks) else "")
            return (toks[i + 1 :] if idx + 1 < len(a) else toks[i + 2 :]) if mod.lower() == "onegov.cli" else None
        if not a.startswith("-"):
            return toks[i + 1 :] if _is_1gov_script(a, include_scripts) else None
    return None

def check_python_node_safe(exe: str, toks: List[str], has_in: bool, violations: List[str], *, repo_root: Optional[Path] = None, cur_cwds: Optional[Sequence[Path]] = None, extra_roots: Sequence[Path] = (), runner_extra_roots: Sequence[Path] = (), probe_only: bool = False, arch_spike_only: bool = False, allow_1gov_stdin: bool = False) -> None:
    if exe.startswith("node"):
        return check_node_dev_safe(exe, toks, has_in, violations, repo_root=repo_root, cur_cwds=cur_cwds, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots, probe_only=probe_only, arch_spike_only=arch_spike_only)
    is_jtool = extract_python_json_tool_args(toks) is not None
    m_pos = next((k for k in range(1, len(toks)) if toks[k] == "-m" or (toks[k].startswith("-") and not toks[k].startswith("--") and "m" in toks[k][1:])), len(toks))
    if (has_in and not is_jtool) or "-" in (toks[1:m_pos] if (allow_1gov_stdin or is_jtool) else toks[1:]):
        return violations.append(f"FORBIDDEN_PIPED_INTERPRETER_EXEC: piped/stdin execution via '{exe}' is blocked (LAW-03.2)")
    i, saw_ver, has_iso = 1, False, False
    ok_short = frozenset("BvquIV") if probe_only else _SAFE_PY_SHORT
    ok_mods = frozenset({"unittest", "pytest", "json.tool"}) if probe_only else _SAFE_PY_MODULES
    while i < len(toks) and toks[i].startswith("-") and toks[i] != "--":
        a = toks[i]
        if a == "--version":
            saw_ver = True
        elif a.startswith("--") or len(a) == 1:
            return violations.append(f"FORBIDDEN_PYTHON_FLAG: python flag '{a}' is blocked (LAW-03.2)")
        else:
            for j, ch in enumerate(a[1:], 1):
                if ch in ok_short:
                    saw_ver, has_iso = (saw_ver or ch == "V"), (has_iso or ch == "I")
                elif ch == "m":
                    mod = a[j + 1 :] if j + 1 < len(a) else (toks[i + 1] if i + 1 < len(toks) else "")
                    rest = toks[i + 1 :] if j + 1 < len(a) else toks[i + 2 :]
                    if mod in _PY_STDLIB_MODULES:
                        check_python_stdlib_module_safe(mod, rest, violations, repo_root=repo_root, cur_cwds=cur_cwds, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots, probe_only=probe_only, arch_spike_only=arch_spike_only)
                    elif mod not in ok_mods:
                        violations.append(f"FORBIDDEN_PYTHON_MODULE_EXEC: 'python -m {mod}' not in allowlist (LAW-03.2)")
                    elif mod == "onegov.cli" and not has_iso:
                        violations.append("FORBIDDEN_UNISOLATED_1GOV_MODULE: 'python -m onegov.cli' requires '-I' (LAW-03.2)")
                    elif mod in _PY_RUNNER_MODULES:
                        check_dev_runner_safe(mod, [mod, *rest], violations, repo_root=repo_root, cur_cwds=cur_cwds, extra_roots=extra_roots, runner_extra_roots=runner_extra_roots, probe_only=probe_only, arch_spike_only=arch_spike_only)
                    return
                else:
                    return violations.append(f"FORBIDDEN_INLINE_INTERPRETER_EXEC: python flag '-{ch}' is blocked (LAW-03.2)")
        i += 1
    i += 1 if (i < len(toks) and toks[i] == "--") else 0
    if i >= len(toks) and not saw_ver:
        violations.append("FORBIDDEN_PYTHON_REPL: bare python invocation without script/-m is blocked (LAW-03.2)")
    elif i < len(toks):
        if probe_only:
            if not _is_probe_harness_runner(toks[i], runner_extra_roots):
                violations.append(f"FORBIDDEN_RUNTIME_PROBE_SCRIPT: arbitrary script '{toks[i]}' blocked in runtime_probe (LAW-02.4)")
            else:
                for a_p in _extract_path_cands(toks[i + 1 :]):
                    validate_runner_path_arg(exe, a_p, repo_root or Path(os.path.realpath(str(runner_extra_roots[0]))), cur_cwds, violations, runner_extra_roots=runner_extra_roots)
        elif arch_spike_only and not _is_1gov_script(toks[i], False):
            if require_architect_spike_cwd(exe, cur_cwds or (), extra_roots, violations):
                for a_p in (toks[i], *_extract_path_cands(toks[i + 1 :])):
                    validate_runner_path_arg(exe, a_p, repo_root, cur_cwds, violations, extra_roots=extra_roots, only_extra_roots=True)
        else:
            validate_runner_path_arg(exe, toks[i], repo_root, cur_cwds, violations, allow_plugin_root=_is_1gov_script(toks[i], True), extra_roots=extra_roots, runner_extra_roots=runner_extra_roots)

def exec_guarded_command(cmd: str, cwd: Path, *, timeout: int = 180, env: Optional[Dict[str, str]] = None, wrapper_prefix: Sequence[str] = ()) -> subprocess.CompletedProcess:
    lex_v: List[str] = []
    segs = lex_and_split_segments(cmd, ro_mode=False, violations=lex_v)
    if lex_v:
        raise ValueError(f"GUARDED_EXEC_SYNTAX_BLOCKED: {'; '.join(lex_v)}")
    return run_guarded_argv(segs, cmd, cwd, timeout=timeout, env=env, wrapper_prefix=wrapper_prefix)

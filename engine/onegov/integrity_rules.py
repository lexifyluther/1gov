from __future__ import annotations

import posixpath
import re
import shlex
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Sequence, Tuple

from onegov.platform_compat import has_windows_drive_prefix, strip_exe_suffix
from onegov.shared_consts import BUILTIN_DIFF_DRIVERS, SAFE_HUSKY_HOOKS_PATHS, SAFE_LOCKFILE_NAMES
from onegov.targets import path_is_within

_DANGEROUS_GIT_KEY_EXACT = frozenset({
    "extensions.worktreeconfig", "core.hookspath", "core.fsmonitor", "core.sshcommand", "core.gitproxy",
    "core.attributesfile", "core.excludesfile", "core.worktree", "core.pager", "core.editor", "core.askpass",
    "core.alternaterefscommand", "diff.external", "diff.srcprefix", "diff.dstprefix", "credential.helper",
    "gpg.program", "sequence.editor", "uploadpack.packobjectshook", "sendemail.sendmailcmd",
})
_DANGEROUS_GIT_BOOL_KEYS = frozenset({"core.bare", "core.sparsecheckout", "diff.noprefix", "diff.mnemonicprefix", "diff.relative"})
_DANGEROUS_GIT_COLOR_KEYS = frozenset({"color.ui", "color.diff", "color.status"})
_SAFE_LFS_FILTERS = {
    "filter.lfs.clean": "git-lfs clean -- %f", "filter.lfs.smudge": "git-lfs smudge -- %f", "filter.lfs.process": "git-lfs filter-process",
}
_SAFE_USER_GIT_ALLOWLIST: Dict[str, FrozenSet[str]] = {
    "credential.helper": frozenset({"osxkeychain", "manager", "manager-core", "cache", "libsecret", "wincred", "gh auth git-credential"}),
    "core.pager": frozenset({"less", "less -frx", "less -r", "cat", "delta", "bat", "more"}),
    "core.editor": frozenset({"vi", "vim", "nvim", "nano", "emacs", "code --wait", "cursor --wait", "subl -n -w", "hx"}),
}
_BIN_ATTR_EXTS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".icns", ".bmp", ".tif", ".tiff", ".psd",
    ".mp3", ".wav", ".flac", ".ogg", ".mp4", ".mov", ".webm", ".mkv", ".avi", ".pdf",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".glb", ".gltf", ".fbx", ".blend", ".sqlite", ".db", ".bin", ".dmg", ".iso", ".jar", ".whl",
    ".so", ".dylib", ".dll", ".exe", ".lock", ".lockb",
})
_SAFE_BIN_ATTR_TOKS = frozenset({"binary", "-diff", "-text", "text=false", "filter=lfs", "diff=lfs", "merge=lfs", "-merge", "eol=lf", "eol=crlf", "linguist-generated", "linguist-generated=true", "merge=union"})
_DANGEROUS_GIT_KEY_RE = re.compile(
    r"^(?:include\.|includeif\.|pager\.|alias\.|diff\..+\.(?:command|textconv)$|"
    r"difftool\..+\.cmd$|merge\..+\.driver$|mergetool\..+\.cmd$|"
    r"filter\..+\.(?:clean|smudge|process)$|credential\..+\.helper$|"
    r"gpg\..+\.(?:program|defaultkeycommand)$|remote\..+\.(?:uploadpack|receivepack)$|"
    r"protocol\..+\.allow$|url\..+\.(?:insteadof|pushinsteadof)$|browser\..+\.cmd$)"
)
_SQL_DROP_RE = re.compile(r"\bdrop\s+(?:database|table|schema)\b", re.I)
_FORK_BOMB_RE = re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}|\b([A-Za-z_]\w*)\s*\(\s*\)\s*\{\s*\1\s*\|\s*\1\s*&\s*\}")
_PROTECTED_BRANCHES = frozenset({"main", "master", "prod", "production"})
_ROOT_RM_TARGETS = frozenset({"/", "/*", "//", "/.", "/..", "~", "~/", "~/*", "$home", "${home}", "%userprofile%", "%userprofile%/*"})
_SHELL_INTERPS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "csh", "tcsh", "cmd", "powershell", "pwsh"})
_WRAPPER_VAL_FLAGS: Dict[str, FrozenSet[str]] = {
    "sudo": frozenset({"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-T", "-U", "-D", "-R"}),
    "env": frozenset({"-u", "-C", "--unset", "--chdir"}),
    "nice": frozenset({"-n"}),
    "timeout": frozenset({"-k", "-s", "--kill-after", "--signal"}),
    "doas": frozenset({"-u", "-C"}),
}
_SUSPICIOUS_EXCLUDE_EXTS = frozenset({
    ".py", ".sh", ".bash", ".zsh", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".go", ".rs",
    ".java", ".kt", ".c", ".cc", ".cpp", ".h", ".hpp", ".rb", ".php", ".swift", ".cs", ".sql",
    ".yaml", ".yml", ".json", ".toml", ".env", ".pem", ".key",
})
_SUSPICIOUS_EXCLUDE_DIRS = frozenset({
    "src", "lib", "app", "pkg", "cmd", "internal", "engine", "tests", "test", "spec",
    "scripts", "bin", "config", "migrations", "infra", ".github", ".gitlab",
})


def is_suspicious_global_exclude(line: str) -> bool:
    s = line.strip().lstrip("/").rstrip("/").lower()
    if not s or any(c in s for c in "*?["):
        return True
    parts = [p for p in s.split("/") if p]
    if parts and parts[0] in _SUSPICIOUS_EXCLUDE_DIRS:
        return True
    base = parts[-1] if parts else s
    if base == ".env" or base.startswith(".env."):
        return True
    return any(base.endswith(ext) for ext in _SUSPICIOUS_EXCLUDE_EXTS)


def is_safe_repo_hooks_path(raw: str, main_root: Path, allowed_hp: Optional[str], is_global: bool) -> bool:
    norm = raw.strip().rstrip("/\\")
    parts = Path(norm).parts
    if not norm or norm.startswith(("/", "\\")) or Path(norm).is_absolute() or has_windows_drive_prefix(norm) or not parts or any(pt in ("", ".", "..") for pt in parts):
        return False
    cur = main_root
    for pt in parts:
        cur = cur / pt
        if cur.is_symlink():
            return False
    if not cur.is_dir() or not path_is_within(cur.resolve(), main_root.resolve(), strict_allow=True)[0]:
        return False
    if allowed_hp and norm == allowed_hp.strip().rstrip("/"):
        return True
    return bool(is_global and norm in SAFE_HUSKY_HOOKS_PATHS)


def is_dangerous_git_key(key: str, val: Optional[str] = None, *, main_root: Optional[Path] = None, allowed_hp: Optional[str] = None, is_global: bool = False) -> bool:
    k, v = key.strip().lower(), (val or "").strip()
    if k == "core.hookspath" and main_root is not None and is_safe_repo_hooks_path(v, main_root, allowed_hp, is_global):
        return False
    if k in _SAFE_LFS_FILTERS and v == _SAFE_LFS_FILTERS[k]:
        return False
    if k in _SAFE_USER_GIT_ALLOWLIST and " ".join(v.lower().split()) in _SAFE_USER_GIT_ALLOWLIST[k]:
        return False
    if k in _DANGEROUS_GIT_KEY_EXACT or bool(_DANGEROUS_GIT_KEY_RE.match(k)):
        return True
    vl = v.lower()
    if k in _DANGEROUS_GIT_BOOL_KEYS:
        return val is None or vl not in ("false", "0", "no", "off")
    if k in _DANGEROUS_GIT_COLOR_KEYS:
        return val is None or vl == "always"
    return (val is None or vl not in ("normal", "all")) if k == "status.showuntrackedfiles" else False


def is_safe_attr_line(pat: str, toks: Sequence[str]) -> bool:
    pl = pat.strip().lower()
    if not toks:
        return False
    base = pl.rsplit("/", 1)[-1]
    is_lock = base in SAFE_LOCKFILE_NAMES and not any(ch in base for ch in "*?[]\\")
    ext = ("." + pl.rsplit(".", 1)[1]) if "." in pl else ""
    is_bin = bool(ext and not any(ch in ext for ch in "*?[]/\\") and ext in _BIN_ATTR_EXTS)
    if is_lock or is_bin:
        return all(t.lower() in _SAFE_BIN_ATTR_TOKS for t in toks)
    return all(
        (not t.lower().startswith("filter=")) and t.lower() not in ("-diff", "!diff", "binary")
        and (not t.lower().startswith("diff=") or t.lower()[5:] in BUILTIN_DIFF_DRIVERS)
        for t in toks
    )


def _split_unquoted_and_substs(cmd: str) -> Tuple[List[str], List[str]]:
    segs, substs, buf = [], [], []
    i, n, in_sq, in_dq, esc = 0, len(cmd), False, False, False
    while i < n:
        ch = cmd[i]
        if esc:
            buf.append(ch)
            esc, i = False, i + 1
            continue
        if ch == "\\" and not in_sq:
            buf.append(ch)
            esc, i = True, i + 1
            continue
        if ch == "'" and not in_dq:
            in_sq, i = (not in_sq), i + 1
            buf.append(ch)
            continue
        if ch == '"' and not in_sq:
            in_dq, i = (not in_dq), i + 1
            buf.append(ch)
            continue
        if not in_sq and ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            j, depth, sq2, dq2, es2 = i + 2, 1, False, False, False
            while j < n and depth > 0:
                c2 = cmd[j]
                if es2:
                    es2 = False
                elif c2 == "\\" and not sq2:
                    es2 = True
                elif c2 == "'" and not dq2:
                    sq2 = not sq2
                elif c2 == '"' and not sq2:
                    dq2 = not dq2
                elif not sq2 and not dq2:
                    depth += 1 if c2 == "(" else (-1 if c2 == ")" else 0)
                j += 1
            if (inner := cmd[i + 2 : (j - 1 if depth == 0 else j)].strip()):
                substs.append(inner)
            buf.append(cmd[i:j])
            i = j
            continue
        if not in_sq and ch == "`":
            j, es2 = i + 1, False
            while j < n:
                if es2:
                    es2 = False
                elif cmd[j] == "\\":
                    es2 = True
                elif cmd[j] == "`":
                    break
                j += 1
            if (inner := cmd[i + 1 : j].strip()):
                substs.append(inner)
            buf.append(cmd[i : min(j + 1, n)])
            i = j + 1
            continue
        if not in_sq and not in_dq and ch in ("\n", "\r", ";", "&", "|", "(", ")"):
            if (seg := "".join(buf).strip()):
                segs.append(seg)
            buf = []
            i += 2 if (ch in ("&", "|") and i + 1 < n and cmd[i + 1] == ch) else 1
            continue
        buf.append(ch)
        i += 1
    if (seg := "".join(buf).strip()):
        segs.append(seg)
    return segs, substs


def _safe_shlex_split(raw: str) -> List[str]:
    try:
        return shlex.split(raw, comments=True)
    except ValueError:
        return raw.split()


def _strip_wrappers(toks: List[str]) -> List[str]:
    while toks:
        t0 = strip_exe_suffix(Path(toks[0]).name.lower())
        if "=" in toks[0] and not toks[0].startswith("-"):
            toks = toks[1:]
            continue
        if t0 not in ("sudo", "env", "command", "nohup", "nice", "time", "timeout", "doas"):
            break
        vflags = _WRAPPER_VAL_FLAGS.get(t0, frozenset())
        toks = toks[1:]
        while toks and toks[0].startswith("-"):
            fl = toks[0]
            toks = toks[1:]
            if fl == "--":
                break
            if t0 == "env":
                s_val: Optional[str] = None
                if fl in ("-S", "--split-string") and toks:
                    s_val, toks = toks[0], toks[1:]
                elif fl.startswith("-S") and len(fl) > 2:
                    s_val = fl[2:]
                elif fl.startswith("--split-string="):
                    s_val = fl.split("=", 1)[1]
                if s_val is not None:
                    toks = _safe_shlex_split(s_val) + toks
                    break
            if fl in vflags and toks:
                toks = toks[1:]
        if t0 == "timeout" and toks and re.match(r"^\d+(?:\.\d+)?[smhd]?$", toks[0]):
            toks = toks[1:]
    return toks


def _extract_shell_c_payload(args: Sequence[str], exe: str = "") -> Optional[str]:
    if exe == "cmd":
        for i, a in enumerate(args):
            if a.lower() in ("/c", "/k") and i + 1 < len(args):
                return " ".join(args[i + 1 :])
        return None
    if exe in ("powershell", "pwsh"):
        for i, a in enumerate(args):
            if a.lower() in ("-c", "-command") and i + 1 < len(args):
                return " ".join(args[i + 1 :])
        return None
    saw_c, i = False, 0
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            break
        if a in ("-o", "+o"):
            i += 2
            continue
        if a.startswith("-") and a != "-":
            if a == "-c" or (not a.startswith("--") and "c" in a[1:]):
                saw_c = True
            i += 1
            continue
        if a.startswith("+") and len(a) > 1:
            i += 1
            continue
        break
    return args[i] if (saw_c and i < len(args)) else None


def _is_git_protected_force_push(args: Sequence[str]) -> bool:
    i, sub, rest = 0, "", []
    while i < len(args):
        a = args[i]
        if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--exec-path", "--super-prefix"):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        sub, rest = a.lower(), list(args[i + 1 :])
        break
    if sub != "push":
        return False
    if "--mirror" in rest:
        return True
    has_force = any(
        a in ("--force", "--force-with-lease", "--force-if-includes")
        or a.startswith("--force-with-lease=")
        or (a.startswith("-") and not a.startswith("--") and "f" in a[1:])
        for a in rest
    )
    has_delete = any(a == "--delete" or (a.startswith("-") and not a.startswith("--") and "d" in a[1:]) for a in rest)
    has_repo, pos, j = False, [], 0
    while j < len(rest):
        a = rest[j]
        if a == "--":
            pos.extend(rest[j + 1 :])
            break
        if a.startswith("--repo="):
            has_repo, j = True, j + 1
            continue
        if a == "--repo":
            has_repo, j = True, j + 2
            continue
        if a in ("-o", "--push-option", "--receive-pack", "--exec"):
            j += 2
            continue
        if a.startswith("-"):
            j += 1
            continue
        pos.append(a)
        j += 1
    refs = pos if has_repo else (pos[1:] if len(pos) >= 2 else [a for a in pos if a.startswith(("+", ":")) or ":" in a])
    if has_force and ("--all" in rest or not refs):
        return True
    for ref in refs:
        rl = ref.lower()
        if rl in (":", "+:", ":+"):
            return True
        if rl.startswith(":") and (rl[1:].removeprefix("refs/heads/") in _PROTECTED_BRANCHES or rl[1:].removeprefix("refs/heads/").startswith("release/")):
            return True
        dst = rl.split(":", 1)[1] if ":" in rl else rl
        is_plus = rl.startswith("+") or (":" in rl and rl.split(":", 1)[1].startswith("+"))
        dst_clean = dst.lstrip("+").removeprefix("refs/heads/")
        is_prot = dst_clean in _PROTECTED_BRANCHES or dst_clean.startswith("release/") or dst_clean in ("head", "@")
        if is_prot and (has_force or has_delete or is_plus):
            return True
    return False


def check_interactive_redline_cmd(cmd: str, _depth: int = 0) -> Optional[str]:
    if _FORK_BOMB_RE.search(cmd):
        return "PHYSICAL_RED_LINE_FORBIDDEN: fork bomb blocked"
    if _SQL_DROP_RE.search(cmd):
        return f"PHYSICAL_RED_LINE_FORBIDDEN: destructive SQL DROP blocked ({cmd[:80]})"
    raw_segs, substs = _split_unquoted_and_substs(cmd)
    if _depth < 3:
        for sub in substs:
            if sub_err := check_interactive_redline_cmd(sub, _depth + 1):
                return sub_err
    for raw in raw_segs:
        toks = _strip_wrappers(_safe_shlex_split(raw))
        if not toks:
            continue
        exe, args = strip_exe_suffix(Path(toks[0]).name.lower()), toks[1:]
        if _depth < 3 and exe == "eval" and args:
            if sub_err := check_interactive_redline_cmd(" ".join(args), _depth + 1):
                return sub_err
        if _depth < 3 and exe in _SHELL_INTERPS and (payload := _extract_shell_c_payload(args, exe=exe)):
            if sub_err := check_interactive_redline_cmd(payload, _depth + 1):
                return sub_err
        if exe in ("shutdown", "reboot", "poweroff", "halt") or exe.startswith("mkfs"):
            return f"PHYSICAL_RED_LINE_FORBIDDEN: destructive host command '{exe}' blocked"
        if exe == "dd" and any(a.lower().startswith("of=/dev/") for a in args):
            return f"PHYSICAL_RED_LINE_FORBIDDEN: raw device write '{cmd[:80]}' blocked"
        if exe == "chmod":
            has_rec = any(a == "--recursive" or (a.startswith("-") and not a.startswith("--") and "R" in a[1:]) for a in args)
            has_777 = any(a in ("777", "0777", "a+rwx", "ugo+rwx", "a=rwx", "ugo=rwx") for a in args)
            if has_rec and has_777 and any(a in ("/", "/*") for a in args):
                return "PHYSICAL_RED_LINE_FORBIDDEN: recursive root chmod blocked"
        if exe == "rm":
            fls = [a for a in args if a.startswith("-") and a != "--"]
            has_r = any(a == "--recursive" or (not a.startswith("--") and ("r" in a.lower())) for a in fls)
            tgts = [a.replace("\\", "/").lower() for a in args if a != "--" and not a.startswith("-")]
            norm_tgts = [posixpath.normpath(t) if t.startswith("/") else t.rstrip("/") for t in tgts]
            if has_r and any(t in _ROOT_RM_TARGETS or nt in _ROOT_RM_TARGETS or re.match(r"\A[a-z]:/?\*?\Z", t) or t.startswith(("~/*", "$home/*", "${home}/*", "%userprofile%/*")) for t, nt in zip(tgts, norm_tgts)):
                return f"PHYSICAL_RED_LINE_FORBIDDEN: destructive root/home rm blocked ({cmd[:80]})"
        if exe == "git" and _is_git_protected_force_push(args):
            return f"PHYSICAL_RED_LINE_FORBIDDEN: force-push/delete on protected branch blocked ({cmd[:80]})"
    return None

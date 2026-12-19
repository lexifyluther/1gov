"""Shared stdlib discovery, .gitignore, BOM/binary reading & cache for 1gov-explore (adapted from repomix & graphify, MIT — see THIRD_PARTY_NOTICES.md)."""
from __future__ import annotations

import contextlib, fnmatch, json, os, posixpath, re, shlex, time, unicodedata
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from onegov.glob_algebra import glob_match

MAX_FILE_BYTES = 2 * 1024 * 1024
RACY_WINDOW_NS = 2_000_000_000
DEFAULT_IGNORE_DIRS: Set[str] = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "jspm_packages", "vendor",
    ".bundle", ".gradle", "target", "dist", "build", "out", ".next", ".nuxt", ".svelte-kit",
    ".turbo", ".angular", ".serverless", ".fusebox", ".dynamodb", ".terraform",
    "__pycache__", "venv", ".venv", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox",
    ".nox", ".eggs", ".ipynb_checkpoints", ".parcel-cache", ".rollup.cache", ".webpack.cache",
    ".sass-cache", ".cache", ".npm", ".yarn", ".idea", ".vscode", "coverage", "lib-cov",
    ".nyc_output", "lcov-report", "__snapshots__", "storybook-static", ".worktrees",
    "tmp", "temp", "logs", "pids", "graphify-out", ".graphify", ".obsidian",
    ".1gov", ".1gov-runtime", ".specify", ".claude", ".cursor", ".codex", ".gemini", ".agents", ".opencode",
}
DEFAULT_IGNORE_FILES: Set[str] = {
    ".DS_Store", "Thumbs.db", ".hgignore", ".eslintcache", ".lock-wscript", ".node_repl_history",
    ".yarn-integrity", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock",
    "Pipfile.lock", "poetry.lock", "uv.lock", "Cargo.lock", "Cargo.toml.orig", "composer.lock",
    "Gemfile.lock", "go.sum", "go.work.sum", "mix.lock", "stack.yaml.lock", "cabal.project.freeze",
    "codemap.json", "codemap.md", "codemap.cache.json", "codemap.bodies.json", "baseline.json",
    "dep-graph.json", "dep-graph.md", "dep-graph.cache.json",
}
DEFAULT_IGNORE_GLOBS = ("*.log", "npm-debug.log*", "yarn-debug.log*", "yarn-error.log*", "*.pid", "*.seed", "*.pid.lock", "*.cache", "*.tgz", "*.swp", "*.swo", "*.swn", "*.bak", "*.pyc", "*.pyo", "*.pyd", "*.rs.bk", "*.egg-info", "*.min.js", "*.min.css", "*.map", "repomix-output.*", "repopack-output.*")
_IGNORE_GLOB_RE = re.compile("|".join(fnmatch.translate(g) for g in DEFAULT_IGNORE_GLOBS))
BINARY_EXTS: Set[str] = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".tif", ".psd", ".heic", ".heif", ".avif", ".icns", ".mp4", ".mov", ".webm", ".mkv", ".avi", ".m4v", ".wmv", ".flv", ".mp3", ".wav", ".m4a", ".ogg", ".flac", ".aac", ".wma", ".opus", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".zst", ".lz4", ".jar", ".war", ".ear", ".whl", ".egg", ".deb", ".rpm", ".dmg", ".iso", ".exe", ".dll", ".so", ".dylib", ".a", ".o", ".obj", ".lib", ".class", ".wasm", ".bin", ".elf", ".pyc", ".pyo", ".pyd", ".beam", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".sqlite", ".sqlite3", ".db", ".mdb", ".parquet", ".avro", ".feather", ".pb", ".onnx", ".pt", ".pth", ".ckpt", ".safetensors", ".gguf"}
CREDENTIAL_DIRS: Set[str] = {".ssh", ".gnupg", ".aws", ".gcloud"}
_SENSITIVE_RE = re.compile(r"(?:^\.(?:env|envrc)(?:\.|$)|\.(?:pem|key|p12|pfx|p8|jks|keystore)$|(?:^|[^A-Za-z0-9])(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)(?:\.pub)?$|^secring(?:\.(?:gpg|pgp))?$|^(\.netrc|\.pgpass|\.htpasswd|\.npmrc|\.pypirc|\.git-credentials|\.boto)$)", re.I)
EXT_TO_LANG: Dict[str, str] = {".py": "python", ".pyw": "python", ".pyi": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript", ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "typescript", ".go": "go", ".rs": "rust", ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".cs": "csharp", ".swift": "swift", ".php": "php", ".rb": "ruby", ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hxx": "cpp", ".sh": "bash", ".bash": "bash", ".zsh": "zsh", ".yaml": "yaml", ".yml": "yaml", ".json": "json", ".jsonc": "json", ".toml": "toml", ".ini": "ini", ".cfg": "ini", ".md": "markdown", ".mdx": "markdown", ".sql": "sql", ".graphql": "graphql", ".gql": "graphql", ".proto": "protobuf", ".html": "html", ".htm": "html", ".css": "css", ".scss": "scss", ".tf": "hcl", ".hcl": "hcl", ".dockerfile": "dockerfile", ".mk": "makefile"}
CODE_EXT_TO_LANG: Dict[str, str] = {".py": "python", ".pyw": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript", ".go": "go", ".rs": "rust", ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hxx": "cpp", ".sh": "shell", ".bash": "shell", ".zsh": "shell"}
SHEBANG_MAP = {"python": "python", "python3": "python", "python2": "python", "node": "javascript", "nodejs": "javascript", "ts-node": "typescript", "bash": "shell", "sh": "shell", "zsh": "shell", "dash": "shell"}
DOC_EXTENSIONS: Set[str] = {".md", ".mdx", ".rst", ".txt"}
TEST_DIRS: Set[str] = {"test", "tests", "__tests__", "__test__", "spec", "specs", "e2e"}
_DATA_URI_B64_RE = re.compile(r"data:([a-zA-Z0-9/\-+]+)((?:;[a-zA-Z0-9\-=]+)*);base64,([A-Za-z0-9+/=]{40,})")
_STANDALONE_B64_RE = re.compile(r"([A-Za-z0-9+/]{256,}={0,2})")


_PATH_SEC_HINTS = ("-----begin ", "a3t", "akia", "asia", "agpa", "aida", "aroa", "aipa", "anpa", "anva", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "sk_", "pk_", "rk_", "sk-", "xox", "aiza", "npm_", "pypi-", "eyj", "://", "bearer", "key", "secret", "token", "password", "passwd")


def redact_path_fast(raw: str) -> str:
    low = raw.lower()
    if not raw.isascii() or any(h in low for h in _PATH_SEC_HINTS):
        from onegov.common import redact_secrets
        return redact_secrets(raw)[0]
    return raw


def portable_root_label(root: Path) -> str:
    return root.resolve().name or str(root)


def language_from_path(rel_posix: str) -> str:
    lo = rel_posix.rsplit("/", 1)[-1].lower()
    return "dockerfile" if lo in ("dockerfile", "containerfile") else ("makefile" if lo in ("makefile", "gnumakefile") else EXT_TO_LANG.get(Path(lo).suffix, ""))


def is_test_path(rel_posix: str) -> bool:
    parts = [p.lower() for p in rel_posix.split("/")]
    return any(p in TEST_DIRS for p in parts[:-1]) or parts[-1].startswith("test_") or parts[-1].endswith(("_test.py", "_test.go")) or bool(re.search(r"\.(test|spec)\.[a-z0-9]+$", parts[-1]))


def is_sensitive_path(rel_parts: Tuple[str, ...]) -> bool:
    if len(rel_parts) > 1 and any(p.lower() in CREDENTIAL_DIRS for p in rel_parts[:-1]):
        return True
    name = rel_parts[-1]
    if name.lower().endswith((".example", ".sample", ".template", ".dist")) and re.match(r"^\.(env|envrc)\.", name.lower()):
        return False
    return bool(_SENSITIVE_RE.search(name))


def truncate_base64(text: str) -> str:
    out = _DATA_URI_B64_RE.sub(lambda m: f"data:{m.group(1)}{m.group(2) or ''};base64,{m.group(3)[:32]}...", text) if ";base64," in text else text
    if len(out) >= 256:
        def _rep(m: re.Match) -> str:
            v = m.group(1)
            if len(set(v)) >= 10 and any(c.isdigit() for c in v) and (1 + int(any("A" <= c <= "Z" for c in v)) + int(any("a" <= c <= "z" for c in v)) + int(("+" in v) or ("/" in v))) >= 3:
                return f"{v[:32]}...[BASE64_TRUNCATED]"
            return m.group(0)
        out = _STANDALONE_B64_RE.sub(_rep, out)
    return out


class GitIgnoreMatcher:
    def __init__(self, root: Path, *, preload: bool = True) -> None:
        self.root, self.rules, self._loaded = Path(os.path.realpath(str(root))), [], set()
        if preload:
            self.load_dir(self.root, "")

    def load_dir(self, dir_path: Path, rel_dir: str) -> None:
        if rel_dir in self._loaded or not (dir_path / ".gitignore").is_file():
            self._loaded.add(rel_dir)
            return
        self._loaded.add(rel_dir)
        with contextlib.suppress(OSError):
            for raw in (dir_path / ".gitignore").read_text(encoding="utf-8", errors="ignore").splitlines():
                ln = unicodedata.normalize("NFC", re.sub(r"(?<!\\) +$", "", re.sub(r"\s+#+[^\\].*$", "", raw.rstrip("\r\n").lstrip()).replace("\\#", "#")))
                if not ln or ln.startswith("#"):
                    continue
                neg = ln.startswith("!")
                body = ln[1:] if neg else ln
                stripped = body.strip("/")
                if stripped:
                    self.rules.append((rel_dir, neg, body.endswith("/"), "/" in body.rstrip("/"), stripped))

    def is_ignored(self, rel_posix: str, is_dir: bool) -> bool:
        if not self.rules:
            return False
        rel_nfc = rel_posix if rel_posix.isascii() else unicodedata.normalize("NFC", rel_posix)
        base, ignored = rel_nfc.rsplit("/", 1)[-1], False
        for anchor, neg, dir_only, path_rel, pat in self.rules:
            sub = rel_nfc[len(anchor) + 1 :] if (anchor and rel_nfc.startswith(anchor + "/")) else ("" if anchor else rel_nfc)
            if not sub or (dir_only and not is_dir):
                continue
            if glob_match(sub, pat) if path_rel else fnmatch.fnmatchcase(base, pat):
                ignored = not neg
        return ignored


def read_text_file(path: Path, max_bytes: int = MAX_FILE_BYTES, st: Optional[os.stat_result] = None) -> Tuple[Optional[str], Optional[bytes], Optional[str]]:
    if path.suffix.lower() in BINARY_EXTS:
        return None, None, "binary_extension"
    try:
        sz = st.st_size if st is not None else path.stat().st_size
        if sz > max_bytes:
            return None, None, "size_limit"
        raw = path.read_bytes()
    except OSError:
        return None, None, "read_error"
    from onegov.common import decode_bytes_with_bom
    text = decode_bytes_with_bom(raw)
    if text is None:
        return None, None, "binary_content"
    return text, raw, None


def _scandir_repo(repo: Path, out_dir: Path) -> List[Tuple[str, os.DirEntry]]:
    repo_real = os.path.realpath(str(repo))
    out_real = os.path.normcase(os.path.realpath(str(out_dir)))
    is_junc = getattr(os.path, "isjunction", lambda _: False)
    matcher = GitIgnoreMatcher(Path(repo_real), preload=False)
    items: List[Tuple[str, os.DirEntry]] = []
    stack: List[Tuple[str, str]] = [(repo_real, "")]
    while stack:
        cur_dir, rdir = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                raw_entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        if any(e.name == ".gitignore" and not e.is_symlink() and not is_junc(e.path) and e.is_file(follow_symlinks=False) for e in raw_entries):
            matcher.load_dir(Path(cur_dir), rdir)
        subdirs: List[Tuple[str, str]] = []
        for entry in raw_entries:
            nm = entry.name
            if entry.is_symlink() or is_junc(entry.path):
                continue
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if is_dir:
                if nm in DEFAULT_IGNORE_DIRS or nm.endswith(".egg-info") or nm.lower() in CREDENTIAL_DIRS or os.path.normcase(entry.path) == out_real:
                    continue
                rel_d = f"{rdir}/{nm}" if rdir else nm
                if not matcher.is_ignored(rel_d, True):
                    subdirs.append((entry.path, rel_d))
            else:
                rel_f = f"{rdir}/{nm}" if rdir else nm
                if not matcher.is_ignored(rel_f, False):
                    items.append((rel_f, entry))
        for sub in reversed(subdirs):
            stack.append(sub)
    return items


def discover_files_with_stat(repo: Path, out_dir: Path) -> Tuple[List[Tuple[str, Path, os.stat_result]], List[str]]:
    files: List[Tuple[str, Path, os.stat_result]] = []
    sens: List[str] = []
    for rel, entry in _scandir_repo(repo, out_dir):
        nm = entry.name
        if nm in DEFAULT_IGNORE_FILES or _IGNORE_GLOB_RE.match(nm):
            continue
        if is_sensitive_path(tuple(rel.split("/"))):
            sens.append(rel)
            continue
        with contextlib.suppress(OSError):
            files.append((rel, Path(entry.path), entry.stat(follow_symlinks=False)))
    return files, sens


def discover_files(repo: Path, out_dir: Path) -> Tuple[List[Path], List[str]]:
    items, sens = discover_files_with_stat(repo, out_dir)
    return [fp for _, fp, _ in items], sens


def _shebang_lang(path: Path) -> Optional[str]:
    try:
        with path.open("rb") as fh:
            head = fh.read(256)
    except OSError:
        return None
    if not head.startswith(b"#!") or b"\x00" in head:
        return None
    line = head.split(b"\n", 1)[0].decode("utf-8", errors="ignore")[2:].strip()
    try:
        parts = shlex.split(line)
    except ValueError:
        parts = line.split()
    if not parts:
        return None
    interp = Path(parts[0]).name
    if interp == "env":
        interp = next((Path(t).name for t in parts[1:] if not t.startswith("-") and "=" not in t), interp)
    m = re.fullmatch(r"([A-Za-z]+)(\d+)(?:\.\d+)*", interp)
    return next((SHEBANG_MAP[c] for c in ((m.group(1) + m.group(2), m.group(1)) if m else (interp,)) if c in SHEBANG_MAP), None)


def discover_code_files_with_stat(repo: Path, out_dir: Path) -> Dict[str, Tuple[Path, str, os.stat_result]]:
    res: Dict[str, Tuple[Path, str, os.stat_result]] = {}
    for rel, entry in _scandir_repo(repo, out_dir):
        if is_sensitive_path(tuple(rel.split("/"))):
            continue
        nm = entry.name
        dot = nm.rfind(".")
        ext = nm[dot:].lower() if dot > 0 else ""
        lang = CODE_EXT_TO_LANG.get(ext)
        if not lang and ext:
            continue
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if st.st_size > MAX_FILE_BYTES:
            continue
        fp = Path(entry.path)
        if not lang and st.st_size >= 4:
            lang = _shebang_lang(fp)
        if lang:
            res[rel] = (fp, lang, st)
    return res


def discover_code_files(repo: Path, out_dir: Path) -> Dict[str, Tuple[Path, str]]:
    return {rel: (fp, lang) for rel, (fp, lang, _) in discover_code_files_with_stat(repo, out_dir).items()}


def _load_jsonc(path: Path) -> Optional[Dict[str, Any]]:
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore")
        try:
            d = json.loads(raw)
        except ValueError:
            stripped = re.sub(r'"(?:\\.|[^"\\])*"|/\*.*?\*/|//[^\n]*', lambda m: m.group(0) if m.group(0).startswith('"') else "", raw, flags=re.S)
            d = json.loads(re.sub(r",(\s*[}\]])", r"\1", stripped))
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def load_tsconfig_context(repo: Path) -> Tuple[Optional[str], Dict[str, List[str]]]:
    for name in ("tsconfig.json", "tsconfig.app.json", "jsconfig.json"):
        d = _load_jsonc(repo / name) if (repo / name).is_file() else None
        co = d.get("compilerOptions") if isinstance(d, dict) and isinstance(d.get("compilerOptions"), dict) else None
        if not co:
            continue
        bu = co.get("baseUrl").strip("./") if isinstance(co.get("baseUrl"), str) and co["baseUrl"].strip() else None
        al = {k: [t for t in v if isinstance(t, str) and t] for k, v in (co.get("paths") or {}).items() if isinstance(k, str) and isinstance(v, list) and any(isinstance(t, str) and t for t in v)} if isinstance(co.get("paths"), dict) else {}
        if bu or al:
            return bu, al
    return None, {}


def load_go_module_path(repo: Path) -> Optional[str]:
    gm = repo / "go.mod"
    if gm.is_file():
        with contextlib.suppress(OSError):
            for ln in gm.read_text(encoding="utf-8", errors="ignore").splitlines():
                m = re.match(r"^\s*module\s+(\S+)", ln)
                if m:
                    return m.group(1).strip().strip('"')
    return None


def load_manifest_entrypoints(repo: Path, known: Set[str], resolve_js: Callable[[str, Set[str]], Optional[str]]) -> Dict[str, List[str]]:
    found: Dict[str, List[str]] = {}
    add = lambda rel, rsn: found.setdefault(posixpath.normpath(rel).lstrip("./"), []).append(rsn) if posixpath.normpath(rel).lstrip("./") in known else None
    if (repo / "package.json").is_file():
        d = _load_jsonc(repo / "package.json") or {}
        for f in ("main", "module"):
            r = resolve_js(d[f], known) if isinstance(d.get(f), str) else None
            if r:
                add(r, f"package.json:{f}")
        bf = d.get("bin")
        for bn, bv in ({"": bf}.items() if isinstance(bf, str) else (bf.items() if isinstance(bf, dict) else ())):
            r = resolve_js(bv, known) if isinstance(bv, str) else None
            if r:
                add(r, f"package.json:bin.{bn}" if bn else "package.json:bin")
    if (repo / "pyproject.toml").is_file():
        with contextlib.suppress(OSError):
            in_sc = False
            for ln in (repo / "pyproject.toml").read_text(encoding="utf-8", errors="ignore").splitlines():
                s = ln.strip()
                if s.startswith("["):
                    in_sc = s in ("[project.scripts]", "[tool.poetry.scripts]")
                    continue
                if in_sc and "=" in s and not s.startswith("#"):
                    mod = s.split("=", 1)[1].strip().strip("\"'").split(":", 1)[0].strip().replace(".", "/")
                    hit = next((c for c in (f"{mod}.py", f"{mod}/__init__.py", f"src/{mod}.py", f"src/{mod}/__init__.py") if c in known), None)
                    if hit:
                        add(hit, "pyproject.toml:scripts")
    return found


def is_stat_cache_hit(cached: Optional[Dict[str, Any]], st: os.stat_result, saved_at_ns: int) -> bool:
    if not cached or saved_at_ns <= 0:
        return False
    cutoff = saved_at_ns - RACY_WINDOW_NS
    return (
        cached.get("mtime_ns") == st.st_mtime_ns
        and cached.get("ctime_ns") == st.st_ctime_ns
        and cached.get("size_bytes") == st.st_size
        and st.st_mtime_ns < cutoff
        and st.st_ctime_ns < cutoff
    )


def load_json_cache_envelope(path: Path, ver: int) -> Tuple[Dict[str, Dict[str, Any]], int, Dict[str, Any]]:
    if not path.is_file() or path.is_symlink():
        return {}, 0, {}
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(d, dict) and d.get("cache_schema_version") == ver and isinstance(d.get("entries"), dict):
            raw_ts = d.get("saved_at_ns", 0)
            saved_ns = int(raw_ts) if isinstance(raw_ts, int) and not isinstance(raw_ts, bool) and raw_ts > 0 else 0
            meta = d["meta"] if isinstance(d.get("meta"), dict) else {}
            return d["entries"], saved_ns, meta
        return {}, 0, {}
    except (OSError, ValueError):
        return {}, 0, {}


def load_json_cache_v2(path: Path, ver: int) -> Tuple[Dict[str, Dict[str, Any]], int]:
    entries, saved_ns, _ = load_json_cache_envelope(path, ver)
    return entries, saved_ns


def load_json_cache(path: Path, ver: int) -> Dict[str, Dict[str, Any]]:
    return load_json_cache_v2(path, ver)[0]


def atomic_write_json(path: Path, data: Any, *, secret_policy: str = "reject") -> None:
    from onegov.common import atomic_write_json as _awj
    _awj(path, data, secret_policy=secret_policy)


def atomic_write_text(path: Path, text: str, mode: Optional[int] = None, *, secret_policy: str = "reject") -> None:
    from onegov.common import atomic_write_text as _awt
    _awt(path, text, mode=mode, secret_policy=secret_policy)


def write_pre_redacted_json(path: Path, payload: Dict[str, Any]) -> None:
    try:
        atomic_write_text(path, json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n", secret_policy="reject")
    except ValueError:
        atomic_write_json(path, payload, secret_policy="redact")


def save_json_cache(
    path: Path, entries: Dict[str, Dict[str, Any]], ver: int,
    *, saved_at_ns: Optional[int] = None, meta: Optional[Dict[str, Any]] = None,
) -> int:
    from onegov.common import utc_now_iso
    ts_ns = time.time_ns() if saved_at_ns is None else int(saved_at_ns)
    env: Dict[str, Any] = {"cache_schema_version": ver, "saved_at_ns": ts_ns, "updated_at_utc": utc_now_iso(), "entries": entries}
    if meta is not None:
        env["meta"] = meta
    write_pre_redacted_json(path, env)
    return ts_ns


__all__ = [
    "BINARY_EXTS", "DOC_EXTENSIONS", "MAX_FILE_BYTES", "RACY_WINDOW_NS", "portable_root_label", "redact_path_fast",
    "language_from_path", "is_sensitive_path", "is_stat_cache_hit", "is_test_path", "truncate_base64",
    "read_text_file", "discover_files", "discover_files_with_stat", "discover_code_files", "discover_code_files_with_stat",
    "load_tsconfig_context", "load_go_module_path", "load_manifest_entrypoints",
    "load_json_cache", "load_json_cache_v2", "load_json_cache_envelope", "save_json_cache",
    "write_pre_redacted_json", "atomic_write_json", "atomic_write_text",
]

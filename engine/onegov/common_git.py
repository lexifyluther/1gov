from __future__ import annotations

import contextlib, hashlib, json, os, re, stat, subprocess, threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from onegov.glob_algebra import glob_is_subset
from onegov.platform_compat import devnull_path, safe_home_dir
from onegov.targets import has_git_dir_part, is_protected_governance_ancestor, is_protected_governance_rel, path_is_within

try:
    from onegov.roles_session import (
        SessionKind, classify_session, effective_session_role_env, is_agent_session_env, normalize_role_id,
    )
except ModuleNotFoundError:
    SessionKind: Any = None
    classify_session: Any = None
    def normalize_role_id(raw: Optional[str]) -> str:
        s = (raw or "").strip().lower()
        while s.startswith("1gov-") and len(s) > 5:
            s = s[5:]
        return s
    def is_agent_session_env(env: Optional[Dict[str, str]] = None, explicit_role: Optional[str] = None) -> bool:
        src = os.environ if env is None else env
        sess, role = (src.get("ONEGOV_AGENT_SESSION") or "").strip().lower(), normalize_role_id(explicit_role or src.get("ONEGOV_ROLE"))
        return (sess not in ("", "0", "false", "no", "off")) or (bool(role) and role != "owner")
    def effective_session_role_env(env: Optional[Dict[str, str]] = None, explicit_role: Optional[str] = None) -> Optional[str]:
        src = os.environ if env is None else env
        r = normalize_role_id(explicit_role or src.get("ONEGOV_ROLE"))
        return (r if r and r != "owner" else None) or ("scout" if is_agent_session_env(src, explicit_role) else None)

SAFE_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_GIT_DANGEROUS_ENV_KEYS: Tuple[str, ...] = (
    "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_CONFIG", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_OBJECT_DIRECTORY", "GIT_GRAFT_FILE", "GIT_REPLACE_REF_BASE", "GIT_NO_REPLACE_OBJECTS",
    "GIT_EXTERNAL_DIFF", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_TEMPLATE_DIR",
    "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
    "GIT_PAGER", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_PROXY_COMMAND",
)
_DEVNULL = devnull_path()
_GIT_SAFE_CONFIG_FLAGS: Tuple[str, ...] = (
    "--no-pager", "-c", "core.quotePath=false", "-c", "core.fsmonitor=false", "-c", "core.pager=cat",
    "-c", f"core.hooksPath={_DEVNULL}", "-c", f"core.excludesFile={_DEVNULL}", "-c", f"core.attributesFile={_DEVNULL}",
    "-c", "protocol.ext.allow=never", "-c", "color.ui=false", "-c", "color.diff=false", "-c", "color.status=false",
    "-c", "diff.relative=false", "-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false", "-c", "diff.srcPrefix=a/", "-c", "diff.dstPrefix=b/",
)

def is_agent_session() -> bool:
    return is_agent_session_env()
def effective_session_role(explicit: Optional[str] = None) -> Optional[str]:
    return effective_session_role_env(explicit_role=explicit)
def validate_safe_id(value: str, label: str = "id") -> str:
    if not isinstance(value, str) or not SAFE_ID_RE.match(value) or ".." in value:
        raise ValueError(f"INVALID_{label.upper()}: {value!r}")
    return value

def run_git(repo: Path, args: Sequence[str], *, check: bool = False, text: bool = True, input_bytes: Optional[bytes] = None, timeout: int = 30) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in _GIT_DANGEROUS_ENV_KEYS and not k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"})
    eff_args = [args[0], "--no-ext-diff", "--no-textconv", *args[1:]] if (args and args[0] in ("diff", "show", "log")) else list(args)
    cmd_argv = ["git", "-C", str(repo), *_GIT_SAFE_CONFIG_FLAGS, *eff_args]
    try:
        proc = subprocess.run(cmd_argv, input=input_bytes, capture_output=True, encoding="utf-8" if text else None, errors="replace" if text else None, timeout=timeout, check=False, env=env)
    except FileNotFoundError:
        proc = subprocess.CompletedProcess(cmd_argv, 127, "" if text else b"", "git executable not found" if text else b"git executable not found")
    if check and proc.returncode != 0:
        err = proc.stderr if isinstance(proc.stderr, str) else proc.stderr.decode("utf-8", errors="replace")
        raise RuntimeError(f"git {' '.join(args)} failed (exit {proc.returncode}): {err.strip()}")
    return proc

_HEAD_RE = re.compile(r"\A(?:ref:\s*\S+|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\Z")
_NONSTD_CORE_RE = re.compile(r"(?im)(?:\\[ \t\r]*$|^[ \t]*\[[ \t]*include(?:if\b|[ \t]*\])|^[ \t]*worktree\b|^[ \t]*bare[ \t]*(?:[#;\r]|$|=(?![ \t]*(?:false|0|no|off)[ \t]*(?:[#;\r]|$))))")
_GIT_TOPO_LOCK = threading.Lock()
_GIT_TOPO_CACHE: Dict[Tuple[Any, ...], Tuple[Path, Path, Path]] = {}


def _lstat_sig(p: Path) -> Optional[Tuple[int, int, int, int, int]]:
    try:
        st = os.lstat(p)
        return (st.st_mode, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
    except OSError:
        return None


def _valid_standard_common_git(cg: Path, h_sig: Tuple[int, ...], c_sig: Tuple[int, ...]) -> bool:
    o_sig, r_sig = _lstat_sig(cg / "objects"), _lstat_sig(cg / "refs")
    if not (o_sig and stat.S_ISDIR(o_sig[0]) and r_sig and stat.S_ISDIR(r_sig[0]) and h_sig[4] <= 4096 and c_sig[4] <= 262144):
        return False
    try:
        head_txt = (cg / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
        cfg_txt = (cg / "config").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return bool(_HEAD_RE.match(head_txt)) and not _NONSTD_CORE_RE.search(cfg_txt)


def _store_git_topo(ckey: Tuple[Any, ...], res: Tuple[Path, Path, Path]) -> Tuple[Path, Path, Path]:
    with _GIT_TOPO_LOCK:
        if len(_GIT_TOPO_CACHE) >= 256:
            _GIT_TOPO_CACHE.clear()
        _GIT_TOPO_CACHE[ckey] = res
    return res


def _resolve_linked_wt_topo(cur: Path, dg_sig: Tuple[int, ...]) -> Optional[Tuple[Path, Path, Path]]:
    try:
        raw = (cur / ".git").read_text(encoding="utf-8", errors="replace").rstrip("\r\n")
    except OSError:
        return None
    if not raw.startswith("gitdir:") or not (gds := raw[7:].lstrip(" \t")):
        return None
    gd_cand = Path(gds) if Path(gds).is_absolute() else (cur / gds)
    if gd_cand.is_symlink() or gd_cand.parent.is_symlink():
        return None
    gd = Path(os.path.realpath(str(gd_cand)))
    gd_sig, gh_sig, gb_sig, cd_sig = _lstat_sig(gd), _lstat_sig(gd / "HEAD"), _lstat_sig(gd / "gitdir"), _lstat_sig(gd / "commondir")
    if not (gd_sig and stat.S_ISDIR(gd_sig[0]) and gd.parent.name == "worktrees" and gh_sig and stat.S_ISREG(gh_sig[0]) and gh_sig[4] <= 4096 and gb_sig and stat.S_ISREG(gb_sig[0]) and gb_sig[4] <= 4096):
        return None
    if cd_sig is not None and (not stat.S_ISREG(cd_sig[0]) or cd_sig[4] > 4096):
        return None
    try:
        cd_txt = (gd / "commondir").read_text(encoding="utf-8", errors="replace").strip() if cd_sig is not None else "../.."
        if not cd_txt:
            return None
        cg_cand = Path(os.path.normpath(str(Path(cd_txt) if Path(cd_txt).is_absolute() else (gd / cd_txt))))
        if cg_cand.is_symlink():
            return None
        cg = Path(os.path.realpath(str(cg_cand)))
    except OSError:
        return None
    if cg != Path(os.path.realpath(str(gd.parent.parent))) or cg.name != ".git":
        return None
    main_root = cg.parent
    mcg_sig, mh_sig, mc_sig = _lstat_sig(main_root / ".git"), _lstat_sig(cg / "HEAD"), _lstat_sig(cg / "config")
    if not (mcg_sig and stat.S_ISDIR(mcg_sig[0]) and mh_sig and stat.S_ISREG(mh_sig[0]) and mc_sig and stat.S_ISREG(mc_sig[0])):
        return None
    ckey = ("wt", str(cur), dg_sig, gh_sig, gb_sig, cd_sig, mcg_sig, mh_sig, mc_sig)
    with _GIT_TOPO_LOCK:
        if (hit := _GIT_TOPO_CACHE.get(ckey)) is not None:
            return hit
    try:
        bt = (gd / "gitdir").read_text(encoding="utf-8", errors="replace").rstrip("\r\n")
        gh_txt = (gd / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    back_real = os.path.realpath(str(Path(bt) if Path(bt).is_absolute() else (gd / bt))) if bt else ""
    if back_real != os.path.realpath(str(cur / ".git")) or not _HEAD_RE.match(gh_txt) or not _valid_standard_common_git(cg, mh_sig, mc_sig):
        return None
    return _store_git_topo(ckey, (cur, main_root, cg))


def _fast_git_topology(start_dir: Path) -> Optional[Tuple[Optional[Path], Optional[Path], Optional[Path]]]:
    if os.environ.get("GIT_CEILING_DIRECTORIES") or os.environ.get("GIT_DISCOVERY_ACROSS_FILESYSTEM"):
        return None
    start_real = Path(os.path.realpath(str(start_dir)))
    if not start_real.is_dir() or has_git_dir_part(start_real):
        return None
    cur = start_real
    while True:
        dg_sig = _lstat_sig(cur / ".git")
        if dg_sig is not None:
            if stat.S_ISDIR(dg_sig[0]):
                cg = cur / ".git"
                h_sig, c_sig = _lstat_sig(cg / "HEAD"), _lstat_sig(cg / "config")
                if not (h_sig and stat.S_ISREG(h_sig[0]) and c_sig and stat.S_ISREG(c_sig[0])):
                    return None
                ckey = ("dir", str(start_real), str(cur), dg_sig, h_sig, c_sig)
                with _GIT_TOPO_LOCK:
                    if (hit := _GIT_TOPO_CACHE.get(ckey)) is not None:
                        return hit
                return _store_git_topo(ckey, (cur, cur, cg)) if _valid_standard_common_git(cg, h_sig, c_sig) else None
            return _resolve_linked_wt_topo(cur, dg_sig) if (stat.S_ISREG(dg_sig[0]) and dg_sig[4] <= 4096) else None
        if _lstat_sig(cur / "HEAD") is not None and _lstat_sig(cur / "config") is not None and _lstat_sig(cur / "objects") is not None:
            return None
        if cur == cur.parent:
            return (None, None, None)
        cur = cur.parent


def _nearest_existing_dir(path: Path) -> Path:
    cand = path
    while not cand.exists() and cand != cand.parent:
        cand = cand.parent
    return cand.parent if cand.is_file() else cand


def is_inside_any_git_repo(path: Path) -> bool:
    p = Path(os.path.realpath(str(path)))
    cand = _nearest_existing_dir(p)
    if has_git_dir_part(p) or has_git_dir_part(cand):
        return True
    if not cand.is_dir():
        return False
    if (topo := _fast_git_topology(cand)) is not None:
        return topo[0] is not None
    return (gt := run_git(cand, ["rev-parse", "--is-inside-work-tree"])).returncode == 0 and (gt.stdout or "").strip() == "true"

def check_agent_out_path(out_path: Path, repo_root: Path) -> Optional[str]:
    if not is_agent_session():
        return None
    out_real = Path(os.path.realpath(str(out_path)))
    if has_git_dir_part(out_real):
        return f"FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: agent cannot write inside '.git' ({out_path}) (LAW-13.1)"
    roots, cand = [Path(os.path.realpath(str(repo_root)))], _nearest_existing_dir(out_real)
    if cand.is_dir():
        if (topo := _fast_git_topology(cand)) is not None:
            roots.extend([Path(os.path.realpath(str(topo[0])))] if topo[0] is not None else [])
        elif (gt := run_git(cand, ["rev-parse", "--show-toplevel"])).returncode == 0 and (gt_top := (gt.stdout or "").rstrip("\r\n")):
            roots.append(Path(os.path.realpath(gt_top)))
    for rr in dict.fromkeys(roots):
        inside, rel = path_is_within(out_real, rr)
        if inside and (not rel or is_protected_governance_rel(rel) or is_protected_governance_ancestor(rel)):
            return "FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: agent cannot overwrite repo root (LAW-13.1)" if not rel else f"FORBIDDEN_PROTECTED_GOVERNANCE_WRITE: agent cannot write '{rel}' (LAW-13.1)"
    return None

def resolve_repo_root(raw: Optional[str]) -> Path:
    orig = Path(raw or ".").expanduser().resolve()
    cand = _nearest_existing_dir(orig)
    while has_git_dir_part(cand) and cand != cand.parent:
        cand = cand.parent
    if cand.is_dir() and (topo := _fast_git_topology(cand)) is not None:
        return topo[0].resolve() if topo[0] is not None else orig
    return Path(p_top).resolve() if (cand.is_dir() and (p := run_git(cand, ["rev-parse", "--show-toplevel"])).returncode == 0 and (p_top := (p.stdout or "").rstrip("\r\n"))) else orig

def resolve_worktree_anchor(repo: Path) -> Tuple[Path, Optional[Path]]:
    repo_real = Path(os.path.realpath(str(repo)))
    if not repo_real.is_dir():
        return repo_real, None
    if (topo := _fast_git_topology(repo_real)) is not None:
        return (topo[1], topo[2]) if (topo[1] is not None and topo[2] is not None) else (repo_real, None)
    cg = run_git(repo_real, ["rev-parse", "--git-common-dir"])
    if cg.returncode != 0 or not (cg_s := (cg.stdout or "").rstrip("\r\n")):
        return repo_real, None
    raw_cg = Path(cg_s)
    common_git = Path(os.path.realpath(str(raw_cg if raw_cg.is_absolute() else (repo_real / raw_cg))))
    wt = run_git(repo_real, ["worktree", "list", "--porcelain"])
    wts = [Path(os.path.realpath(ln[9:].rstrip("\r\n"))) for ln in (wt.stdout or "").splitlines() if ln.startswith("worktree ")] if wt.returncode == 0 else []
    tp = run_git(repo_real, ["rev-parse", "--show-toplevel"])
    top_real = Path(os.path.realpath(tp_s)) if (tp.returncode == 0 and (tp_s := (tp.stdout or "").rstrip("\r\n"))) else repo_real
    return (wts[0], common_git) if (wts and (repo_real in wts or top_real in wts)) else (repo_real, None)

def normalize_spec_key(path: Path, repo: Path) -> str:
    raw_p = Path(path)
    p_real = Path(os.path.realpath(str(raw_p if raw_p.is_absolute() else (Path(repo) / raw_p))))
    inside, rel = path_is_within(p_real, Path(os.path.realpath(str(repo))), strict_allow=True)
    return rel if (inside and rel is not None) else str(p_real)

def resolve_state_dir(repo_root: Path, override: Optional[str] = None) -> Path:
    repo_real = Path(os.path.realpath(str(Path(repo_root).expanduser())))
    anchor_root, _ = resolve_worktree_anchor(repo_real)
    raw_ov = (override or "").rstrip("\r\n")
    raw_ev = os.environ.get("ONEGOV_STATE_DIR", "").rstrip("\r\n")
    chosen = raw_ov if raw_ov.strip() else (raw_ev if raw_ev.strip() else "")
    cand = Path(os.path.realpath(str(Path(chosen).expanduser()))) if chosen else Path(os.path.realpath(str(safe_home_dir() / ".local" / "state" / "1gov" / hashlib.sha256(str(anchor_root).encode("utf-8")).hexdigest()[:12])))
    if has_git_dir_part(cand) or path_is_within(cand, repo_real)[0] or path_is_within(cand, anchor_root)[0]:
        raise ValueError(f"STATE_DIR_INSIDE_REPO_FORBIDDEN (LAW-13.2): '{cand}' inside '{anchor_root}'")
    return cand

def validate_state_dir(state_dir: Path, repo_root: Optional[Path] = None) -> Optional[str]:
    sd = Path(state_dir).resolve()
    if has_git_dir_part(sd) or is_inside_any_git_repo(sd):
        return f"STATE_DIR_INSIDE_REPO_FORBIDDEN: '{sd}' cannot reside inside a git repository (LAW-13.2)"
    return check_agent_out_path(sd, repo_root) if repo_root is not None else None

def resolve_effective_task_scope(state_dir: Path, task_id: str = "", scope_csv: str = "", *, use_env: bool = True) -> Tuple[Optional[str], List[str], List[str]]:
    raw_sc = scope_csv or (os.environ.get("ONEGOV_TASK_SCOPE") or "" if use_env else "")
    t_scope, t_forb, tid = [x.strip() for x in raw_sc.split(",") if x.strip()], [], (task_id or (os.environ.get("ONEGOV_TASK_ID") or "" if use_env else "")).strip()
    if not tid:
        return None, t_scope, t_forb
    try:
        tfp = Path(state_dir) / "tasks" / f"{validate_safe_id(tid, 'task_id')}.json"
    except ValueError as exc:
        return f"INVALID_TASK_ID: {exc}", [], []
    if not tfp.is_file():
        return None, t_scope, t_forb
    try:
        tmeta = json.loads(tfp.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return f"CORRUPT_TASK_METADATA: cannot read {tfp}: {exc}", [], []
    if isinstance(tmeta, dict):
        rec_sc = [str(x).strip() for x in (tmeta.get("effective_write_scope") or []) if str(x).strip()]
        t_forb = [str(x).strip() for x in (tmeta.get("forbidden") or []) if str(x).strip()]
        if rec_sc:
            t_scope = rec_sc if not t_scope else ([p for p in t_scope if any(glob_is_subset(p, r) for r in rec_sc)] or rec_sc)
    return None, t_scope, t_forb

def collect_state_holds(state_dir: Path) -> Dict[str, Any]:
    ids, branches, paths, q_names, tmap, corrupt = set(), set(), set(), set(), {}, []
    def _read_dict(fp: Path, tag: str) -> Optional[Dict[str, Any]]:
        with contextlib.suppress(OSError, json.JSONDecodeError):
            d = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                return d
        if tag:
            corrupt.append(tag)
        return None
    def _idx(d: Dict[str, Any]) -> None:
        tid, br = str(d.get("task_id") or "").strip(), str(d.get("branch") or "").strip()
        if tid:
            ids.add(tid)
        if br and br not in ("HEAD", "unknown"):
            branches.add(br)
            if "/" in br:
                ids.add(br.split("/")[-1])
        paths.update(os.path.realpath(val) for k in ("worktree_path", "worktree", "repo") if (val := str(d.get(k) or "").rstrip("\r\n")) and val.strip())
    for fp in sorted((state_dir / "tasks").glob("*.json")) if (state_dir / "tasks").is_dir() else ():
        if (d := _read_dict(fp, "")) and (wp := str(d.get("worktree_path") or "").rstrip("\r\n")) and wp.strip():
            tmap[os.path.realpath(wp)] = d
    for fp in sorted((state_dir / "inbox").glob("*.json")) if (state_dir / "inbox").is_dir() else ():
        if (d := _read_dict(fp, f"inbox_corrupt:{fp.name}")) is not None and str(d.get("status", "pending")).strip().lower() != "resolved":
            _idx(d)
    for e in sorted((state_dir / "quarantine").iterdir()) if (state_dir / "quarantine").is_dir() else ():
        q_names.add(e.name)
        if e.is_dir() and (e / "manifest.json").is_file() and (d := _read_dict(e / "manifest.json", f"quarantine_corrupt:{e.name}")) is not None:
            _idx(d)
    return {"ids": ids, "branches": branches, "paths": paths, "q_names": q_names, "tmap": tmap, "corrupt": corrupt}

def worktree_is_held(holds: Dict[str, Any], wt_path: str, branch: Optional[str] = None, task_id: Optional[str] = None) -> List[str]:
    if holds["corrupt"]:
        return list(holds["corrupt"])
    wt_real = os.path.realpath(wt_path)
    meta, name = holds["tmap"].get(wt_real, {}), Path(wt_real).name
    br_set = {b for b in ((branch or "").strip(), str(meta.get("branch") or "").strip(), f"1gov/{name}") if b and b not in ("HEAD", "unknown")}
    id_set = {x for x in (name, (task_id or "").strip(), str(meta.get("task_id") or "").strip()) if x} | {b.split("/")[-1] for b in br_set if "/" in b}
    hits = ["inbox_or_quarantine_hold"] if (wt_real in holds["paths"] or (br_set & holds["branches"]) or (id_set & holds["ids"])) else []
    hits.extend(f"quarantine:{q}" for q in sorted(holds["q_names"]) if any(q == cid or q.startswith(cid + "-") for cid in id_set))
    return hits

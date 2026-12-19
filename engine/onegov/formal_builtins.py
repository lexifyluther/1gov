from __future__ import annotations

import collections
import inspect
import itertools
import types
from typing import Any, Dict, Iterable, List, Sequence


_PRIM_TYPES = frozenset({bool, int, float, str, bytes, type(None)})


def _freeze_state(val: Any) -> Any:
    tp = type(val)
    if tp in _PRIM_TYPES:
        return (tp.__name__, val)
    if tp is tuple:
        return ("tuple", tuple((t.__name__, x) if (t := type(x)) in _PRIM_TYPES else _freeze_state(x) for x in val))
    if tp is list:
        return ("list", tuple((t.__name__, x) if (t := type(x)) in _PRIM_TYPES else _freeze_state(x) for x in val))
    if isinstance(val, (bool, int, float, str, bytes, type(None))):
        return (tp.__name__, val)
    if isinstance(val, (tuple, list)):
        return (tp.__name__, tuple(_freeze_state(x) for x in val))
    if isinstance(val, (set, frozenset)):
        return ("set", tuple(sorted((_freeze_state(x) for x in val), key=repr)))
    if isinstance(val, dict):
        return ("dict", tuple(sorted(((_freeze_state(k), _freeze_state(v)) for k, v in val.items()), key=repr)))
    return (tp.__name__, repr(val))


def _unpack_next_states(res: Any, init_is_seq: bool) -> List[Any]:
    if res is None:
        return []
    if isinstance(res, types.GeneratorType) or (isinstance(res, (list, set)) and not init_is_seq):
        return list(res)
    return [res]


def run_builtin_v3_bmc(model: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(model, dict):
        return {"passed": False, "name": "", "error": "FORMAL_V3_INVALID_MODEL: model must be a dict"}
    name = str(model.get("name") or "").strip() or "unnamed_v3_model"
    fail = lambda err, **kw: {"passed": False, "name": name, "error": err, **kw}
    inits, acts, invs, bads = model.get("initial_states"), model.get("actions"), model.get("invariants"), model.get("invalid_states")
    max_s, max_d, allow_dl = int(model.get("max_states", 5000)), int(model.get("max_depth", 32)), bool(model.get("allow_deadlocks", False))
    if not isinstance(inits, (list, tuple)) or not inits or not isinstance(acts, dict) or not acts or not all(callable(v) for v in acts.values()) or not isinstance(invs, dict) or not invs or not all(callable(v) for v in invs.values()):
        return fail(f"FORMAL_V3_INVALID_MODEL: '{name}' requires non-empty initial_states, actions, and invariants")
    if not isinstance(bads, (list, tuple)) or not bads:
        return fail(f"FORMAL_V3_VACUOUS_INVARIANT: '{name}' requires non-empty invalid_states witnesses")
    for inv_name, inv_fn in invs.items():
        if not any(not bool(inv_fn(bs)) for bs in bads):
            return fail(f"FORMAL_V3_VACUOUS_INVARIANT: invariant '{inv_name}' never returned False on invalid_states")
    init_is_seq, queue, visited = isinstance(inits[0], (list, set)), collections.deque(), set()
    for s0 in inits:
        if (k0 := _freeze_state(s0)) not in visited:
            visited.add(k0)
            queue.append((s0, 0, []))
    explored = verified = changed = deadlocks = 0
    truncated = False
    while queue:
        cur_s, depth, trace = queue.popleft()
        cur_k, explored = _freeze_state(cur_s), explored + 1
        for inv_name, inv_fn in invs.items():
            if not bool(inv_fn(cur_s)):
                return fail(f"FORMAL_V3_INVARIANT_VIOLATED: '{inv_name}' failed at depth {depth}", counterexample={"state": repr(cur_s), "trace": trace, "invariant": inv_name}, states_explored=explored, transitions_verified=verified, changed_transitions=changed)
        if depth >= max_d:
            continue
        enabled = 0
        for act_name, act_fn in acts.items():
            for nxt in _unpack_next_states(act_fn(cur_s), init_is_seq):
                enabled, verified, nxt_k = enabled + 1, verified + 1, _freeze_state(nxt)
                changed += int(nxt_k != cur_k)
                if nxt_k not in visited:
                    if len(visited) >= max_s:
                        truncated = True
                    else:
                        visited.add(nxt_k)
                        queue.append((nxt, depth + 1, [*trace, act_name]))
        if enabled == 0:
            deadlocks += 1
            if not allow_dl:
                return fail(f"FORMAL_V3_DEADLOCK: deadlock at depth {depth}", counterexample={"state": repr(cur_s), "trace": trace}, states_explored=explored, transitions_verified=verified, changed_transitions=changed)
    if truncated:
        return fail(f"FORMAL_V3_TRUNCATED: state space exceeded max_states={max_s} (explored={explored})", states_explored=explored, transitions_verified=verified, changed_transitions=changed, truncated=True)
    if explored < 2 or changed < 1:
        return fail(f"FORMAL_TRIVIAL_SEARCH_SPACE: V3 model '{name}' requires states_explored>=2 and changed_transitions>=1 (got states={explored}, changed={changed})", states_explored=explored, transitions_verified=verified, changed_transitions=changed)
    return {"passed": True, "name": name, "states_explored": explored, "transitions_verified": verified, "changed_transitions": changed, "invariants_checked": len(invs), "invalid_witnesses_checked": len(bads), "deadlocks": deadlocks, "truncated": False}


def _compile_invoker(func: Any) -> Any:
    try:
        params = list(inspect.signature(func).parameters.values())
    except (ValueError, TypeError):
        return lambda pt: func(pt)
    pnames = frozenset(p.name for p in params)
    npos = sum(1 for p in params if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD))
    var_pos = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
    var_kw_only = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params) and npos == 0

    def _inv(pt: Any) -> Any:
        tp = type(pt)
        if tp is dict or isinstance(pt, dict):
            return func(**pt) if ((bool(pt) and pt.keys() <= pnames) or var_kw_only) else func(pt)
        if tp is tuple or isinstance(pt, tuple):
            if npos == 1 and not var_pos and len(pt) != 1:
                return func(pt)
            return func(*pt) if (npos == len(pt) or var_pos) else func(pt)
        return func(pt)

    return _inv


def _invoke_point(func: Any, pt: Any) -> Any:
    return _compile_invoker(func)(pt)


def _expand_v4_domain(domain: Any, bads: Sequence[Any]) -> Iterable[Any]:
    if isinstance(domain, dict):
        keys = list(domain.keys())
        return ({k: v for k, v in zip(keys, combo)} for combo in itertools.product(*(domain[k] for k in keys)))
    seq = list(domain)
    if not seq:
        return ()
    if all(isinstance(ax, (list, set, frozenset, range)) for ax in seq):
        return itertools.product(*seq)
    w0 = bads[0] if bads else None
    return itertools.product(*seq) if (all(isinstance(ax, tuple) for ax in seq) and len(seq) >= 2 and (len(seq) < 4 or (isinstance(w0, tuple) and len(w0) == len(seq) and len(seq) != len(seq[0])))) else seq


def run_builtin_v4_exhaustive(proof: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(proof, dict):
        return {"passed": False, "name": "", "error": "FORMAL_V4_INVALID_PROOF: proof must be a dict"}
    name, kind = str(proof.get("name") or "").strip() or "unnamed_v4_proof", str(proof.get("kind") or "exhaustive").strip().lower()
    fail = lambda err, **kw: {"passed": False, "name": name, "error": err, **kw}
    if kind not in ("exhaustive", "algebraic", "inductive"):
        return fail(f"FORMAL_V4_INVALID_PROOF: invalid kind '{kind}'")
    props = {**({"property_fn": proof["property_fn"]} if callable(proof.get("property_fn")) else {}), **({str(k): v for k, v in proof["axioms"].items() if callable(v)} if isinstance(proof.get("axioms"), dict) else {})}
    dom, bads, fn, max_pts = proof.get("domain"), proof.get("falsifying_inputs"), proof.get("fn"), int(proof.get("max_points", 50000))
    if not props or not isinstance(dom, (list, tuple, dict)) or not dom or (fn is not None and not callable(fn)):
        return fail(f"FORMAL_V4_INVALID_PROOF: '{name}' requires non-empty domain and callable property_fn/axioms")
    if not isinstance(bads, (list, tuple)) or not bads:
        return fail(f"FORMAL_V4_VACUOUS_PROPERTY: '{name}' requires non-empty falsifying_inputs witnesses")
    fn_inv = _compile_invoker(fn) if fn is not None else None
    prop_invs = [(pname, _compile_invoker(pfn)) for pname, pfn in props.items()]
    for pname, pinv in prop_invs:
        if not any(not bool(pinv(bp)) for bp in bads):
            return fail(f"FORMAL_V4_VACUOUS_PROPERTY: property '{pname}' never returned False on falsifying_inputs")
    checked, outputs = 0, set()
    for pt in _expand_v4_domain(dom, bads):
        if (checked := checked + 1) > max_pts:
            return fail(f"FORMAL_V4_DOMAIN_LIMIT_EXCEEDED: exceeded max_points={max_pts}", domain_points_checked=checked)
        if fn_inv is not None:
            outputs.add(_freeze_state(fn_inv(pt)))
        for pname, pinv in prop_invs:
            if not bool(pinv(pt)):
                return fail(f"FORMAL_V4_COUNTEREXAMPLE: property '{pname}' failed on point {pt!r}", counterexample={"point": repr(pt), "property": pname}, domain_points_checked=checked)
    if checked < 4:
        return fail(f"FORMAL_TRIVIAL_SEARCH_SPACE: V4 proof '{name}' requires domain_points_checked>=4 (got {checked})", domain_points_checked=checked)
    if fn is not None and len(outputs) < 2:
        return fail(f"FORMAL_V4_CONSTANT_IMAGE: V4 proof '{name}' fn produced <2 distinct outputs ({len(outputs)})", domain_points_checked=checked, distinct_outputs=len(outputs))
    return {"passed": True, "name": name, "kind": kind, "domain_points_checked": checked, "distinct_outputs": len(outputs) if fn is not None else None, "properties_checked": len(props), "falsifying_witnesses_checked": len(bads)}


__all__ = ["run_builtin_v3_bmc", "run_builtin_v4_exhaustive"]

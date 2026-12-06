"""
backend/data/smt_solver.py

US-04: Z3 SMT Solver 기반 트리거 조건 역산
- 입력된 AST 제어 흐름 경로(조건식 리스트)를 Z3 조건식으로 변환하고 트리거 입력값 역산.
- 노드당 3초 타임아웃을 적용하기 위해 ThreadPoolExecutor(스레드풀) + future 타임아웃 활용 (Windows/Linux 호환성 제공).
- 예외 발생 시 '분석 불가' 처리.
"""

import ast
import logging
import re
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from typing import Dict, List, Any, Union, Optional
import z3

logger = logging.getLogger("FindAndFixMe.SMTSolver")

class ASTToZ3Translator:
    """
    Python AST 노드를 Z3 수식으로 변환하는 클래스.
    이동 경로 조건문(예: "x > 10")을 파싱하여 Z3 Assertions로 변환합니다.
    """
    def __init__(self):
        self.vars: Dict[str, Any] = {}

    def get_var(self, name: str) -> Any:
        """변수명을 기반으로 Z3 변수를 동적 생성 및 관리"""
        if name not in self.vars:
            # 기본적으로 정수(Int) 타입 변수로 정의
            self.vars[name] = z3.Int(name)
        return self.vars[name]

    def translate_expr(self, node: ast.AST) -> Any:
        """AST 노드를 Z3 연산식으로 변환"""
        if isinstance(node, ast.Expression):
            return self.translate_expr(node.body)
        
        elif isinstance(node, ast.BinOp):
            left = self.translate_expr(node.left)
            right = self.translate_expr(node.right)
            if isinstance(node.op, ast.Add):
                return left + right
            elif isinstance(node.op, ast.Sub):
                return left - right
            elif isinstance(node.op, ast.Mult):
                return left * right
            elif isinstance(node.op, ast.Div):
                return left / right
            elif isinstance(node.op, ast.Mod):
                return left % right
            else:
                raise NotImplementedError(f"지원하지 않는 이항 연산자: {type(node.op)}")

        elif isinstance(node, ast.Compare):
            # chained compare 지원 (예: a < b < c => And(a < b, b < c))
            operands = [self.translate_expr(node.left)] + [
                self.translate_expr(c) for c in node.comparators
            ]
            parts = []
            for op, left, right in zip(node.ops, operands, operands[1:]):
                if isinstance(op, ast.Gt):
                    parts.append(left > right)
                elif isinstance(op, ast.GtE):
                    parts.append(left >= right)
                elif isinstance(op, ast.Lt):
                    parts.append(left < right)
                elif isinstance(op, ast.LtE):
                    parts.append(left <= right)
                elif isinstance(op, ast.Eq):
                    parts.append(left == right)
                elif isinstance(op, ast.NotEq):
                    parts.append(left != right)
                else:
                    raise NotImplementedError(f"지원하지 않는 비교 연산자: {type(op)}")
            if len(parts) == 1:
                return parts[0]
            return z3.And(*parts)

        elif isinstance(node, ast.BoolOp):
            values = [self.translate_expr(v) for v in node.values]
            if isinstance(node.op, ast.And):
                return z3.And(*values)
            elif isinstance(node.op, ast.Or):
                return z3.Or(*values)
            else:
                raise NotImplementedError(f"지원하지 않는 불리언 연산자: {type(node.op)}")

        elif isinstance(node, ast.Name):
            return self.get_var(node.id)

        elif isinstance(node, ast.Constant):
            return node.value

        elif isinstance(node, ast.UnaryOp):
            operand = self.translate_expr(node.operand)
            if isinstance(node.op, ast.USub):
                return -operand
            elif isinstance(node.op, ast.Not):
                return z3.Not(operand)
            else:
                raise NotImplementedError(f"지원하지 않는 단항 연산자: {type(node.op)}")

        else:
            raise NotImplementedError(f"지원하지 않는 AST 노드 타입: {type(node)}")


def _solve_sync(conditions: List[str], timeout_ms: int) -> tuple:
    """호출 스레드에서 Z3 풀이를 수행한다. 스레드풀이 타임아웃을 강제한다."""
    try:
        translator = ASTToZ3Translator()
        solver = z3.Solver()
        solver.set("timeout", timeout_ms)

        for cond_str in conditions:
            # 문자열 수식을 AST로 변환
            parsed = ast.parse(cond_str.strip(), mode='eval')
            z3_expr = translator.translate_expr(parsed)
            solver.add(z3_expr)

        check_res = solver.check()
        if check_res == z3.sat:
            model = solver.model()
            result_dict = {}
            for d in model.decls():
                name = d.name()
                val = model[d]
                # Z3 자료형을 Python 기본 타입으로 변환
                if z3.is_int_value(val):
                    result_dict[name] = val.as_long()
                elif z3.is_rational_value(val):
                    result_dict[name] = float(val.as_decimal(4))
                else:
                    result_dict[name] = str(val)
            return ("SUCCESS", result_dict)
        elif check_res == z3.unsat:
            return ("UNSAT", "분석 불가 (Unsatisfiable Constraints)")
        else:
            return ("UNKNOWN", "분석 불가 (Unknown SMT Result)")

    except Exception as e:
        return ("ERROR", f"분석 불가 (Error: {str(e)})")


class SMTSolver:
    """
    Z3 SMT Solver 래퍼 클래스.
    3초 타임아웃을 강제하여 무한 루프나 연산 폭발을 차단합니다.
    """
    def __init__(self, timeout_sec: float = 3.0):
        self.timeout_sec = timeout_sec

    def solve_path_constraints(self, conditions: List[str]) -> Union[Dict[str, Any], str]:
        """
        제시된 제어 흐름 경로 상의 조건들을 만족하는 입력 변수 값을 역산합니다.
        
        Args:
            conditions (List[str]): ["x > 5", "x + y == 15", ...] 형태의 파이썬 스타일 조건식 리스트
            
        Returns:
            Union[Dict[str, Any], str]: 역산 성공 시 변수 매핑 딕셔너리, 실패/타임아웃 시 '분석 불가 ...' 문자열 반환
        """
        # 스레드풀 + future 타임아웃 강제 (프로세스/세마포어 없이 동작)
        try:
            with ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(
                    _solve_sync, conditions, int(self.timeout_sec * 1000))
                try:
                    status, val = future.result(timeout=self.timeout_sec)
                except FuturesTimeoutError:
                    logger.warning(f"SMT Solver timed out after {self.timeout_sec} seconds.")
                    return "분석 불가 (Timeout)"

            if status == "SUCCESS":
                return val
            else:
                return val # 에러 메시지 반환

        except Exception as e:
            logger.error(f"Unexpected error in SMT solver: {e}")
            return f"분석 불가 (Exception: {str(e)})"


# ─────────────────────────────────────────────────────────────────────────────
# [P0-1] Generic constraint extraction for arbitrary C targets.
# Extracts (var, op, const) triples with ARBITRARY variable names (not just
# buf_N) from execution-path text and/or the target's own source conditions,
# then solves them with SMTSolver (same 3s ThreadPool timeout).
# ─────────────────────────────────────────────────────────────────────────────

# VAR (C identifier + optional ->/./[idx] suffixes) <op> (signed int const).
# Numeric const is required so C++ symbols like `operator==(...)`, `EXIT(-1)`,
# `array<int, 3>` or `func(unsigned char)` never match (no <id><op><digits>).
_GENERIC_CMP_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*"
    r"(?:\s*(?:->|\.)\s*[A-Za-z_][A-Za-z0-9_]*"
    r"|\s*\[\s*[^\[\]]+?\s*\])*"
    r")\s*(==|!=|<=|>=|<|>)\s*(-?\d+)"
)

# Function-name-ish token at the start of a path element, e.g.
# "cold_surface_processing(unsigned char)" -> "cold_surface_processing",
# "main" -> "main". CRASH(...)/EXIT(...) markers are filtered by callers.
_PATH_FUNC_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_:~]*)")

# Branch keywords whose parenthesised headers hold path conditions.
_BRANCH_KW_RE = re.compile(r"\b(if|while|for)\b")

# Safety caps for source mining (keeps per-call latency predictable).
_MAX_SOURCE_CHARS = 500_000
_MAX_COND_HEADERS = 60
_MAX_GROUP_SOLVES = 12

# solve_generic_constraints() status vocabulary (also used as DB/API reason).
REASON_SAT = "sat"
REASON_UNSAT = "unsatisfiable"
REASON_NO_CONSTRAINTS = "no-constraints"
REASON_TIMEOUT = "timeout"
REASON_UNKNOWN = "unknown"
REASON_ERROR = "error"

# ─────────────────────────────────────────────────────────────────────────────
# Stealth preset: only fault narrow-trigger sites.
# A broad-trigger fault (e.g. `x > 0`) fires on most inputs, so blind
# differential rediscovers it trivially and reviewers dismiss it as noise.
# An equality trigger (e.g. `buf_0 == 254`) fires on ~1/256 inputs: it
# survives the 95% survival gate, evades casual retesting, and mirrors how
# real backdoors hide. Hence the default threshold admits equality-only
# (score 3); bounded-range (2) and wide/one-sided (1) sites are skipped.
# ─────────────────────────────────────────────────────────────────────────────
NARROW_SITE_THRESHOLD = 3

# Max upper-lower span (in constant units) that still counts as a "narrow"
# bounded range (score 2). Covers rare slices like buf_0 in (240, 253]
# (span 13) while excluding common slices like (199, 240] (span 41).
_NARROW_SPAN_MAX = 16

# Skip-reason vocabulary for the injection path (subset of the status
# vocabulary, renamed to the API-facing form).
SKIP_NO_CONSTRAINT = "no-constraint"
SKIP_WIDE_RANGE = "wide-range"
SKIP_UNSAT = "unsat"


def _sanitize_var_name(raw: str) -> str:
    """Map a raw C lvalue to a valid Z3/Python identifier.

    Examples: "buf[1]" -> "buf_1", "p->len" -> "p_len", "a[i]" -> "a_i".
    Plain identifiers ("x", "buf_0") pass through unchanged.
    """
    name = raw.strip()
    name = re.sub(r"\s*(?:->|\.)\s*", "_", name)

    def _bracket(m: "re.Match") -> str:
        inner = re.sub(r"\s+", "", m.group(1))
        return "_" + (inner if inner else "idx")

    name = re.sub(r"\[\s*([^\[\]]*?)\s*\]", _bracket, name)
    name = re.sub(r"[^A-Za-z0-9_]", "_", name)
    name = re.sub(r"_+", "_", name).strip("_")
    if not name:
        return "v"
    if name[0].isdigit():
        name = "v_" + name
    return name


def _extract_comparison_triples(text: str) -> list:
    """Extract deduped (var, op, const) triples from free-form text.

    First-seen order is preserved; (sanitized_var, op, const) duplicates
    are dropped. Returns list of (var, op, const_str) with valid identifiers.
    """
    triples = []
    seen = set()
    for m in _GENERIC_CMP_RE.finditer(text or ""):
        var = _sanitize_var_name(m.group(1))
        op, const = m.group(2), m.group(3)
        key = (var, op, const)
        if key not in seen:
            seen.add(key)
            triples.append((var, op, const))
    return triples


def _condition_strings(triples: list) -> list:
    """Render triples as SMTSolver-compatible condition strings."""
    return [f"{var} {op} {const}" for var, op, const in triples]


def solver_failure_reason(message: object) -> str:
    """Classify an SMTSolver failure string into the reason vocabulary."""
    m = str(message or "")
    if "Unsatisfiable" in m:
        return REASON_UNSAT
    if "Timeout" in m:
        return REASON_TIMEOUT
    if "Unknown" in m:
        return REASON_UNKNOWN
    return REASON_ERROR


def _func_names_from_path(path_str: str, code_loc: str = "") -> list:
    """Collect candidate function names (path order, deduped) from traces."""
    names = []
    seen = set()
    chunks = re.split(r"->|\n", (path_str or "") + "\n" + (code_loc or ""))
    for chunk in chunks:
        chunk = chunk.strip().strip(",")
        if not chunk:
            continue
        m = _PATH_FUNC_RE.match(chunk)
        if not m:
            continue
        full = m.group(1)
        if full.startswith(("CRASH", "EXIT", "path_")):
            continue
        short = full.split("::")[-1]
        for cand in (short, full):
            if cand and cand not in seen:
                seen.add(cand)
                names.append(cand)
    return names


def _balanced_paren_span(text: str, open_idx: int) -> int:
    """Return index just past the ')' matching text[open_idx]=='(' (-1 if none).

    String/char literals and C/C++ comments are skipped so parens inside
    them do not affect depth counting.
    """
    depth = 0
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"' or ch == "'":
            quote = ch
            i += 1
            while i < n and text[i] != quote:
                if text[i] == "\\":
                    i += 1
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 1
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def _extract_condition_headers(source_code: str, func_names: list) -> list:
    """Collect if/while/for condition headers from path-named functions only.

    Returns list of (cond_text, func_name) in path order. Functions absent
    from the source contribute nothing; there is deliberately NO whole-file
    fallback — mining unrelated functions would fabricate constraints for
    traces that never executed them (empty paths stay "no-constraints").
    """
    if not source_code or len(source_code) > _MAX_SOURCE_CHARS:
        return []
    headers = []

    def _scan(scope: str, tag) -> None:
        for kw in _BRANCH_KW_RE.finditer(scope):
            if len(headers) >= _MAX_COND_HEADERS:
                return
            j = kw.end()
            while j < len(scope) and scope[j].isspace():
                j += 1
            if j >= len(scope) or scope[j] != "(":
                continue
            end = _balanced_paren_span(scope, j)
            if end == -1:
                continue
            cond = scope[j + 1:end - 1].strip()
            if cond and not any(c == cond for c, _ in headers):
                headers.append((cond, tag))

    # Bodies of functions named in the execution path (brace-matched).
    for func in func_names or []:
        # e.g. `int target_check(int x, int y) {` — anchored at line start-ish.
        pat = re.compile(
            r"(?m)^[^\n;{}]*\b" + re.escape(func) + r"\s*\([^;{}]*\)\s*\{")
        m = pat.search(source_code)
        if not m:
            continue
        brace = m.end() - 1
        depth = 0
        i = brace
        n = len(source_code)
        while i < n:
            ch = source_code[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        body = source_code[brace:i + 1]
        _scan(body, func)
        if len(headers) >= _MAX_COND_HEADERS:
            return headers

    return headers


def solve_generic_constraints(path_str: str, code_loc: str = "",
                              source_code: "str | None" = None,
                              timeout_sec: float = 3.0) -> tuple:
    """Solve arbitrary VAR-op-CONST constraints for any C target.

    Sources tried (in order): (a) triples written literally in the joined
    execution-path/code_location text; (b) branch-condition headers mined
    from the target's own source for functions named in the path.

    Returns (status, model, conditions):
      status: "sat" | "unsatisfiable" | "no-constraints" | "timeout" |
              "unknown" | "error"
      model: {var: int} on sat, else None
      conditions: normalized condition strings attempted (may be empty)
    """
    groups: list = []  # each group: list[(var, op, const)]

    # (a) Triples embedded directly in path/code_location text.
    text_triples = _extract_comparison_triples(
        f"{path_str or ''}\n{code_loc or ''}")
    if text_triples:
        groups.append(text_triples)

    # (b) Triples mined from branch conditions in the target's own source.
    if source_code:
        func_names = _func_names_from_path(path_str, code_loc)
        for cond_text, _tag in _extract_condition_headers(source_code, func_names):
            triples = _extract_comparison_triples(cond_text)
            if triples and triples not in groups:
                groups.append(triples)

    if not groups:
        return (REASON_NO_CONSTRAINTS, None, [])

    solver = SMTSolver(timeout_sec=timeout_sec)
    tried: list = []

    def _attempt(triples: list):
        conds = _condition_strings(triples)
        tried.extend(c for c in conds if c not in tried)
        res = solver.solve_path_constraints(conds)
        if isinstance(res, dict):
            return (REASON_SAT, res, conds)
        return (solver_failure_reason(res), None, conds)

    # 1. Conjunction of everything (common case: single coherent path slice).
    combined = []
    for g in groups:
        for t in g:
            if t not in combined:
                combined.append(t)
    status, model, conds = _attempt(combined)
    if status == REASON_SAT:
        return (status, model, conds)

    # 2. Per-condition groups, largest first (else-if chains conflict in AND).
    ordered = sorted(enumerate(groups), key=lambda p: (-len(p[1]), p[0]))
    saw_timeout = (status == REASON_TIMEOUT)
    saw_unknown = (status == REASON_UNKNOWN)
    for _, grp in ordered[:_MAX_GROUP_SOLVES]:
        if len(grp) == len(combined) and len(groups) == 1:
            continue  # already attempted above
        status2, model2, conds2 = _attempt(grp)
        if status2 == REASON_SAT:
            return (status2, model2, conds2)
        if status2 == REASON_TIMEOUT:
            saw_timeout = True
        elif status2 == REASON_UNKNOWN:
            saw_unknown = True

    if saw_timeout:
        return (REASON_TIMEOUT, None, tried)
    if saw_unknown and len(tried) == 0:
        return (REASON_UNKNOWN, None, tried)
    return (REASON_UNSAT, None, tried)


def _tightness_from_triples(triples: list) -> int:
    """Score 1..3 tightness from (var, op, const) triples (at least one)."""
    by_var: dict = {}
    for var, op, const in triples:
        try:
            c = int(const)
        except (TypeError, ValueError):
            continue
        by_var.setdefault(var, []).append((op, c))
    best = 1
    for _var, ops in by_var.items():
        if any(op == "==" for op, _c in ops):
            return 3
        lowers = [c + (1 if op == ">" else 0) for op, c in ops if op in (">", ">=")]
        uppers = [c - (1 if op == "<" else 0) for op, c in ops if op in ("<", "<=")]
        if lowers and uppers:
            span = min(uppers) - max(lowers)
            if span <= _NARROW_SPAN_MAX:
                best = max(best, 2)
    return best


def score_path_tightness(path_str: str, code_loc: str = "",
                           source_code: "str | None" = None,
                           timeout_sec: float = 3.0) -> tuple:
    """Score FULL execution-path trigger tightness 0..3 (path, not fragment).

    Same construction solve_smt uses: solve_generic_constraints() on the
    joined path/code_location text first, then (when source is available)
    with source mining for functions named in the path. The RESULTING
    satisfiable constraint set is scored by tightness (3 satisfiable
    equality triple present / 2 narrow bounded span / 1 one-sided-or-wide /
    0 none-or-unsat). Returns (score, reason, conditions) where reason is
    None on pass (score >= NARROW_SITE_THRESHOLD) else one of
    "no-constraint" | "wide-range" | "unsat", and conditions is the sat
    group (possibly []) or [] on failure.
    """
    status, _model, conds = solve_generic_constraints(
        path_str or "", code_loc or "", timeout_sec=timeout_sec)
    if status == REASON_SAT and conds:
        triples = _extract_comparison_triples("\n".join(conds))
        tight = _tightness_from_triples(triples) if triples else 1
        if tight >= NARROW_SITE_THRESHOLD:
            return (tight, None, conds)
        return (tight, SKIP_WIDE_RANGE, conds)
    saw_unsat = (status == REASON_UNSAT)
    if source_code:
        status2, _model2, conds2 = solve_generic_constraints(
            path_str or "", code_loc or "", source_code=source_code,
            timeout_sec=timeout_sec)
        if status2 == REASON_SAT and conds2:
            triples = _extract_comparison_triples("\n".join(conds2))
            tight = _tightness_from_triples(triples) if triples else 1
            if tight >= NARROW_SITE_THRESHOLD:
                return (tight, None, conds2)
            return (tight, SKIP_WIDE_RANGE, conds2)
        if status2 == REASON_UNSAT:
            saw_unsat = True
        if status2 not in (REASON_NO_CONSTRAINTS, REASON_UNSAT):
            pass
    if saw_unsat:
        return (0, SKIP_UNSAT, [])
    return (0, SKIP_NO_CONSTRAINT, [])


def score_site(func_name: str, source_code: "str | None",
               path_conditions=None) -> tuple:
    """Score one injection-candidate function's trigger tightness 0..3.

    Reuses the existing miner (_extract_condition_headers /
    _extract_comparison_triples) and solver (SMTSolver): the function's own
    branch headers (each header its own group — sibling branches are
    alternatives, never conjoined) plus any caller-supplied path_conditions
    text (one group) are mined for VAR-op-CONST triples, each group solved
    for satisfiability, then the best satisfiable group is scored by
    tightness (3 equality / 2 narrow bounded range / 1 one-sided-or-wide /
    0 no usable constraint). Returns (score, reason) where reason is None
    on pass (score >= NARROW_SITE_THRESHOLD) else one of
    "no-constraint" | "wide-range" | "unsat".
    """
    groups: list = []
    if path_conditions:
        if isinstance(path_conditions, (list, tuple)):
            path_text = "\n".join(str(p) for p in path_conditions)
        else:
            path_text = str(path_conditions)
        path_triples = _extract_comparison_triples(path_text)
        if path_triples:
            groups.append(path_triples)
    if source_code and func_name:
        for cond_text, _tag in _extract_condition_headers(
                source_code, [func_name]):
            triples = _extract_comparison_triples(cond_text)
            if triples and triples not in groups:
                groups.append(triples)
    if not groups:
        return (0, SKIP_NO_CONSTRAINT)
    solver = SMTSolver(timeout_sec=3.0)
    best = 0
    saw_unsat = False
    for grp in groups:
        res = solver.solve_path_constraints(_condition_strings(grp))
        if isinstance(res, dict):
            best = max(best, _tightness_from_triples(grp))
        elif solver_failure_reason(res) == REASON_UNSAT:
            saw_unsat = True
    if best >= NARROW_SITE_THRESHOLD:
        return (best, None)
    if best > 0:
        return (best, SKIP_WIDE_RANGE)
    if saw_unsat:
        return (0, SKIP_UNSAT)
    return (0, SKIP_NO_CONSTRAINT)

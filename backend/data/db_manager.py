import os
import sqlite3
import threading
import hashlib
from contextlib import contextmanager
from typing import Optional, List, Dict, Any

# [수정] 백그라운드 스레드에서 상대 경로를 잃어버리는 현상을 방지하기 위해 절대경로 강제
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DB_PATH = os.path.join(BASE_DIR, "trace_data.sqlite")


def _resolve_db_path(explicit: "str | None" = None) -> str:
    """[2026-12-06 WSL-native DB] SQLite on bind-mount(WAL+virtiofs) 간헐 유실 회피.

    FAF_DB_PATH가 지정되면 그 파일을 정본으로 쓴다 (WSL 네이티브 ext4 권장).
    미지정이면 기존 DB_PATH(프로젝트 루트 trace_data.sqlite) 그대로 — 기존 동작 불변.
    """
    if explicit:
        return explicit
    try:
        _env = os.environ.get("FAF_DB_PATH")
    except Exception:
        _env = None
    return _env or DB_PATH

# ─────────────────────────────────────────────
# [T5] Thread-local connection pool + WAL mode
# ─────────────────────────────────────────────
def _sanitize_db_text(value) -> str:
    """DB TEXT 컬럼용 정화: lone surrogate 등 비-UTF8 시퀀스를 U+FFFD로 치환.

    엔진 출력·원본 파일에 섞인 비-UTF8 바이트가 SELECT 시
    'Could not decode to UTF-8'로 history API 전체를 500으로 만들던 문제를
    쓰기 시점에 원천 차단한다. 파일 읽기 측의 errors=replace/ignore와 같은 방침.
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    return value.encode("utf-8", errors="replace").decode("utf-8", errors="replace")


_thread_local = threading.local()


@contextmanager
def get_db_connection(db_path: str = None):
    """
    [T5] 커넥션 풀링: 스레드별 커넥션을 재사용하여 연결 오버헤드 제거.
    WAL 모드 활성화로 동시 읽기/쓰기 처리량 향상.
    """
    if not hasattr(_thread_local, "conns"):
        _thread_local.conns = {}

    db_path = _resolve_db_path(db_path)

    conn = _thread_local.conns.get(db_path)
    is_new = conn is None

    if is_new:
        conn = sqlite3.connect(db_path, timeout=60.0, check_same_thread=False)
        # 쿼리 결과를 딕셔너리 형태로 접근할 수 있도록 설정
        conn.row_factory = sqlite3.Row
        # WAL 모드: 동시 읽기를 블로킹하지 않음
        conn.execute("PRAGMA journal_mode=WAL;")
        # 바쁜 대기 시간 60초로 확장하여 'database is locked' 예방
        conn.execute("PRAGMA busy_timeout=60000;")
        # 성능-내구성 균형
        conn.execute("PRAGMA synchronous=NORMAL;")
        # 64MB 페이지 캐시
        conn.execute("PRAGMA cache_size=-65536;")
        # FK 제약 활성화
        conn.execute("PRAGMA foreign_keys=ON;")
        _thread_local.conns[db_path] = conn

    try:
        yield conn
    except Exception:
        conn.rollback()
        if is_new:
            _thread_local.conns.pop(db_path, None)
            conn.close()
        raise


class TraceDBManager:
    """
    [T5] SQLite DB 관리자 — WAL 모드 + 스레드-로컬 커넥션 풀링 적용.
    [T7] 트레이스/코너케이스/뮤턴트 INSERT + 무결성 예외 처리 포함.
    """

    def __init__(self, db_path: str = None) -> None:
        self.db_path = _resolve_db_path(db_path)
        self.init_db()

    def init_db(self) -> None:
        with get_db_connection(self.db_path) as conn:
            cursor = conn.cursor()

            # 1. TargetProgram
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS TargetProgram (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_path TEXT NOT NULL,
                    original_code TEXT NOT NULL,
                    binary_path TEXT,
                    afl_binary_path TEXT,
                    source_file_path TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')

            # 2. DynamicTrace — (program_id, input_hash) UNIQUE 로 중복 방지 (T6)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS DynamicTrace (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    program_id INTEGER NOT NULL,
                    input_hash TEXT NOT NULL,
                    raw_input BLOB,
                    source TEXT CHECK(source IN ('afl_queue','afl_crash','afl_hang')),
                    execution_path TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(program_id) REFERENCES TargetProgram(id) ON DELETE CASCADE,
                    UNIQUE(program_id, input_hash)
                )
            ''')

            # 3. CornerCaseNode — 유동적인 코너 케이스 탐지 지원을 위해 CHECK 제약 제거
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS CornerCaseNode (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    trace_id INTEGER NOT NULL,
                    node_type TEXT,
                    exec_frequency REAL,
                    code_location TEXT,
                    FOREIGN KEY(trace_id) REFERENCES DynamicTrace(id) ON DELETE CASCADE
                )
            ''')

            # 4. SMTConstraint — is_solved=1 이면 trigger_input 필수
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS SMTConstraint (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    node_id INTEGER NOT NULL,
                    constraint_expr TEXT,
                    is_solved BOOLEAN DEFAULT 0,
                    trigger_input TEXT,
                    CHECK (is_solved = 0 OR
                           (is_solved = 1 AND trigger_input IS NOT NULL AND trigger_input != '')),
                    FOREIGN KEY(node_id) REFERENCES CornerCaseNode(id) ON DELETE CASCADE
                )
            ''')

            # 5. MutantRecord — 검증 결과 컬럼 포함 (T12)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS MutantRecord (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    program_id INTEGER NOT NULL,
                    node_id INTEGER,
                    injected_pattern_id INTEGER CHECK(injected_pattern_id >= 1),
                    mutated_code TEXT NOT NULL,
                    mutant_binary_path TEXT,
                    survival_rate REAL,
                    llm_score REAL,
                    llm_rationale TEXT,
                    total_execs INTEGER,
                    validated_at TIMESTAMP,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    injected_pattern_name TEXT,
                    FOREIGN KEY(program_id) REFERENCES TargetProgram(id),
                    FOREIGN KEY(node_id) REFERENCES CornerCaseNode(id)
                )
            ''')

            # migration: injected_pattern_id CHECK 제약조건 범위 확장 (1~6 -> >= 1)
            try:
                schema_row = cursor.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='MutantRecord'").fetchone()
                if schema_row is None or schema_row[0] is None:
                    pass
                elif "BETWEEN 1 AND 6" in schema_row[0]:
                    cursor.execute("""
                        CREATE TABLE MutantRecord_migrated (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            program_id INTEGER NOT NULL,
                            node_id INTEGER,
                            injected_pattern_id INTEGER CHECK(injected_pattern_id >= 1),
                            mutated_code TEXT NOT NULL,
                            mutant_binary_path TEXT,
                            survival_rate REAL,
                            llm_score REAL,
                            llm_rationale TEXT,
                            total_execs INTEGER,
                            validated_at TIMESTAMP,
                            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                            injected_pattern_name TEXT,
                            FOREIGN KEY(program_id) REFERENCES TargetProgram(id),
                            FOREIGN KEY(node_id) REFERENCES CornerCaseNode(id)
                        )
                    """)
                    cursor.execute("INSERT INTO MutantRecord_migrated SELECT * FROM MutantRecord")
                    cursor.execute("DROP TABLE MutantRecord")
                    cursor.execute("ALTER TABLE MutantRecord_migrated RENAME TO MutantRecord")
            except Exception as e:
                print(f"[DB Migration Error - MutantRecord CHECK] {e}")

            # migration: total_execs 컬럼 추가
            try:
                cursor.execute("ALTER TABLE MutantRecord ADD COLUMN total_execs INTEGER")
            except Exception:
                pass
            # migration: created_at 컬럼 추가
            try:
                cursor.execute("ALTER TABLE MutantRecord ADD COLUMN created_at TIMESTAMP")
            except Exception:
                pass
            # migration: injected_pattern_name 컬럼 추가
            try:
                cursor.execute("ALTER TABLE MutantRecord ADD COLUMN injected_pattern_name TEXT")
            except Exception:
                pass
            # migration: output_div_rate 컬럼 추가 (stdout-only 분기율)
            try:
                cursor.execute("ALTER TABLE MutantRecord ADD COLUMN output_div_rate REAL")
            except Exception:
                pass
            # migration: blind evaluation 컬럼 추가 (오염 없는 fresh-seed 블라인드 트랙)
            # 기존 행은 NULL 유지 → 구 validate 행과 호환 (history 렌더 시 .get 가드).
            for _blind_ddl in (
                "ALTER TABLE MutantRecord ADD COLUMN blind_survival REAL",
                "ALTER TABLE MutantRecord ADD COLUMN blind_diverged INTEGER",
                "ALTER TABLE MutantRecord ADD COLUMN blind_found INTEGER",
                "ALTER TABLE MutantRecord ADD COLUMN blind_ttfc REAL",
                "ALTER TABLE MutantRecord ADD COLUMN blind_seed_hash TEXT",
            ):
                try:
                    cursor.execute(_blind_ddl)
                except Exception:
                    pass

            # migration: ASan lens columns for blind evaluation Phase 1b (second observation channel)
            for _asan_ddl in (
                "ALTER TABLE MutantRecord ADD COLUMN asan_diverged INTEGER",
                "ALTER TABLE MutantRecord ADD COLUMN asan_finding TEXT",
            ):
                try:
                    cursor.execute(_asan_ddl)
                except Exception:
                    pass

            # migration: is_control flag (random-baseline mutants, [US-RCT])
            # 0=corner-guided (default), 1=random control. 집계/히스토리에서 분리 비교용.
            try:
                cursor.execute("ALTER TABLE MutantRecord ADD COLUMN is_control INTEGER DEFAULT 0")
            except Exception:
                pass
            # migration: sampling_frame (무작위 대조군의 샘플링 프레임 기록, [US-RCT]).
            # 'random-function' = 전체 트레이스 함수 중 균일 무작위 (현행).
            # 'random-corner' = 구버전 코너-풀 무작위 (하위 호환 표기).
            # NULL = corner-guided (기본값).
            try:
                cursor.execute("ALTER TABLE MutantRecord ADD COLUMN sampling_frame TEXT")
            except Exception:
                pass
            # migration: GitHub import commit SHA pinning (재현성, [US-RCT])
            try:
                cursor.execute("ALTER TABLE TargetProgram ADD COLUMN commit_sha TEXT")
            except Exception:
                pass
            # migration: injected func (도달 여부 분리 집계용, [US-RCT/B]).
            # random 대조군은 anchor node 함수와 실제 주입 함수가 다르므로
            # 주입 시점에 실제 주입 함수명을 기록한다. corner군은
            # _perform_injection의 injected site에서 유도된다.
            try:
                cursor.execute("ALTER TABLE MutantRecord ADD COLUMN injected_func TEXT")
            except Exception:
                pass
            # migration: 검증 입력 출처 태깅 ([US-HIDE] AFL-queue 재사용 영구 차단).
            # survival_rate/asasan_diverged가 어떤 분포에서 측정됐는지 기록한다.
            # 'finder:...' = 찾는 쪽 분포(신규, 정본). NULL = 레거시 AFL-queue 기반.
            # NULL을 AFL로 단정하지 않는다: 측정 당시 input_source 기록이 없어
            # 출처 불명이므로 'legacy-unknown'으로 표기하고, 증명용 집계에서는
            # require_finder_source=True로 제외한다.
            for _src_ddl in (
                "ALTER TABLE MutantRecord ADD COLUMN validation_input_source TEXT",
                "ALTER TABLE MutantRecord ADD COLUMN asan_input_source TEXT",
            ):
                try:
                    cursor.execute(_src_ddl)
                except Exception:
                    pass

            # 6. DependencyCache (빌드 바이너리 캐시 트래커)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS DependencyCache (
                    repo_url TEXT PRIMARY KEY,
                    cache_key TEXT NOT NULL,
                    cache_dir TEXT NOT NULL,
                    linker_flags TEXT,
                    apt_packages TEXT,
                    last_built_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')

            conn.commit()

    # ─────────────────────────────────────────────
    # [T6, T7] 트레이스 적재 — MD5 해시 중복 제거
    # ─────────────────────────────────────────────
    def insert_trace(self, program_id: int, raw_input: bytes, source: str, execution_path: Optional[str] = None) -> Optional[int]:
        """중복 입력을 MD5 해시로 필터링 후 DynamicTrace에 INSERT. 이미 존재하면 기존 ID 리턴."""
        input_hash = hashlib.md5(raw_input).hexdigest()
        with get_db_connection(self.db_path) as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    "INSERT INTO DynamicTrace (program_id, input_hash, raw_input, source, execution_path) VALUES (?,?,?,?,?)",
                    (program_id, input_hash, raw_input, source, execution_path)
                )
                conn.commit()
                return cursor.lastrowid
            except sqlite3.IntegrityError:
                # UNIQUE 제약 위반 시, 이미 존재하는 동일 program_id & input_hash의 ID 조회 후 반환
                cursor.execute(
                    "SELECT id FROM DynamicTrace WHERE program_id = ? AND input_hash = ?",
                    (program_id, input_hash)
                )
                row = cursor.fetchone()
                if row:
                    return row[0]
                return None

    # ─────────────────────────────────────────────
    # [T9] 코너 케이스 INSERT
    # ─────────────────────────────────────────────
    def insert_corner_case(self, trace_id: int, node_type: str,
                           exec_frequency: float, code_location: str = "") -> int:
        """CornerCaseNode에 코너 케이스 INSERT. (CHECK 제약 없음 — 호출자에서 exec_frequency 검증 필요)."""
        with get_db_connection(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO CornerCaseNode (trace_id, node_type, exec_frequency, code_location) VALUES (?,?,?,?)",
                (trace_id, node_type, exec_frequency, code_location)
            )
            conn.commit()
            return cursor.lastrowid

    # ─────────────────────────────────────────────
    # [T7] 뮤턴트 INSERT — 무결성 검사
    # ─────────────────────────────────────────────
    def insert_mutant(self, program_id: int, node_id: Optional[int], pattern_id: int,
                      original_code: str, mutated_code: str,
                      mutant_binary_path: str = "",
                      injected_pattern_name: str = "") -> int:
        """
        Integrity Rule 1: original == mutated 이면 ValueError.
        Integrity Rule 2: pattern_id >=1 (registry 1~14) 범위는 DB CHECK가 강제.
        """
        if original_code.strip() == mutated_code.strip():
            raise ValueError("Integrity Rule 1 Failed: mutated_code is identical to original_code.")
        original_code = _sanitize_db_text(original_code)
        mutated_code = _sanitize_db_text(mutated_code)
        with get_db_connection(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO MutantRecord (program_id, node_id, injected_pattern_id, mutated_code, mutant_binary_path, injected_pattern_name, created_at) VALUES (?,?,?,?,?,?,CURRENT_TIMESTAMP)",
                (program_id, node_id, pattern_id, mutated_code, mutant_binary_path, injected_pattern_name)
            )
            conn.commit()
            return cursor.lastrowid

    # ─────────────────────────────────────────────
    # [T12] 검증 결과 업데이트
    # ─────────────────────────────────────────────
    def update_mutant_validation(self, mutant_id: int, survival_rate: float,
                                 llm_score: Optional[float],
                                 llm_rationale: Optional[str],
                                 total_execs: Optional[int] = None,
                                 output_div_rate: Optional[float] = None,
                                 validation_input_source: Optional[str] = None) -> None:
        with get_db_connection(self.db_path) as conn:
            try:
                conn.execute("ALTER TABLE MutantRecord ADD COLUMN output_div_rate REAL")
            except Exception:
                pass
            try:
                conn.execute("ALTER TABLE MutantRecord ADD COLUMN validation_input_source TEXT")
            except Exception:
                pass
            if validation_input_source is None:
                conn.execute(
                    """UPDATE MutantRecord
                       SET survival_rate=?, llm_score=?, llm_rationale=?, total_execs=?,
                           output_div_rate=?, validated_at=CURRENT_TIMESTAMP
                       WHERE id=?""",
                    (survival_rate, llm_score, llm_rationale, total_execs, output_div_rate, mutant_id)
                )
            else:
                conn.execute(
                    """UPDATE MutantRecord
                       SET survival_rate=?, llm_score=?, llm_rationale=?, total_execs=?,
                           output_div_rate=?, validation_input_source=?,
                           validated_at=CURRENT_TIMESTAMP
                       WHERE id=?""",
                    (survival_rate, llm_score, llm_rationale, total_execs, output_div_rate,
                     validation_input_source, mutant_id)
                )
            conn.commit()

    def update_mutant_blind(self, mutant_id: int, blind_survival: float,
                            blind_diverged: int, blind_found: int,
                            blind_ttfc: Optional[float],
                            blind_seed_hash: str,
                            asan_diverged: int = 0,
                            asan_finding: str = "none") -> None:
        """블라인드 평가 결과Persist. blind_found는 0/1."""
        with get_db_connection(self.db_path) as conn:
            for _ddl in (
                "ALTER TABLE MutantRecord ADD COLUMN blind_survival REAL",
                "ALTER TABLE MutantRecord ADD COLUMN blind_diverged INTEGER",
                "ALTER TABLE MutantRecord ADD COLUMN blind_found INTEGER",
                "ALTER TABLE MutantRecord ADD COLUMN blind_ttfc REAL",
                "ALTER TABLE MutantRecord ADD COLUMN blind_seed_hash TEXT",
                "ALTER TABLE MutantRecord ADD COLUMN asan_diverged INTEGER",
                "ALTER TABLE MutantRecord ADD COLUMN asan_finding TEXT",
            ):
                try:
                    conn.execute(_ddl)
                except Exception:
                    pass
            conn.execute(
                """UPDATE MutantRecord
                   SET blind_survival=?, blind_diverged=?, blind_found=?,
                       blind_ttfc=?, blind_seed_hash=?,
                       asan_diverged=?, asan_finding=?,
                       validated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (blind_survival, blind_diverged, blind_found, blind_ttfc, blind_seed_hash,
                 asan_diverged, asan_finding, mutant_id)
            )
            conn.commit()

    # ─────────────────────────────────────────────
    # 조회 헬퍼
    # ─────────────────────────────────────────────
    def get_program(self, program_id: int) -> Optional[Dict]:
        with get_db_connection(self.db_path) as conn:
            row = conn.execute("SELECT * FROM TargetProgram WHERE id=?", (program_id,)).fetchone()
            return dict(row) if row else None

    def get_dependency_cache(self, repo_url: str) -> Optional[Dict]:
        with get_db_connection(self.db_path) as conn:
            row = conn.execute("SELECT * FROM DependencyCache WHERE repo_url=?", (repo_url,)).fetchone()
            return dict(row) if row else None

    def insert_or_update_dependency_cache(self, repo_url: str, cache_key: str, cache_dir: str, 
                                          linker_flags: str, apt_packages: str) -> None:
        with get_db_connection(self.db_path) as conn:
            conn.execute(
                """INSERT OR REPLACE INTO DependencyCache 
                   (repo_url, cache_key, cache_dir, linker_flags, apt_packages, last_built_at) 
                   VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)""",
                (repo_url, cache_key, cache_dir, linker_flags, apt_packages)
            )
            conn.commit()

    def get_mutant(self, mutant_id: int) -> Optional[Dict]:
        with get_db_connection(self.db_path) as conn:
            row = conn.execute("SELECT * FROM MutantRecord WHERE id=?", (mutant_id,)).fetchone()
            return dict(row) if row else None

    def get_trace_count(self, program_id: int) -> int:
        with get_db_connection(self.db_path) as conn:
            row = conn.execute("SELECT COUNT(*) FROM DynamicTrace WHERE program_id=?", (program_id,)).fetchone()
            return row[0] if row else 0

    def get_trace_stats(self, program_id: int) -> dict:
        total = self.get_trace_count(program_id)
        return {"total": total}

    def get_mutant_history(self) -> List[Dict[str, Any]]:
        """[US-09] DB에 누적된 결함 주입 기록 및 검증 이력을 조회"""
        with get_db_connection(self.db_path) as conn:
            _base_cols = """
                    m.id as mutant_id,
                    m.program_id,
                    m.node_id,
                    m.injected_pattern_id,
                    CAST(m.mutated_code AS BLOB) as mutated_code,
                    m.survival_rate,
                    m.llm_score,
                    m.llm_rationale,
                    m.total_execs,
                    m.validated_at,
                    m.created_at,
                    m.injected_pattern_name,
                    m.output_div_rate,
                    m.blind_survival,
                    m.blind_diverged,
                    m.blind_found,
                    m.blind_ttfc,
                    m.blind_seed_hash,
                    m.asan_diverged,
                    m.asan_finding,
                    m.is_control,
                    m.sampling_frame,
                    m.injected_func,
                    t.file_path,
                    CAST(t.original_code AS BLOB) as original_code,
                    t.source_file_path,
                    t.commit_sha,
                    c.code_location,
                    s.constraint_expr,
                    s.trigger_input
            """
            try:
                query = f"""
                    SELECT {_base_cols},
                        m.validation_input_source,
                        m.asan_input_source
                    FROM MutantRecord m
                    JOIN TargetProgram t ON m.program_id = t.id
                    LEFT JOIN CornerCaseNode c ON m.node_id = c.id
                    LEFT JOIN SMTConstraint s ON m.node_id = s.node_id
                    ORDER BY m.id DESC
                """
                rows = conn.execute(query).fetchall()
            except Exception:
                # 구 DB(마이그레이션 전): 출처 컬럼 없이 조회하고 None으로 채운다.
                query = f"""
                    SELECT {_base_cols}
                    FROM MutantRecord m
                    JOIN TargetProgram t ON m.program_id = t.id
                    LEFT JOIN CornerCaseNode c ON m.node_id = c.id
                    LEFT JOIN SMTConstraint s ON m.node_id = s.node_id
                    ORDER BY m.id DESC
                """
                rows = conn.execute(query).fetchall()
            out = []
            for row in rows:
                d = dict(row)
                d.setdefault("validation_input_source", None)
                d.setdefault("asan_input_source", None)
                # [US-HARNESS] 코드 컬럼은 바이트로 읽어 안전하게 디코드한다.
                # 기존 행에 섞인 비-UTF8 바이트가 있어도 엔드포인트가 죽지 않는다.
                for _k in ("mutated_code", "original_code"):
                    _v = d.get(_k)
                    if isinstance(_v, (bytes, bytearray, memoryview)):
                        d[_k] = bytes(_v).decode("utf-8", errors="replace")
                    elif _v is None:
                        d[_k] = ""
                out.append(d)
            return out

    def get_program_constraints(self, program_id: int) -> List[Dict[str, Any]]:
        """특정 프로그램에 매핑된 모든 코너 케이스 노드의 SMT 제약 조건과 트리거 입력을 조회"""
        with get_db_connection(self.db_path) as conn:
            query = """
                SELECT c.code_location, s.constraint_expr, s.trigger_input
                FROM CornerCaseNode c
                JOIN SMTConstraint s ON c.id = s.node_id
                JOIN DynamicTrace t ON c.trace_id = t.id
                WHERE t.program_id = ? AND s.is_solved = 1
            """
            rows = conn.execute(query, (program_id,)).fetchall()
            return [dict(row) for row in rows]

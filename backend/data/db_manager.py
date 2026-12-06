import os
import sqlite3
import threading
import hashlib
from contextlib import contextmanager
from typing import Optional, List, Dict, Any

# [수정] 백그라운드 스레드에서 상대 경로를 잃어버리는 현상을 방지하기 위해 절대경로 강제
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DB_PATH = os.path.join(BASE_DIR, "trace_data.sqlite")

# ─────────────────────────────────────────────
# [T5] Thread-local connection pool + WAL mode
# ─────────────────────────────────────────────
_thread_local = threading.local()


@contextmanager
def get_db_connection(db_path: str = DB_PATH):
    """
    [T5] 커넥션 풀링: 스레드별 커넥션을 재사용하여 연결 오버헤드 제거.
    WAL 모드 활성화로 동시 읽기/쓰기 처리량 향상.
    """
    if not hasattr(_thread_local, "conns"):
        _thread_local.conns = {}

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

    def __init__(self, db_path: str = DB_PATH) -> None:
        self.db_path = db_path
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
                                 output_div_rate: Optional[float] = None) -> None:
        with get_db_connection(self.db_path) as conn:
            try:
                conn.execute("ALTER TABLE MutantRecord ADD COLUMN output_div_rate REAL")
            except Exception:
                pass
            conn.execute(
                """UPDATE MutantRecord
                   SET survival_rate=?, llm_score=?, llm_rationale=?, total_execs=?,
                       output_div_rate=?, validated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (survival_rate, llm_score, llm_rationale, total_execs, output_div_rate, mutant_id)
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
            query = """
                SELECT 
                    m.id as mutant_id,
                    m.program_id,
                    m.node_id,
                    m.injected_pattern_id,
                    m.mutated_code,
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
                    t.file_path,
                    t.original_code,
                    t.source_file_path,
                    c.code_location,
                    s.constraint_expr,
                    s.trigger_input
                FROM MutantRecord m
                JOIN TargetProgram t ON m.program_id = t.id
                LEFT JOIN CornerCaseNode c ON m.node_id = c.id
                LEFT JOIN SMTConstraint s ON m.node_id = s.node_id
                ORDER BY m.id DESC
            """
            rows = conn.execute(query).fetchall()
            return [dict(row) for row in rows]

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

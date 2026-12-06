"""
backend/api.py

[T2]  POST /api/v1/target                      — 파일 업로드 + program_id 발급
[T3]  POST /api/v1/target/{id}/compile         — Clang 빌드 + AFL++ 계측 (Docker 내부 실행)
[T4]  GET  /api/v1/target/{id}/traces          — AFL++ Docker 샌드박스 실행 + 트레이스 수집
[T7]  GET  /api/v1/target/{id}/corner-cases    — 코너 케이스 조회
[T11] POST /api/v1/mutations/inject            — MutationEngine subprocess + 재컴파일 (Docker)
[T12] POST /api/v1/mutations/{id}/validate     — 원본 vs 변조본 실행 비교 (Docker 샌드박스)
[T12b] POST /api/v1/mutations/{id}/blind-evaluate — 오염 없는 fresh-seed 블라인드 트랙 (differential + mutant-only rediscovery)
"""

import json
import os
import sys
import shlex
import shutil
import subprocess
import tempfile
import time
import re
import traceback
import hashlib
import uuid
from datetime import datetime
from typing import Optional, Dict

from fastapi import BackgroundTasks, FastAPI, File, HTTPException, UploadFile, Header
from fastapi.responses import Response
from pydantic import BaseModel

from .data.db_manager import TraceDBManager, get_db_connection, DB_PATH
from .data.trace_parser import parse_afl_output, build_trace_tree
from .data.smt_solver import SMTSolver, solve_generic_constraints, solver_failure_reason, score_site, score_path_tightness, NARROW_SITE_THRESHOLD

# ─────────────────────────────────────────────────────────────────────────────
# 앱 초기화 및 설정
# ─────────────────────────────────────────────────────────────────────────────
app = FastAPI(title="FindAndFixMe API Orchestrator (Dockerized)")

_TASK_TTL_SEC = 3600  # 완료된 작업 상태 만료 (1h)
_TASK_MAX_ENTRIES = 1000  # 상한 초과 시 가장 오래된 항목부터 제거


class _TaskStatusStore(dict):
    """TTL + 상한(cap)을 적용하는 비동기 작업 상태 저장소.

    - 모든 쓰기에 수명(_ts) 스탬프를 찍는다.
    - 항목이 1000개를 넘으면 삽입 순서상 가장 오래된 항목부터 제거한다.
    """

    def __setitem__(self, key, value):
        if isinstance(value, dict):
            value = dict(value)
            value["_ts"] = time.time()
        super().__setitem__(key, value)
        while len(self) > _TASK_MAX_ENTRIES:
            for k in self:
                if k != key:
                    self.pop(k, None)
                    break
            else:
                break


TASK_STATUS: Dict[str, dict] = _TaskStatusStore() # 비동기 작업 상태 저장소


def _new_task_id(prefix: str) -> str:
    """충돌 방지용 고유 작업 ID (uuid4 8자리 suffix 포함)."""
    return f"{prefix}_{int(time.time())}_{uuid.uuid4().hex[:8]}"


def _is_wsl_env() -> bool:
    """WSL 환경 여부 (win32 네이티브와 구분용)."""
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSLENV"):
        return True
    try:
        with open("/proc/version", "r", encoding="utf-8", errors="ignore") as f:
            if "microsoft" in f.read().lower():
                return True
    except OSError:
        pass
    return False


if sys.platform == "win32" and not _is_wsl_env():
    # [Windows Guard] 네이티브 Windows 직접 실행은 미지원. WSL2 + Docker Desktop 필요.
    # Linux/compose(backend 컨테이너)에서는 이 분기가 실행되지 않는다.
    print(
        "[REQUIREMENT] Windows native execution is NOT supported. "
        "Please use WSL2 + Docker Desktop "
        "(see AGENTS.md section 3: WSL2 + Docker Desktop 조합을 쓸 것)."
    )
GEMINI_API_KEY_DEFAULT = ""  # <-- 여기에 Gemini API 키를 입력하여 테스트할 수 있습니다.
GITHUB_URL_PATTERN = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?/?$")

db = TraceDBManager(DB_PATH)

# [수정] 상대 경로로 인한 os.getcwd() FileNotFoundError 방지를 위해 BASE_DIR 기준 절대경로 강제
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

BACKEND_REV = "20260906-gatesweep-backfill"
print(f"[Boot] FindAndFixMe API rev={BACKEND_REV} BASE_DIR={BASE_DIR}")

MUTATION_ENGINE_BIN = os.environ.get(
    "MUTATION_ENGINE_BIN",
    os.path.join(BASE_DIR, "core", "build", "MutationEngine")
)
AFL_OUTPUT_BASE = os.path.abspath(os.environ.get("AFL_OUTPUT_BASE", os.path.join(BASE_DIR, "afl_output")))
TEMP_TARGETS_DIR = os.path.abspath(os.environ.get("TEMP_TARGETS_DIR", os.path.join(BASE_DIR, "temp_targets")))

DOCKER_IMAGE = os.environ.get("DOCKER_IMAGE", "findandfixme/aflplusplus:latest")

PATTERN_REGISTRY = {
    1: "CWE-190 Integer Overflow",
    2: "CWE-193 Boundary Condition Error",
    3: "CWE-390 Detection of Error Condition Without Action",
    4: "CWE-401 Memory Leak",
    5: "CWE-476 NULL Pointer Dereference",
    6: "CWE-682 Incorrect Calculation",
    7: "CWE-416 Use After Free (UAF)",
    8: "CWE-125/787 Out-of-bounds Access",
    9: "CWE-457 Uninitialized Variable",
    10: "CWE-369 Divide By Zero",
    11: "CWE-835 Infinite Loop (Hang)",
    12: "CWE-131 Missing sizeof in memcpy",
    13: "CWE-134 Uncontrolled Format String",
    14: "CWE-415 Double Free (Copy-Paste Error)",
    15: "CWE-484 Omitted Break Statement in Switch",
    16: "CWE-676 Use of Potentially Dangerous Function (strncpy -> strcpy)",
    17: "CWE-482 Comparing instead of Assigning",
    18: "CWE-481 Assigning instead of Comparing (in Condition)",
    19: "CWE-772 Missing Release of Resource (File Descriptor Leak)",
    20: "CWE-170 Improper Null Termination",
}

# ─────────────────────────────────────────────────────────────────────────────
# Request 모델
# ─────────────────────────────────────────────────────────────────────────────
class SMTSolveRequest(BaseModel):
    node_id: int

class MutationInjectRequest(BaseModel):
    node_id: int
    pattern_id: int
    stealth: bool = False

class GithubTargetRequest(BaseModel):
    repo_url: str
    target_file: str
    linker_flags: Optional[list[str]] = None
    apt_packages: Optional[list[str]] = None


class MutationsInjectAllRequest(BaseModel):
    program_id: int
    node_ids: Optional[list[int]] = None


def _find_library_dirs(build_dir_host: str) -> list[str]:
    """build 디렉토리 하위에서 라이브러리 파일(.so, .a, .dylib)이 존재하는 모든 디렉토리 경로 추출"""
    lib_dirs = set()
    if not os.path.exists(build_dir_host):
        return []
    for root, _, files in os.walk(build_dir_host):
        for f in files:
            if f.endswith((".so", ".a", ".dylib")) or ".so." in f:
                lib_dirs.add(root)
                break
    return list(lib_dirs)


def _host_to_docker_mount(host_dir: str) -> str:
    """[T2] DooD-safe host path resolution for Docker -v mounts.

    Tries trace_parser._get_host_absolute_path (Docker-out-of-Docker aware)
    and falls back to os.path.abspath when unavailable.
    """
    if not host_dir:
        return host_dir
    # 호스트에서 직접 실행 중이면(네이티브 Windows/WSL/Linux) abspath가 이미
    # 유효한 호스트 경로이므로 그대로 쓴다. 컨테이너 내부(DooD)일 때만 변환한다.
    try:
        if not os.path.exists("/.dockerenv"):
            return os.path.abspath(host_dir)
    except Exception:
        pass
    try:
        from .data.trace_parser import _get_host_absolute_path as _resolve
        return _resolve(host_dir)
    except Exception as e:
        print(f"[_host_to_docker_mount] fallback to abspath for {host_dir}: {e}")
        try:
            return os.path.abspath(host_dir)
        except Exception as e2:
            print(f"[_host_to_docker_mount] abspath failed: {e2}")
            return host_dir


def _collect_sources_and_flags(source_path: str):
    """[T2] Shared source/flag collection for _compile_regular and _compile_afl.

    Returns (all_sources_host, container_sources, extra_flags, include_flags, linker_paths).
    Only the compiler binary differs between callers; instrument.cpp copy and
    -finstrument-* flags stay in the regular path.
    """
    prog_dir_host = os.path.dirname(os.path.abspath(source_path))
    other_sources = []
    for f in os.listdir(prog_dir_host):
        if f.endswith((".cpp", ".cc", ".cxx")):
            if f.endswith("_mutant.cpp"):  # 뮤턴트 소스코드 컴파일 빌드 제외 (CWE 주입용)
                continue
            full_p = os.path.join(prog_dir_host, f)
            if full_p == os.path.abspath(source_path):
                continue
            try:
                with open(full_p, "r", encoding="utf-8") as src_f:
                    if "main(" not in src_f.read():
                        other_sources.append(full_p)
            except Exception as e:
                print(f"[_collect_sources_and_flags] skip {full_p}: {e}")
                continue

    all_sources_host = [os.path.abspath(source_path)] + other_sources
    container_sources = ["/target/" + os.path.basename(p) for p in all_sources_host]

    extra_flags: list = []
    for src in all_sources_host:
        try:
            with open(src, "r", encoding="utf-8") as ff:
                if "LLVMFuzzerTestOneInput" in ff.read():
                    extra_flags.append("-fsanitize=fuzzer")
                    break
        except Exception as e:
            print(f"[_collect_sources_and_flags] flag scan skip {src}: {e}")
            continue

    flags_file = os.path.join(prog_dir_host, "compile_flags.txt")
    if os.path.exists(flags_file):
        try:
            with open(flags_file, "r", encoding="utf-8") as ff:
                for line in ff:
                    flag = line.strip()
                    if flag and not flag.startswith("#"):
                        extra_flags.append(flag)
        except Exception as e:
            print(f"[_collect_sources_and_flags] compile_flags.txt read failed: {e}")

    include_flags = ["-I/target", "-I/target/.."]
    linker_paths: list = []
    repo_path_host = os.path.join(prog_dir_host, "repo")
    if os.path.exists(repo_path_host):
        include_flags.append("-I/target/repo")
        # [자동화 일반화] 빌드된 모든 라이브러리 디렉토리를 동적으로 추적하여 링커 경로에 추가
        build_path_host = os.path.join(repo_path_host, "build")
        if os.path.exists(build_path_host):
            for lib_dir_host in _find_library_dirs(build_path_host):
                rel_path = os.path.relpath(lib_dir_host, repo_path_host)
                container_lib_dir = os.path.join("/target/repo", rel_path).replace("\\", "/")
                linker_paths.extend([f"-L{container_lib_dir}", f"-Wl,-rpath,{container_lib_dir}"])

    return all_sources_host, container_sources, extra_flags, include_flags, linker_paths


# ─────────────────────────────────────────────────────────────────────────────
# 보안 실행 헬퍼 (Docker 샌드박스)
# ─────────────────────────────────────────────────────────────────────────────
def _run_subprocess(cmd: list, timeout: int = 60, env: dict = None, cwd: str = None) -> subprocess.CompletedProcess:
    """호스트용 안전한 subprocess (git clone 및 로컬 툴 구동용)"""
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout,
        env={**os.environ, **(env or {})},
        cwd=cwd or BASE_DIR  # 현재 디렉토리가 삭제되었을 경우를 대비해 BASE_DIR 강제
    )

def _run_cmd_in_docker(cmd: list, mounts: dict, env: dict = None, timeout: int = 60, 
                       stdin_data: bytes = None, network: str = "none", workdir: str = None) -> subprocess.CompletedProcess:
    try:
        user_opt = f"{os.getuid()}:{os.getgid()}"
    except AttributeError:
        user_opt = "root"

    docker_cmd = [
        "docker", "run", "--rm", "-i",
        "--network", network,
        "--user", user_opt
    ]

    if workdir:
        docker_cmd.extend(["-w", workdir])

    if mounts:
        for host_dir, container_dir in mounts.items():
            docker_cmd.extend(["-v", f"{os.path.abspath(host_dir)}:{container_dir}"])

    if env:
        for k, v in env.items():
            docker_cmd.extend(["-e", f"{k}={v}"])

    docker_cmd.append(DOCKER_IMAGE)
    docker_cmd.extend(cmd)

    try:
        return subprocess.run(
            docker_cmd,
            input=stdin_data,
            capture_output=True,
            timeout=timeout
        )
    except FileNotFoundError as e:
        import sys, traceback
        path_env = os.environ.get("PATH", "")
        missing_exe = docker_cmd[0] if docker_cmd else "unknown"
        detailed_err = (
            f"\n[FileNotFoundError] 시스템 명령어 실행에 실패했습니다.\n"
            f"==================================================\n"
            f"▶ 실행 시도한 전체 커맨드: {docker_cmd}\n"
            f"▶ 누락된 것으로 추정되는 바이너리: '{missing_exe}'\n"
            f"▶ 현재 컨테이너 내부 가상 환경의 PATH 목록:\n{path_env}\n"
            f"▶ Python 실행 경로: {sys.executable}\n"
            f"▶ 상세 시스템 예외 메시지: {e}\n"
            f"▶ 스택 트레이스:\n{traceback.format_exc()}"
            f"==================================================\n"
        )
        print(detailed_err)
        raise FileNotFoundError(detailed_err) from e
    except Exception as e:
        import traceback
        detailed_err = (
            f"\n[Unexpected Error in _run_cmd_in_docker] 서브프로세스 기동 중 알 수 없는 예외 발생\n"
            f"==================================================\n"
            f"▶ 실행 명령어: {docker_cmd}\n"
            f"▶ 예외 유형: {type(e).__name__} - {e}\n"
            f"▶ 스택 트레이스:\n{traceback.format_exc()}"
            f"==================================================\n"
        )
        print(detailed_err)
        raise Exception(detailed_err) from e


# ─────────────────────────────────────────────────────────────────────────────
# 컴파일 및 퍼징 (Docker 환경 대응)
# ─────────────────────────────────────────────────────────────────────────────
def _compile_regular(source_path: str, binary_path: str) -> str:
    prog_dir_host = os.path.dirname(os.path.abspath(source_path))
    mounts = {_host_to_docker_mount(prog_dir_host): "/target"}

    # instrument.cpp 복사하여 빌드에 참여시킴
    inst_src = os.path.join(BASE_DIR, "backend", "data", "instrument.cpp")
    inst_dest = os.path.join(prog_dir_host, "instrument.cpp")
    if os.path.exists(inst_src):
        shutil.copy(inst_src, inst_dest)

    all_sources_host, container_sources, extra_flags, include_flags, linker_paths = _collect_sources_and_flags(source_path)
    container_binary = "/target/" + os.path.basename(binary_path)

    # 함수 추적을 위한 컴파일러/링커 플래그 추가 (-finstrument-functions-after-inlining, -fno-pic, -fno-PIE, -no-pie, -rdynamic, -ldl)
    extra_flags = [
        "-finstrument-functions-after-inlining",
        "-fno-pic",
        "-fno-PIE",
        "-no-pie",
        "-rdynamic",
        "-ldl",
        "-Wno-format-security",
        "-pthread"
    ] + extra_flags

    cmd = ["clang++", "-std=c++17"] + include_flags + linker_paths + ["-o", container_binary] + extra_flags + container_sources
    result = _run_cmd_in_docker(cmd, mounts=mounts, timeout=300)
    err_str = result.stderr.decode('utf-8', errors='ignore') if isinstance(result.stderr, bytes) else str(result.stderr)
    return err_str if result.returncode != 0 else ""


def _compile_afl(source_path: str, afl_binary_path: str) -> str:
    prog_dir_host = os.path.dirname(os.path.abspath(source_path))
    mounts = {_host_to_docker_mount(prog_dir_host): "/target"}

    all_sources_host, container_sources, extra_flags, include_flags, linker_paths = _collect_sources_and_flags(source_path)
    container_binary = "/target/" + os.path.basename(afl_binary_path)

    cmd = ["afl-clang-fast++", "-std=c++17"] + include_flags + linker_paths + ["-o", container_binary] + extra_flags + container_sources
    result = _run_cmd_in_docker(cmd, mounts=mounts, timeout=300)
    err_str = result.stderr.decode('utf-8', errors='ignore') if isinstance(result.stderr, bytes) else str(result.stderr)
    return err_str if result.returncode != 0 else ""


def _compile_asan(source_path: str, binary_path: str) -> str:
    """ASan/UBSan lens build: same sources as _compile_regular + sanitizers, no -finstrument-*.

    The lens must not reuse the normal instrument path: instrument.cpp hooks write
    [ENTER]/[EXIT] (%p addresses) to stderr, which would pollute the sanitizer-report
    comparison in Phase 1b. stderr here stays pure sanitizer output.
    """
    prog_dir_host = os.path.dirname(os.path.abspath(source_path))
    mounts = {_host_to_docker_mount(prog_dir_host): "/target"}

    all_sources_host, container_sources, extra_flags, include_flags, linker_paths = _collect_sources_and_flags(source_path)
    kept = [(h, c) for h, c in zip(all_sources_host, container_sources)
            if os.path.basename(h) != "instrument.cpp"]
    if kept:
        _, container_sources = zip(*kept)
        container_sources = list(container_sources)
    container_binary = "/target/" + os.path.basename(binary_path)

    san_flags = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-g"]
    cmd = (["clang++", "-std=c++17"] + include_flags + linker_paths
           + ["-o", container_binary] + san_flags + extra_flags + container_sources)
    result = _run_cmd_in_docker(cmd, mounts=mounts, timeout=300)
    err_str = result.stderr.decode('utf-8', errors='ignore') if isinstance(result.stderr, bytes) else str(result.stderr)
    return err_str if result.returncode != 0 else ""


def _default_seeds(binary_path_host: str) -> dict:
    """바이너리 종류별 기본 퍼징 시드 (key=파일명, value=바이트).

    - QuantLib/AmericanOption: 51B struct.pack 시드
    - test_target: 게이트 시드(seed_gate_00..10 + seed_crash_sigfpe) + 범용 seed0
    - 그 외: 범용 8B 제로 시드 (기존 동작 유지)
    """
    bp = binary_path_host or ""
    name = os.path.basename(bp).lower()
    if "americanoption" in name or "quantlib" in bp.lower():
        import struct
        # length=1 (uint16), type=1 (uint8, Call), strike=100.0, s=100.0, q=0.01, r=0.03, t=1.0, v=0.2 (doubles)
        return {"seed0": struct.pack("<H B d d d d d d", 1, 1, 100.0, 100.0, 0.01, 0.03, 1.0, 0.2)}
    if _is_test_target(bp, "") or "test_target" in name:
        seeds = {"seed0": b"\x00" * 8}
        for k in range(0, 11):
            seeds[f"seed_gate_{k:02d}"] = bytes([100, 1, k, 42, 0, 0, 0, 0])
        seeds["seed_crash_sigfpe"] = bytes([100, 0, 0, 0, 0, 0, 0, 0])
        return seeds
    return {"seed0": b"\x00" * 8}


def _run_afl_docker(program_id: int, afl_binary_path: str, afl_out_dir: str, timeout_sec: int = 60) -> bool:
    # --- 방어 로직 추가 ---
    if not afl_binary_path:
        print("[AFL++ Docker] Error: afl_binary_path is None.")
        return False
    
    afl_out_dir_host  = os.path.abspath(afl_out_dir)
    binary_path_host  = os.path.abspath(afl_binary_path)
    prog_dir_host     = os.path.dirname(binary_path_host)
    seed_dir_host     = os.path.abspath(os.path.join(AFL_OUTPUT_BASE, f"seeds_{program_id}"))

    if not os.path.isfile(binary_path_host):
        return False

    os.makedirs(seed_dir_host, exist_ok=True)
    os.makedirs(afl_out_dir_host, exist_ok=True)

    if not os.listdir(seed_dir_host):
        with open(os.path.join(seed_dir_host, "seed0"), "wb") as f:
            f.write(_default_seeds(binary_path_host)["seed0"])

    _ensure_test_target_gate_seeds(seed_dir_host, binary_path_host, program_id)

    mounts = {
        _host_to_docker_mount(prog_dir_host): "/target",
        _host_to_docker_mount(afl_out_dir_host): "/out",
        _host_to_docker_mount(seed_dir_host): "/seeds"
    }

    afl_env = {
        "AFL_NO_UI": "1",
        "AFL_SKIP_CPUFREQ": "1",
        "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1",
        "AFL_AUTORESUME": "1",
        "AFL_FORKSRV_INIT_TMOUT": "5000",
    }

    container_binary = "/target/" + os.path.basename(binary_path_host)
    
    cmd = [
        "timeout", str(timeout_sec),
        "afl-fuzz", "-i", "/seeds", "-o", "/out", "--", container_binary
    ]

    try:
        result = _run_cmd_in_docker(cmd, mounts=mounts, env=afl_env, timeout=timeout_sec + 15)
        if result.returncode not in (0, 124):
            err_log = result.stderr.decode('utf-8', errors='ignore') if isinstance(result.stderr, bytes) else str(result.stderr)
            print(f"[AFL++ Docker] Exec Failed: {err_log[-500:]}")
            return False
    except subprocess.TimeoutExpired:
        print("[AFL++ Docker] Docker Python Subprocess Timeout (Forced Kill).")
        return False

    return True


# ─────────────────────────────────────────────────────────────────────────────
# API 엔드포인트
# ─────────────────────────────────────────────────────────────────────────────
def is_safe_github_url(url: str) -> bool:
    return bool(GITHUB_URL_PATTERN.match(url))

@app.post("/api/v1/target")
async def init_target(files: list[UploadFile] = File(...)):
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO TargetProgram (file_path, original_code) VALUES (?, ?)", ("pending", "multiple_files"))
            program_id = cursor.lastrowid
            conn.commit()

        prog_dir = os.path.join(TEMP_TARGETS_DIR, str(program_id))
        os.makedirs(prog_dir, exist_ok=True)
        
        primary_file_path = ""
        primary_content = ""
        for file in files:
            safe_name = os.path.basename(file.filename)
            file_path = os.path.join(prog_dir, safe_name)
            content = await file.read()
            with open(file_path, "wb") as f:
                f.write(content)
            if not primary_file_path and safe_name.endswith((".cpp", ".cc", ".cxx")):
                primary_file_path = file_path
                primary_content = content.decode("utf-8", errors="replace")

        with get_db_connection() as conn:
            conn.execute(
                "UPDATE TargetProgram SET file_path=?, original_code=? WHERE id=?",
                (primary_file_path or os.path.join(prog_dir, files[0].filename),
                 primary_content or "multiple_files",
                 program_id)
            )
            conn.commit()

        return {"status": "success", "program_id": program_id, "files": [f.filename for f in files]}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/v1/target/{program_id}")
async def get_target_program(program_id: int):
    program = db.get_program(program_id)
    if not program:
        raise HTTPException(status_code=404, detail="Program not found.")
    return {
        "id": program["id"],
        "file_path": program["file_path"],
        "original_code": program["original_code"],
        "binary_path": program.get("binary_path"),
        "afl_binary_path": program.get("afl_binary_path")
    }


_SEED_FILE_EXTS = frozenset([".txt", ".csv", ".dat", ".bin", ".in", ".json", ".xml"])
_SEED_NAME_HINTS = ("test", "data", "example", "sample", "input", "seed", "corpus")

def _harvest_repo_seeds(repo_dir: str, program_id: int,
                        max_files: int = 20, max_bytes: int = 100 * 1024) -> int:
    """clone된 repo에서 퍼저 시드로 쓸 만한 파일을 수확한다(.git 제외)."""
    try:
        seed_dir = os.path.join(AFL_OUTPUT_BASE, f"seeds_{program_id}")
        os.makedirs(seed_dir, exist_ok=True)
        collected = 0
        for root, dirs, files in os.walk(repo_dir):
            dirs[:] = [d for d in dirs if d != ".git"]
            for fn in sorted(files):
                if collected >= max_files:
                    break
                ext = os.path.splitext(fn)[1].lower()
                if ext not in _SEED_FILE_EXTS and not any(
                        h in fn.lower() for h in _SEED_NAME_HINTS):
                    continue
                fp = os.path.join(root, fn)
                try:
                    if os.path.getsize(fp) == 0 or os.path.getsize(fp) > max_bytes:
                        continue
                    with open(fp, "rb") as f:
                        data = f.read()
                except OSError:
                    continue
                with open(os.path.join(seed_dir, f"repo_{collected:04d}_{fn[:40]}"), "wb") as out:
                    out.write(data)
                collected += 1
            if collected >= max_files:
                break
        print(f"[Seed Harvest] program {program_id}: {collected} repo files as fuzz seeds")
        return collected
    except Exception as e:
        print(f"[Seed Harvest] failed: {e}")
        return 0


def _ensure_test_target_gate_seeds(seed_dir_host: str, binary_path_host: str,
                                     program_id: int) -> int:
    """test_target 게이트 시드가 하나라도 빠졌으면 이름 기준으로 보충한다."""
    try:
        wanted = {k: v for k, v in _default_seeds(binary_path_host).items()
                  if k != "seed0"}
        if not wanted:
            return 0
        wrote = 0
        for name, data in wanted.items():
            fp = os.path.join(seed_dir_host, name)
            if not os.path.exists(fp):
                with open(fp, "wb") as f:
                    f.write(data)
                wrote += 1
        if wrote:
            print(f"[Seed Sweep] program {program_id}: {wrote} test_target gate seeds written")
        return wrote
    except Exception as e:
        print(f"[Seed Sweep] backfill failed: {e}")
        return 0


def _bg_init_target_github(program_id: int, req: GithubTargetRequest):
    try:
        repo_name_raw = req.repo_url.rstrip("/").split("/")[-1].replace(".git", "")
        project_dir_name = f"{repo_name_raw}_{program_id}"
        prog_dir = os.path.join(TEMP_TARGETS_DIR, project_dir_name)
        if os.path.lexists(prog_dir):
            try:
                if os.path.isdir(prog_dir) and not os.path.islink(prog_dir):
                    shutil.rmtree(prog_dir)
                else:
                    os.remove(prog_dir)
            except Exception as e:
                print(f"[Cleanup Warning] Failed to remove conflicting target path: {e}")
        os.makedirs(prog_dir, exist_ok=True)
        repo_dir = os.path.join(prog_dir, "repo")

        print(f"[Git] Cloning {req.repo_url}...")
        try:
            git_res = _run_subprocess(["git", "clone", "--depth", "1", req.repo_url, repo_dir], timeout=300)
            if git_res.returncode != 0:
                raise Exception(f"Git Clone Error:\n{git_res.stderr}")
        except subprocess.TimeoutExpired:
            raise Exception("Git Clone timed out after 300 seconds.")

        _harvest_repo_seeds(repo_dir, program_id)

        # [자동화] 동적 apt 패키지 설치 처리 (분석할 오픈소스 맞춤 디펜던시)
        if req.apt_packages:
            print(f"[Docker Sandbox] Dynamically installing developer packages: {req.apt_packages}...")
            _run_cmd_in_docker(["apt-get", "update"], mounts=None, network="bridge", timeout=120)
            _run_cmd_in_docker(["apt-get", "install", "-y"] + req.apt_packages, mounts=None, network="bridge", timeout=300)

        build_dir = os.path.join(repo_dir, "build")
        os.makedirs(build_dir, exist_ok=True)

        print(f"[CMake] Configuring {req.repo_url} in Docker Sandbox for compilation flags extraction...")
        cmake_mounts = {_host_to_docker_mount(os.path.abspath(repo_dir)): "/repo"}
        try:
            cmake_res = _run_cmd_in_docker(
                ["cmake", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON", ".."],
                mounts=cmake_mounts, network="bridge", workdir="/repo/build", timeout=300
            )
            cmake_err = cmake_res.stderr.decode('utf-8', errors='ignore') if isinstance(cmake_res.stderr, bytes) else str(cmake_res.stderr)
            if cmake_res.returncode != 0:
                print(f"[CMake Warning] Setup returned non-zero code. Dependency missing? (e.g. Boost)\n{cmake_err}")
        except subprocess.TimeoutExpired:
            print("[CMake Warning] CMake configuration timed out after 300 seconds.")

        flags = []
        cc_json = os.path.join(build_dir, "compile_commands.json")
        target_abs = os.path.abspath(os.path.join(repo_dir, req.target_file))
        
        if os.path.exists(cc_json):
            try:
                with open(cc_json, "r", encoding="utf-8", errors="ignore") as f:
                    commands = json.load(f)
            except Exception as e:
                print(f"[CMake Warning] compile_commands.json parse failed: {e}")
                commands = []
            # [수정] shlex.split으로 따옴표/이스케이프 경로 보존 + ALL 매칭 엔트리 누적 (첫 hit break 제거).
            # -I/-D/-std (컴파일) AND -L/-l/-Wl,-rpath/-pthread (링크) 모두 compile_flags.txt에 보존.
            for entry in commands:
                entry_file = entry.get("file", "")
                if req.target_file not in entry_file:
                    continue
                if isinstance(entry.get("arguments"), list):
                    parts = list(entry["arguments"])
                else:
                    try:
                        parts = shlex.split(entry.get("command", ""))
                    except Exception as e:
                        print(f"[CMake Warning] shlex.split failed, fallback to split: {e}")
                        parts = entry.get("command", "").split()
                for i, part in enumerate(parts):
                    # 분리형 "-I <dir>" / "-D <def>" / "-L <dir>" / "-l <lib>" / "-std <ver>" 결합
                    if part in ("-I", "-D", "-L", "-l", "-std"):
                        if i + 1 < len(parts) and not parts[i + 1].startswith("-"):
                            nxt = parts[i + 1]
                            if part == "-std":
                                flags.append(f"-std={nxt}")
                            else:
                                flags.append(f"{part}{nxt}")
                        continue
                    if part.startswith("-I") or part.startswith("-D") or part.startswith("-std"):
                        flags.append(part)
                    elif (part.startswith("-L") or part.startswith("-l")
                          or part.startswith("-Wl,") or part in ("-pthread", "-pthreads")):
                        flags.append(part)
        
        # [자동화] 동적 링커 플래그 주입 처리
        if req.linker_flags:
            flags.extend(req.linker_flags)
        else:
            repo_name = req.repo_url.split("/")[-1].replace(".git", "").lower()
            if "quantlib" in repo_name: flags.append("-lQuantLib")
            elif "openssl" in repo_name: flags.extend(["-lssl", "-lcrypto"])

        flags_file = os.path.join(prog_dir, "compile_flags.txt")
        with open(flags_file, "w") as f:
            for flag in set(flags):
                f.write(f"{flag}\n")

        safe_name = os.path.basename(target_abs)
        file_path = os.path.join(prog_dir, safe_name)
        
        # [강화] 파일 존재 여부 확실히 검사 및 에러 메세지 구체화
        if os.path.exists(target_abs): 
            shutil.copy(target_abs, file_path)
        else: 
            raise Exception(f"Target file '{req.target_file}' not found at '{target_abs}'. (Repo structure mismatch or CMake failed)")

        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            actual_code = f.read()

        with get_db_connection() as conn:
            conn.execute("UPDATE TargetProgram SET file_path=?, original_code=? WHERE id=?", (file_path, actual_code, program_id))
            try: conn.execute("ALTER TABLE TargetProgram ADD COLUMN source_file_path TEXT")
            except Exception: pass
            conn.execute("UPDATE TargetProgram SET source_file_path=? WHERE id=?", (target_abs, program_id))
            conn.commit()
            
        print(f"[Git Target] Target initialization completed successfully for program_id: {program_id}")
    except Exception as e:
        traceback.print_exc()
        # Mark target as error so that UI can detect and notify the user
        with get_db_connection() as conn:
            conn.execute(
                "UPDATE TargetProgram SET file_path=?, original_code=? WHERE id=?", 
                (f"error: {str(e)}", f"Github Import Pipeline Failed:\n{str(e)}", program_id)
            )
            conn.commit()


@app.post("/api/v1/target/github")
async def init_target_github(req: GithubTargetRequest, background_tasks: BackgroundTasks):
    if not is_safe_github_url(req.repo_url):
        raise HTTPException(status_code=400, detail="Invalid GitHub URL format.")

    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO TargetProgram (file_path, original_code) VALUES (?, ?)", ("pending", "github_import"))
            program_id = cursor.lastrowid
            conn.commit()

        # Run heavy clone, CMake config, and dependency make in background thread
        background_tasks.add_task(_bg_init_target_github, program_id, req)

        return {"status": "success", "program_id": program_id, "message": "Import pipeline initiated in background."}
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Failed to submit import task: {str(e)}")


@app.post("/api/v1/target/{program_id}/compile")
async def compile_target(program_id: int, background_tasks: BackgroundTasks):
    program = db.get_program(program_id)
    if not program: raise HTTPException(status_code=404, detail="Program not found.")

    task_id = _new_task_id(f"compile_{program_id}")
    TASK_STATUS[task_id] = {"status": "processing"}

    def _compile_task():
        try:
            source_path = program["file_path"]
            base = source_path.rsplit(".", 1)[0]
            binary_path = base + "_bin"
            afl_binary_path = base + "_afl"

            err_reg = _compile_regular(source_path, binary_path)
            err_afl = _compile_afl(source_path, afl_binary_path)
            
            with get_db_connection() as conn:
                conn.execute(
                    "UPDATE TargetProgram SET binary_path=?, afl_binary_path=? WHERE id=?",
                    (binary_path, afl_binary_path if not err_afl else None, program_id)
                )
                conn.commit()
            # 바이너리가 하나도 생성되지 않았다면 실패로 처리하고 에러 상세 기록
            if not os.path.exists(binary_path) and not os.path.exists(afl_binary_path):
                error_detail = f"[Regular Build Error]\n{err_reg}\n\n[AFL++ Build Error]\n{err_afl}"
                TASK_STATUS[task_id] = {"status": "failed", "error": error_detail}
            else:
                TASK_STATUS[task_id] = {
                    "status": "completed", 
                    "warnings": err_reg or err_afl or None
                }
        except Exception as e:
            TASK_STATUS[task_id] = {"status": "failed", "error": str(e)}

    background_tasks.add_task(_compile_task)
    return {"status": "accepted", "task_id": task_id}


@app.get("/api/v1/target/{program_id}/traces")
async def collect_traces(program_id: int, background_tasks: BackgroundTasks, fuzz_seconds: int = 60):
    program = db.get_program(program_id)
    if not program: raise HTTPException(status_code=404, detail="Program not found.")
    fuzz_seconds = max(5, min(fuzz_seconds, 3600))

    task_id = _new_task_id(f"trace_{program_id}")
    TASK_STATUS[task_id] = {"status": "processing", "progress": 0}

    def _trace_task():
        try:
            # 작업 시작 시 최신 정보를 DB에서 다시 읽어옴
            prog = db.get_program(program_id)
            afl_binary_path = prog.get("afl_binary_path")
            afl_out_dir = os.path.join(AFL_OUTPUT_BASE, str(program_id))
            
            # --- 방어 로직 추가 시작 ---
            used_regular_fallback = False
            if not afl_binary_path:
                # AFL++ 바이너리가 없으면 (컴파일 실패 등) 일반 바이너리로 fallback 하거나 에러를 명확히 알림
                fallback_bin = prog.get("binary_path")
                if fallback_bin and os.path.exists(fallback_bin):
                    print(f"[Traces Warning] AFL 바이너리가 없어 일반 바이너리({fallback_bin})로 시도합니다.")
                    afl_binary_path = fallback_bin
                    used_regular_fallback = True
                else:
                    raise ValueError("컴파일된 바이너리를 찾을 수 없습니다.")
            # --- 방어 로직 추가 끝 ---

            success = _run_afl_docker(program_id, afl_binary_path, afl_out_dir, timeout_sec=fuzz_seconds)
            parse_afl_output(afl_out_dir, program_id, db)
            
            # 최신 통계 데이터 수집
            trace_stats = db.get_trace_stats(program_id)
            from .data.trace_parser import read_afl_stats
            afl_stats = read_afl_stats(afl_out_dir)

            TASK_STATUS[task_id] = {
                "status": "completed",
                "result": {
                    "status": "success" if success else "partial",
                    "trace_stats": trace_stats,
                    "afl_stats": afl_stats,
                    "warning": "afl_compile_failed, using_regular" if used_regular_fallback else None,
                    "binary_used": afl_binary_path
                }
            }
        except Exception as e:
            TASK_STATUS[task_id] = {"status": "failed", "error": str(e)}

    background_tasks.add_task(_trace_task)
    return {"status": "accepted", "task_id": task_id}


@app.get("/api/v1/task/{task_id}")
async def get_task_status(task_id: str):
    entry = TASK_STATUS.get(task_id)
    if not entry: raise HTTPException(status_code=404, detail="Task not found.")
    ts = entry.get("_ts")
    if ts is not None and (time.time() - ts) > _TASK_TTL_SEC:
        TASK_STATUS.pop(task_id, None)
        raise HTTPException(status_code=404, detail="Task not found.")
    return {k: v for k, v in entry.items() if k != "_ts"}


@app.get("/api/v1/target/{program_id}/corner-cases")
async def get_corner_cases(program_id: int):
    with get_db_connection() as conn:
        try:
            rows = conn.execute('''
                SELECT c.* FROM CornerCaseNode c
                JOIN DynamicTrace d ON c.trace_id = d.id
                WHERE d.program_id = ?
            ''', (program_id,)).fetchall()
            return {"status": "success", "corner_cases": [dict(r) for r in rows]}
        except Exception as e: raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/target/{program_id}/tree-map")
async def get_trace_tree(program_id: int):
    try:
        tree_data = build_trace_tree(program_id, db)
        if not tree_data:
            return {"status": "pending", "message": "데이터가 아직 생성되지 않았거나 비어있습니다."}
        return {"status": "success", "tree_data": tree_data}
    except Exception as e:
        print(f"\n[Tree-Map Error] 프로그램 ID {program_id} 에러 상세:")
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))


def _legacy_marker_conditions(path_str: str, code_loc: str):
    """test_target.cpp demo-marker map (legacy fallback, byte-identical to the
    inline map previously embedded in solve_smt).

    Returns a buf_1!=0-guarded condition list for the classic dispatch
    markers, else None. Kept marker-scoped so it is a no-op for real OSS
    targets; solve_smt and _resolve_trigger_stdin share it so both
    constructions agree.
    """
    if "CRASH(SIGFPE)" in path_str or "CRASH(SIGFPE)" in code_loc:
        return ["buf_1 == 0"]
    elif "common_processing" in path_str or "common_processing" in code_loc:
        return ["buf_0 <= 199", "buf_1 != 0"]
    elif "uncommon_processing" in path_str or "uncommon_processing" in code_loc:
        return ["buf_0 > 199", "buf_0 <= 240", "buf_1 != 0"]
    elif "rare_processing" in path_str or "rare_processing" in code_loc:
        return ["buf_0 > 240", "buf_0 <= 253", "buf_1 != 0"]
    elif "critical_edge_case" in path_str or "critical_edge_case" in code_loc:
        return ["buf_0 == 254", "buf_1 != 0"]
    elif ("CRASH(SIGSEGV)" in path_str or "CRASH(SIGABRT)" in path_str or
          "CRASH(SIGSEGV)" in code_loc or "CRASH(SIGABRT)" in code_loc):
        return ["buf_0 == 255", "buf_1 != 0"]
    return None


def _model_to_trigger_text(solved_model: dict) -> str:
    """Render a sat model the way solve_smt stores it (buf list vs JSON)."""
    if all(re.fullmatch(r"buf_\d+", str(k or "")) for k in solved_model):
        buf = [0] * 8
        for k, v in solved_model.items():
            if k.startswith("buf_"):
                try:
                    idx = int(k.split("_")[1])
                    if 0 <= idx < 8:
                        buf[idx] = int(v)
                except Exception:
                    continue
        return str(buf)
    return json.dumps(solved_model, ensure_ascii=False)


def _is_test_target(path_str: str, code_loc: str) -> bool:
    # [P0-1] Retained for regression tests only; solve_smt no longer gates on
    # it (the legacy map is marker-scoped, and the generic extractor runs first).
    _markers = (
        "common_processing",
        "uncommon_processing",
        "rare_processing",
        "critical_edge_case",
        "CRASH(SIGFPE)",
        "CRASH(SIGSEGV)",
        "CRASH(SIGABRT)",
    )
    hay = f"{path_str}\n{code_loc}"
    return any(m in hay for m in _markers)


@app.post("/api/v1/smt/solve")
async def solve_smt(req: SMTSolveRequest):
    try:
        # 1. Query the database to retrieve execution path and code location
        with get_db_connection() as conn:
            row = conn.execute("""
                SELECT c.code_location, d.execution_path, t.original_code
                FROM CornerCaseNode c
                JOIN DynamicTrace d ON c.trace_id = d.id
                LEFT JOIN TargetProgram t ON d.program_id = t.id
                WHERE c.id = ?
            """, (req.node_id,)).fetchone()
        
        if not row:
            raise HTTPException(status_code=404, detail="CornerCaseNode not found")

        code_loc = row["code_location"] or ""
        exec_path_json = row["execution_path"]
        original_code = row["original_code"] or ""
        exec_path = []
        if exec_path_json:
            try:
                exec_path = json.loads(exec_path_json)
            except Exception as e:
                print(f"[SMT] execution_path JSON parse failed: {e}")
                exec_path = []

        # 2. Map path / code location to Z3 SMT conditions
        conditions = None
        solved_model = None
        fail_reason = "no-constraints"

        # Check execution path first (as it contains full function trace)
        path_str = " -> ".join(exec_path) if exec_path else ""

        # [P0-1] Generic primary: arbitrary VAR op CONST triples written
        # literally in the joined path/code_location text. Generalizes the old
        # buf_N-only regex to any C identifier (`x > 100`, `p->len <= 64`).
        generic_model = None
        try:
            generic_status, generic_model, generic_conds = solve_generic_constraints(
                path_str, code_loc)
            if generic_status == "sat" and generic_model is not None:
                conditions = generic_conds
                solved_model = generic_model
            elif generic_status != "no-constraints":
                fail_reason = generic_status
        except Exception as e:
            print(f"[SMT] generic path extraction failed: {e}")

        # Fallback (legacy): test_target.cpp string-matching map.
        # [P0-1] The _is_test_target gate was removed: this map only matches
        # demo-marker strings, so it is a no-op for real OSS targets, and it
        # keeps byte-identical regression behavior on the bundled demo target.
        # Shared helper so _resolve_trigger_stdin builds the same trigger.
        if conditions is None:
            conditions = _legacy_marker_conditions(path_str, code_loc)

        # [P0-1] Generic secondary: mine branch conditions from the target's
        # own source for functions named in the execution path. Runs only when
        # path-text triples AND the legacy map both missed, so any C target's
        # comparison constraints (VAR op CONST, arbitrary names) can solve.
        if conditions is None and original_code:
            try:
                src_status, src_model, src_conds = solve_generic_constraints(
                    path_str, code_loc, source_code=original_code)
                if src_status == "sat" and src_model is not None:
                    conditions = src_conds
                    solved_model = src_model
                elif src_status != "no-constraints":
                    fail_reason = src_status
            except Exception as e:
                print(f"[SMT] generic source extraction failed: {e}")

        # 3. Solve path constraints if mapped (ThreadPool 3s timeout inside solver)
        is_solved = 0
        _attempted_tail = exec_path[-3:] if isinstance(exec_path, list) and exec_path else ([path_str] if path_str else [])
        trigger_input = f"{fail_reason}: {json.dumps(_attempted_tail, ensure_ascii=False)}"
        if conditions:
            constraint_expr = json.dumps(conditions)
        elif _attempted_tail:
            constraint_expr = json.dumps(_attempted_tail, ensure_ascii=False)
        else:
            constraint_expr = json.dumps({"code_location": code_loc}, ensure_ascii=False)

        if conditions and solved_model is None:
            solver = SMTSolver(timeout_sec=3.0)
            res = solver.solve_path_constraints(conditions)
            if isinstance(res, dict):
                solved_model = res
            else:
                fail_reason = solver_failure_reason(res)
                trigger_input = f"{fail_reason}: {json.dumps(_attempted_tail, ensure_ascii=False)}"

        if solved_model is not None:
            if all(re.fullmatch(r"buf_\d+", str(k or "")) for k in solved_model):
                # Formulate a byte array representation matching test_target.cpp
                buf = [0] * 8
                for k, v in solved_model.items():
                    if k.startswith("buf_"):
                        try:
                            idx = int(k.split("_")[1])
                            if 0 <= idx < 8:
                                buf[idx] = int(v)
                        except Exception as e:
                            print(f"[SMT] buf index parse skip {k}={v}: {e}")
                            continue
                trigger_input = str(buf)
            else:
                # Generic target: variable mapping as JSON (keeps var names).
                trigger_input = json.dumps(solved_model, ensure_ascii=False)
            is_solved = 1

        # 4. Insert or update the result in SMTConstraint table
        # Every path stores attempted tail in DB; never bare garbage.
        with get_db_connection() as conn:
            existing = conn.execute("SELECT id FROM SMTConstraint WHERE node_id = ?", (req.node_id,)).fetchone()
            if existing:
                conn.execute(
                    "UPDATE SMTConstraint SET constraint_expr = ?, is_solved = ?, trigger_input = ? WHERE node_id = ?",
                    (constraint_expr, is_solved, trigger_input, req.node_id)
                )
            else:
                conn.execute(
                    "INSERT INTO SMTConstraint (node_id, constraint_expr, is_solved, trigger_input) VALUES (?,?,?,?)",
                    (req.node_id, constraint_expr, is_solved, trigger_input)
                )
            conn.commit()

        if is_solved:
            return {"status": "solved", "trigger_input": trigger_input,
                    "constraint_expr": constraint_expr, "attempted_path": _attempted_tail}
        return {"status": "unsolved", "trigger_input": trigger_input,
                "constraint_expr": constraint_expr, "attempted_path": _attempted_tail}
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/mutations/inject")
async def inject_mutation(req: MutationInjectRequest, background_tasks: BackgroundTasks):
    with get_db_connection() as conn:
        node = conn.execute("SELECT id FROM CornerCaseNode WHERE id=?", (req.node_id,)).fetchone()
    if not node:
        raise HTTPException(status_code=404, detail="corner-node not found")
    task_id = _new_task_id(f"inject_{req.node_id}")
    TASK_STATUS[task_id] = {"status": "processing"}

    def _inject_task():
        try:
            result = _perform_injection(req)
            TASK_STATUS[task_id] = {"status": "completed", "result": result}
        except Exception as e:
            import traceback
            tb_str = traceback.format_exc()
            print(f"[Inject Task Exception] Critical background failure:\n{tb_str}")
            detailed_err = (
                f"백그라운드 결함 주입 중 치명적인 예외가 발생했습니다.\n"
                f"==================================================\n"
                f"▶ 예외 종류: {type(e).__name__}\n"
                f"▶ 에러 메시지: {e}\n"
                f"▶ 호출된 엔드포인트: POST /api/v1/mutations/inject\n"
                f"▶ 요청 노드 ID: {req.node_id}\n"
                f"▶ 요청 패턴 ID: {req.pattern_id}\n\n"
                f"[시스템 상세 스택 트레이스]:\n{tb_str}"
                f"==================================================\n"
            )
            TASK_STATUS[task_id] = {"status": "failed", "error": detailed_err}

    background_tasks.add_task(_inject_task)
    return {"status": "accepted", "task_id": task_id}


def _perform_inject_all(program_id: int, node_ids: Optional[list[int]] = None) -> dict:
    """Full-coverage injection: explicit pid 1..20, legacy first-success semantics.

    For each pid, probe-guided node selection reuses the existing probe
    helper (_probe_func_patterns) to find the rarest queue corner whose
    execution path CONTAINS an engine match at a narrow (score-gated,
    passing) site, then injects the explicit pid via _perform_injection()
    (stealth OFF, so the legacy per-function chain with first-success break
    applies unchanged; at most 3 inject attempts per pattern). Honest-fail:
    unmatchable stays skipped with reason, never force-injected.
    Added-only response keys; single-inject untouched.
    """
    with get_db_connection() as conn:
        rows = conn.execute(
            """SELECT c.id, c.node_type, c.exec_frequency
               FROM CornerCaseNode c
               JOIN DynamicTrace d ON c.trace_id = d.id
               WHERE d.program_id = ?""",
            (program_id,)).fetchall()
    if not rows:
        raise Exception(f"no corner cases for program {program_id}")
    pool = [dict(r) for r in rows]
    if node_ids:
        wanted = set(node_ids)
        pool = [c for c in pool if c["id"] in wanted]
        _order = {nid: i for i, nid in enumerate(node_ids)}
        pool.sort(key=lambda c: _order.get(c["id"], 999))
        if not pool:
            raise Exception(f"no matching corner nodes for program {program_id}")
    else:
        pool.sort(key=lambda c: (0 if c.get("node_type") == "afl_queue" else 1,
                                 c.get("exec_frequency", 1)))
    candidates = pool[:3] if len(pool) > 3 else list(pool)

    # Probe context (mirrors _perform_injection path/container construction;
    # selection only, no injection-semantics change).
    with get_db_connection() as conn:
        prow = conn.execute(
            "SELECT file_path, original_code FROM TargetProgram WHERE id=?",
            (program_id,)).fetchone()
    if not prow:
        raise Exception(f"program {program_id} not found")
    _src_path = prow["file_path"]
    _orig_code = prow["original_code"] or ""
    _cargs: list = []
    _flags = os.path.join(os.path.dirname(_src_path), "compile_flags.txt")
    if os.path.exists(_flags):
        with open(_flags, "r") as _f:
            for _line in _f:
                _fl = _line.strip()
                if _fl and not _fl.startswith("-l"):
                    _cargs.append(_fl)
    _cargs.extend(["-I/usr/local/include", "-I/usr/include", "-I/usr/include/boost"])
    _rel_src = normalize_project_relative_path(_src_path, BASE_DIR)
    _container_src = f"/app/{_rel_src}"
    _rel_eng = normalize_project_relative_path(MUTATION_ENGINE_BIN, BASE_DIR)
    _container_eng = f"/app/{_rel_eng}"
    _container_cargs: list = []
    for _arg in _cargs:
        _rel_arg = normalize_project_relative_path(_arg, BASE_DIR)
        if "temp_targets/" in _rel_arg or "core/" in _rel_arg:
            _container_cargs.append(f"/app/{_rel_arg}")
        else:
            _container_cargs.append(_arg.replace("\\", "/"))
    _mounts = {_host_to_docker_mount(os.path.abspath(BASE_DIR)): "/app"}
    with get_db_connection() as conn:
        _nrows = conn.execute(
            """SELECT c.id, c.code_location, d.execution_path
               FROM CornerCaseNode c JOIN DynamicTrace d ON c.trace_id = d.id
               WHERE d.program_id = ?""",
            (program_id,)).fetchall()
    _nctx = {r["id"]: (r["execution_path"], r["code_location"] or "") for r in _nrows}
    _funcs_of: dict = {}
    for _c in pool:
        _ep, _cl = _nctx.get(_c["id"], ("", ""))
        try:
            _funcs_of[_c["id"]] = _derive_target_func_list(_ep, _cl)
        except Exception:
            _funcs_of[_c["id"]] = []
    _all_funcs: list = []
    for _c in pool:
        for _fn in _funcs_of.get(_c["id"], []):
            if _fn and _fn not in _all_funcs:
                _all_funcs.append(_fn)
    _match_cache: dict = {}

    def _matched_pids(_func: str):
        if _func not in _match_cache:
            try:
                _match_cache[_func] = _probe_func_patterns(
                    _container_eng, _container_src, _func,
                    _container_cargs, _mounts)
            except Exception as _e:
                print(f"[Inject-All] probe failed for {_func}: {_e}")
                _match_cache[_func] = None
        return _match_cache[_func]

    def _passes(_nid: int, _func: str) -> bool:
        _ep, _cl = _nctx.get(_nid, ("", ""))
        try:
            _s, _r = score_site(_func, _orig_code, _ep)
        except Exception as _e:
            print(f"[Inject-All] score failed for {_func}: {_e}")
            return False
        return int(_s) >= NARROW_SITE_THRESHOLD

    for _fn in list(_all_funcs):
        _matched_pids(_fn)

    per_pattern: list = []
    mutants: list = []
    for pid in sorted(PATTERN_REGISTRY.keys()):
        _matching = sorted({f for f in _all_funcs
                            if _match_cache.get(f) and pid in _match_cache[f]})
        _has_unknown = any(v is None for v in _match_cache.values())
        _ranked: list = []
        for _c in pool:
            _fl = _funcs_of.get(_c["id"], [])
            _hit = [f for f in _fl if f in _matching]
            if _hit and any(_passes(_c["id"], f) for f in _hit):
                _ranked.append(_c)
                if len(_ranked) >= 3:
                    break
        _filewide = [_c for _c in pool if not _funcs_of.get(_c["id"])]
        _tried = (_ranked + [c for c in _filewide if c not in _ranked])[:3]
        if not _tried and _has_unknown:
            _tried = candidates
        last_err = ""
        done = None
        used_node: Optional[int] = None
        for cand in _tried:
            try:
                single = MutationInjectRequest(
                    node_id=cand["id"], pattern_id=pid, stealth=False)
                done = _perform_injection(single)
                used_node = cand["id"]
                break
            except Exception as e:
                last_err = str(e)[:500]
                continue
        if done is not None:
            try:
                _bin = done.get("mutant_binary_path") or ""
                _mid = done.get("mutant_id")
                if _bin and os.path.exists(_bin):
                    _old_src = _bin + ".cpp"
                    _new_bin = f"{_bin}_p{pid}"
                    _new_src = _new_bin + ".cpp"
                    if os.path.exists(_old_src):
                        shutil.copy2(_old_src, _new_src)
                    shutil.copy2(_bin, _new_bin)
                    with get_db_connection() as conn:
                        conn.execute(
                            "UPDATE MutantRecord SET mutant_binary_path=? WHERE id=?",
                            (_new_bin, _mid))
                        conn.commit()
                    done["mutant_binary_path"] = _new_bin
            except Exception as e:
                print(f"[Inject-All] snapshot failed for p{pid}: {e}")
            pname = PATTERN_REGISTRY.get(pid, f"Pattern-{pid}")
            per_pattern.append({"pattern_id": pid, "pattern_name": pname,
                                "status": "injected", "node_id": used_node,
                                "mutant_id": done.get("mutant_id")})
            mutants.append({"mutant_id": done.get("mutant_id"),
                            "node_id": used_node,
                            "pattern_id": pid, "pattern_name": pname,
                            "original_code": done.get("original_code"),
                            "mutated_code": done.get("mutated_code"),
                            "mutations_applied": done.get("mutations_applied", []),
                            "mutant_binary_path": done.get("mutant_binary_path"),
                            "trigger_input": ""})
        else:
            if not _tried:
                if not _matching:
                    reason = "no engine match on any corner path (probe)"
                else:
                    reason = ("engine matches exist but no narrow passing site "
                              f"(score<{NARROW_SITE_THRESHOLD}) on corner paths; "
                              "no inject attempted")
            else:
                reason = last_err or f"no engine match at passing sites for p{pid}"
            per_pattern.append({"pattern_id": pid,
                                "pattern_name": PATTERN_REGISTRY.get(pid, f"Pattern-{pid}"),
                                "status": "skipped", "reason": reason})
    return {"status": "success", "program_id": program_id,
            "mutants": mutants, "per_pattern": per_pattern}


@app.post("/api/v1/mutations/inject-all")
async def inject_all_mutations(req: MutationsInjectAllRequest,
                               background_tasks: BackgroundTasks):
    with get_db_connection() as conn:
        prog = conn.execute("SELECT id FROM TargetProgram WHERE id=?",
                            (req.program_id,)).fetchone()
    if not prog:
        raise HTTPException(status_code=404, detail="program not found")
    task_id = _new_task_id(f"injectall_{req.program_id}")
    TASK_STATUS[task_id] = {"status": "processing"}

    def _inject_all_task():
        try:
            result = _perform_inject_all(req.program_id, req.node_ids)
            TASK_STATUS[task_id] = {"status": "completed", "result": result}
        except Exception as e:
            tb_str = traceback.format_exc()
            print(f"[Inject-All Task Exception]:\n{tb_str}")
            detailed_err = (
                "백그라운드 전체 커버리지 주입 중 치명적인 예외가 발생했습니다.\n"
                "==================================================\n"
                f"▶ 예외 종류: {type(e).__name__}\n"
                f"▶ 에러 메시지: {e}\n"
                f"▶ 호출된 엔드포인트: POST /api/v1/mutations/inject-all\n"
                f"▶ 요청 프로그램 ID: {req.program_id}\n\n"
                f"[시스템 상세 스택 트레이스]:\n{tb_str}"
                "==================================================\n"
            )
            TASK_STATUS[task_id] = {"status": "failed", "error": detailed_err}

    background_tasks.add_task(_inject_all_task)
    return {"status": "accepted", "task_id": task_id}


def normalize_project_relative_path(path_str: str, base_dir: str) -> str:
    """
    윈도우 절대 경로, 리눅스 절대 경로, WSL 마운트 경로(/mnt/c/...) 등 
    그 어떤 형태의 경로가 들어와도 프로젝트 루트(base_dir) 기준의 순수한 상대 경로로 정규화합니다.
    """
    p = path_str.replace("\\", "/").strip()
    base = base_dir.replace("\\", "/").strip()
    
    if p.startswith("/mnt/"):
        parts = p.split("/")
        if len(parts) > 2:
            p = f"{parts[2]}:/" + "/".join(parts[3:])
            
    if base.startswith("/mnt/"):
        parts = base.split("/")
        if len(parts) > 2:
            base = f"{parts[2]}:/" + "/".join(parts[3:])
            
    if len(p) > 1 and p[1] == ":":
        p = p[0].lower() + p[1:]
    if len(base) > 1 and base[1] == ":":
        base = base[0].lower() + base[1:]
        
    if p.startswith(base):
        return p[len(base):].lstrip("/")
        
    if "temp_targets/" in p:
        idx = p.find("temp_targets/")
        return p[idx:]
        
    # [CWD 미아 영구 방어막]
    # os.path.relpath는 내부적으로 os.getcwd()를 조회하므로, 임시폴더 삭제 등으로 CWD가 미아가 되면
    # FileNotFoundError 가 발생합니다. 이를 완벽하게 우회하는 순수 인메모리 경로 상대화 로직을 이식합니다.
    p_norm = p.lower()
    base_norm = base.lower()
    if p_norm.startswith(base_norm):
        return p[len(base):].lstrip("/").replace("\\", "/")
        
    try:
        return os.path.relpath(path_str, base_dir).replace("\\", "/")
    except Exception:
        # 시스템 CWD가 소실되었을 때의 철통 방어 fallback
        for token in ["temp_targets", "backend", "core"]:
            if token in p:
                idx = p.find(token)
                return p[idx:]
        return os.path.basename(path_str)


_WRAPPER_FUNC_NAMES = frozenset([
    "LLVMFuzzerTestOneInput", "FuzzedDataProvider", "static_analysis", "Main",
])

def _clean_func_token(tok: str) -> str:
    name = tok.split(" (")[0] if " (" in tok else tok.split("(")[0]
    name = name.split("::")[-1].strip()
    return name

def _derive_target_func_list(execution_path, code_location: str) -> list:
    """실행 경로의 함수들을 최심부부터 순서대로 반환한다(중복 제거)."""
    cands = []
    if isinstance(execution_path, list):
        cands = execution_path
    elif isinstance(execution_path, str) and execution_path:
        try:
            loaded = json.loads(execution_path)
            if isinstance(loaded, list):
                cands = loaded
        except Exception:
            cands = []
    if not cands and code_location:
        m = re.search(r'_depth\d+_(.+)$', code_location)
        if m:
            cands = [m.group(1)]
    ordered: list = []
    for tok in reversed(cands or []):
        if not isinstance(tok, str):
            continue
        if tok.startswith(("CRASH(", "EXIT(", "common_path_edges=",
                            "rare_edges=", "total_cov=")):
            continue
        name = _clean_func_token(tok)
        if not name or name in _WRAPPER_FUNC_NAMES:
            continue
        if not re.match(r'^[~A-Za-z_][\w]*$', name):
            continue
        if name not in ordered:
            ordered.append(name)
    return ordered

def _derive_target_func(execution_path, code_location: str) -> str:
    lst = _derive_target_func_list(execution_path, code_location)
    return lst[0] if lst else ""

def _probe_func_patterns(engine_bin: str, source_path: str, target_func: str,
                         compile_args: list, mounts: dict) -> Optional[set]:
    """해당 함수에 매칭되는 패턴 ID 집합을 1회 실행으로 조사한다. 실패 시 None."""
    try:
        cmd = [engine_bin, source_path, "--pattern-id=0"]
        if target_func:
            cmd.append(f"--target-func={target_func}")
        cmd.extend(["--"] + compile_args)
        res = _run_cmd_in_docker(cmd, mounts=mounts, network="bridge", timeout=90)
        stdout_str = res.stdout.decode('utf-8', errors='ignore') if isinstance(res.stdout, bytes) else str(res.stdout)
        if res.returncode != 0:
            return None
        try:
            output = json.loads(stdout_str)
        except json.JSONDecodeError:
            return None
        matched = set()
        for m in output.get("mutations", []):
            try:
                pid = int(m.get("pattern_id", -1))
            except (TypeError, ValueError, AttributeError):
                continue
            if pid in PATTERN_REGISTRY:
                matched.add(pid)
        return matched
    except Exception as e:
        print(f"[Probe Warning] {e}")
        return None


def _stealth_engine_apply(engine_bin_c: str, pid: int,
                          func: str, compile_args_c: list, mounts: dict,
                          working_code: str, tmp_host_path: str):
    """Apply one engine pattern@site to working_code via a scratch file.

    The original program file is never touched; the engine reads the scratch
    copy.     Returns ((new_code, pattern_mutations), None) on success or
    (None, reason) when the pattern leaves no genuine match at the site.
    """
    with open(tmp_host_path, "w", encoding="utf-8") as f:
        f.write(working_code)
    rel_tmp = normalize_project_relative_path(tmp_host_path, BASE_DIR)
    container_tmp = f"/app/{rel_tmp}"
    cmd = [engine_bin_c, container_tmp, f"--pattern-id={pid}"]
    if func:
        cmd.append(f"--target-func={func}")
    cmd.extend(["--"] + compile_args_c)
    res = _run_cmd_in_docker(cmd, mounts=mounts, network="bridge", timeout=90)
    stdout_str = res.stdout.decode("utf-8", errors="ignore") if isinstance(res.stdout, bytes) else str(res.stdout)
    if res.returncode != 0:
        return None, f"engine-rc={res.returncode}"
    try:
        output = json.loads(stdout_str)
    except Exception:
        return None, "engine-json-parse-failed"
    m_code, m_list = output.get("mutated_code", ""), output.get("mutations", [])
    kept = []
    for m in m_list or []:
        try:
            if int(m.get("pattern_id", -1)) == pid:
                kept.append(m)
        except (TypeError, ValueError, AttributeError):
            continue
    if m_code and m_code.strip() != working_code.strip() and kept:
        return (m_code, kept), None
    return None, "no-mutation(no match at site)"


def _perform_stealth_chain(req: MutationInjectRequest, original_code: str, ctx: dict):
    """Stealth per-pattern chaining: best narrow site per pattern, one mutant.

    Path-gated: the node's FULL execution-path constraints are solved once
    and scored for tightness; engine probing is restricted to functions on
    passing paths (score >= NARROW_SITE_THRESHOLD, deepest-first). Each
    pattern is proven in isolation (single-pattern probe, orig vs probe
    differential on the node trigger); unproven patterns are dropped. The
    surviving patterns are rebuilt into one chained mutant.
    """
    cands = list(ctx.get("target_func_candidates") or [])
    prog_id = ctx.get("program_id")
    orig_bin = ctx.get("orig_binary_host") or ""
    print(f"[Stealth] node={req.node_id} candidates(deepest-first)={cands}")

    site_scores: list = []
    # Path-based gate: solve the FULL execution-path constraints once
    # (same solve_generic_constraints construction solve_smt uses) and
    # score tightness on the RESULTING set. Per-function header mining
    # skipped genuine sites whose own function has no equality header,
    # so the path score decides; engine probing is then restricted to
    # functions on passing paths (score >= NARROW_SITE_THRESHOLD).
    _raw_path = ctx.get("score_path_conditions")
    _code_loc = ctx.get("score_code_loc") or ""
    if isinstance(_raw_path, (list, tuple)):
        _path_str = " -> ".join(str(p) for p in _raw_path)
    else:
        _raw_s = str(_raw_path or "")
        try:
            _loaded = json.loads(_raw_s) if _raw_s else None
            if isinstance(_loaded, list):
                _path_str = " -> ".join(str(p) for p in _loaded)
            else:
                _path_str = _raw_s
        except Exception:
            _path_str = _raw_s
    try:
        _ps, _pr, _pconds = score_path_tightness(
            _path_str, _code_loc, source_code=original_code)
    except Exception as e:
        print(f"[Stealth] path scorer error: {e}")
        _ps, _pr, _pconds = 0, "no-constraint", []
    for func in cands:
        if not func:
            continue
        entry = {"func": func, "score": int(_ps), "injected": False}
        if _pr:
            entry["reason"] = _pr
        site_scores.append(entry)
    if site_scores:
        print(f"[Stealth] path score={int(_ps)} reason={_pr} "
              f"conds={_pconds} sites: {site_scores}")
    else:
        print(f"[Stealth] path score={int(_ps)} reason={_pr} conds={_pconds}")
    _path_score, _path_reason = int(_ps), _pr

    stdin_raw, trigger_input, constraint_expr_text = _resolve_trigger_detail(
        req.node_id, original_code, ctx.get("score_path_conditions"),
        ctx.get("score_code_loc"))
    if stdin_raw is None:
        raise Exception("[Stealth] no usable trigger for node "
                        f"{req.node_id}; per-pattern proof impossible, aborting.")
    if not orig_bin or not os.path.exists(orig_bin):
        raise Exception("[Stealth] original binary missing; differential proof "
                        "impossible, aborting.")
    stdin_bytes, sanitize_log = _sanitize_trigger_stdin(
        req.node_id, stdin_raw, trigger_input, constraint_expr_text, orig_bin)
    trigger_was_sanitized = bool(stdin_bytes is not None
                                 and bytes(stdin_bytes) != bytes(stdin_raw))
    if stdin_bytes is None:
        raise Exception("[Stealth] no usable trigger for node "
                        f"{req.node_id} (vacuous: crashes pre-existing path, "
                        "no clean orig baseline); per-pattern proof impossible, "
                        "aborting.")

    per_pattern: list = []
    skipped: list = []
    for pid in sorted(PATTERN_REGISTRY.keys()):
        if _path_score < NARROW_SITE_THRESHOLD:
            reason = f"no narrow path (path score={_path_score} reason={_path_reason})"
            print(f"[Stealth] pattern {pid} skipped: {reason}")
            skipped.append({"pattern_id": pid, "site": None,
                            "reason": reason})
            continue
        proven_site = None
        proven_code = None
        proven_muts = None
        last_reason = ""
        last_site = None
        match_site = None
        match_reason = ""
        for func in cands:
            if not func:
                continue
            last_site = func
            _res, err = _stealth_engine_apply(
                ctx["container_engine_bin"], pid,
                func, ctx["container_compile_args"], ctx["mounts"],
                original_code, os.path.join(
                    os.path.dirname(os.path.abspath(ctx["host_source_path"])),
                    f".stealth_probe_p{pid}.cpp"))
            if err is not None:
                last_reason = f"engine left no genuine match at {func}: {err}"
                print(f"[Stealth] pattern {pid} no match at {func}: {err}")
                continue
            probe_code, probe_muts = _res
            if match_site is None:
                match_site, match_reason = func, ""
            prog_dir = os.path.dirname(os.path.abspath(ctx["host_source_path"]))
            probe_src = os.path.join(prog_dir, f".stealth_probe_p{pid}.cpp")
            probe_bin = os.path.join(prog_dir, f".stealth_probe_p{pid}")
            try:
                with open(probe_src, "w", encoding="utf-8") as f:
                    f.write(probe_code)
                compile_err = _compile_regular(probe_src, probe_bin)
                if compile_err or not os.path.exists(probe_bin):
                    last_reason = f"probe-compile-failed: {(compile_err or '')[:200]}"
                    if match_site is not None and not match_reason:
                        match_reason = f"{last_reason} at {func}"
                    print(f"[Stealth] pattern {pid} skipped at {func}: {last_reason}")
                    continue
                results, batch_err = _run_validation_batch(
                    orig_bin, probe_bin, [stdin_bytes], timeout_per_run=5)
                div_detail = "no-result"
                proven = False
                for r1, r2, e in results:
                    div_detail = f"orig_rc={r1} probe_rc={r2} outdiv={e}"
                    proven = bool(r1 != r2 or e == 1)
                    break
                if batch_err and not results:
                    last_reason = f"probe batch failed: {batch_err}"
                    if match_site is not None and not match_reason:
                        match_reason = f"{last_reason} at {func}"
                    print(f"[Stealth] pattern {pid} skipped at {func}: {last_reason}")
                    continue
                if not proven:
                    last_reason = f"trigger-not-differential ({div_detail})"
                    if match_site is not None and not match_reason:
                        match_reason = f"{last_reason} at {func}"
                    print(f"[Stealth] pattern {pid} not differential at {func} ({div_detail})")
                    continue
                print(f"[Stealth] pattern {pid} PROVEN at {func} "
                      f"score={_path_score} ({div_detail})")
                proven_site, proven_code, proven_muts = func, probe_code, probe_muts
                break
            finally:
                for p in (probe_src, probe_bin):
                    try:
                        if os.path.exists(p):
                            os.remove(p)
                    except Exception:
                        pass
        if proven_site is None:
            if match_site is not None:
                reason = match_reason or (last_reason or f"engine matched at {match_site} but unproven")
                rep_site = match_site
            else:
                reason = last_reason or f"no engine match on passing path (score={_path_score})"
                rep_site = last_site
            print(f"[Stealth] pattern {pid} skipped: {reason}")
            skipped.append({"pattern_id": pid, "site": rep_site,
                            "score": _path_score, "reason": reason})
            continue
        per_pattern.append({"pattern_id": pid, "site": proven_site,
                            "score": _path_score, "trigger_kill": True,
                            "_code": proven_code, "_muts": proven_muts})

    kept = [p for p in per_pattern if p.get("trigger_kill")]
    if not kept:
        detail = "; ".join(
            f"p{s['pattern_id']}@{s.get('site')}:{s.get('reason')}" for s in skipped)
        raise Exception("[Stealth] no pattern survived differential proof. "
                        f"Skipped: {detail}")

    prog_dir = os.path.dirname(os.path.abspath(ctx["host_source_path"]))
    chain_tmp = os.path.join(prog_dir, ".stealth_chain_tmp.cpp")
    working_code = original_code
    final_muts: list = []
    dropped: list = []
    try:
        for p in sorted(kept, key=lambda x: x["pattern_id"]):
            _res2, err = _stealth_engine_apply(
                ctx["container_engine_bin"],
                p["pattern_id"], p["site"], ctx["container_compile_args"],
                ctx["mounts"], working_code, chain_tmp)
            if err is None:
                new_code, muts = _res2
            else:
                new_code, muts = None, None
            if err:
                reason = f"chain-no-mutation on rebuild: {err}"
                print(f"[Stealth] pattern {p['pattern_id']} DROPPED: {reason}")
                dropped.append({"pattern_id": p["pattern_id"],
                                "site": p["site"], "reason": reason})
                continue
            working_code = new_code
            final_muts.extend(muts)
    finally:
        try:
            if os.path.exists(chain_tmp):
                os.remove(chain_tmp)
        except Exception:
            pass
    kept = [p for p in kept
            if not any(d["pattern_id"] == p["pattern_id"] for d in dropped)]
    skipped.extend(dropped)
    if not kept or working_code.strip() == original_code.strip():
        detail = "; ".join(
            f"p{s['pattern_id']}@{s.get('site')}:{s.get('reason')}" for s in skipped)
        raise Exception("[Stealth] chain rebuild left no proven fault. "
                        f"Skipped: {detail}")

    host_src = ctx.get("host_source_file_path") or ""
    if host_src and os.path.exists(host_src):
        try:
            with open(host_src, "r", encoding="utf-8") as f:
                _cur = f.read()
            if _cur.strip() != original_code.strip():
                with open(host_src, "w", encoding="utf-8") as f:
                    f.write(original_code)
                print("[Stealth] restored external modification of original source")
        except Exception as e:
            print(f"[Stealth] original-source safety check failed: {e}")

    base = os.path.basename(ctx["host_source_path"])
    stem = os.path.splitext(base)[0]
    mutant_src = os.path.join(os.path.dirname(ctx["host_source_path"]),
                              f"{stem}_mutant.cpp")
    with open(mutant_src, "w", encoding="utf-8") as f:
        f.write(working_code)
    mutant_bin = mutant_src.replace(".cpp", "")
    try:
        compile_err = _compile_regular(mutant_src, mutant_bin)
    except Exception as compile_exc:
        compile_err = f"Compilation exception: {type(compile_exc).__name__}: {compile_exc}"
    if compile_err:
        if os.path.exists(mutant_src):
            os.remove(mutant_src)
        raise Exception("[Stealth] Mutant compilation failed. "
                        f"Compiler output:\n{compile_err}")

    final_kill = False
    try:
        results, batch_err = _run_validation_batch(
            orig_bin, mutant_bin, [stdin_bytes], timeout_per_run=5)
        for r1, r2, e in results:
            final_kill = bool(r1 != r2 or e == 1)
            print(f"[Stealth] final differential orig_rc={r1} mut_rc={r2} "
                  f"outdiv={e} trigger_kill={final_kill}")
            break
    except Exception as e:
        print(f"[Stealth] final differential error (non-fatal): {e}")

    for p in kept:
        for entry in site_scores:
            if entry.get("func") == p["site"]:
                entry["injected"] = True
    kept_ids = [p["pattern_id"] for p in sorted(kept, key=lambda x: x["pattern_id"])]
    combined_name = " + ".join(
        dict.fromkeys(PATTERN_REGISTRY.get(p, f"Pattern-{p}") for p in kept_ids))
    req.pattern_id = kept_ids[0]
    mutant_id = db.insert_mutant(
        prog_id, req.node_id, req.pattern_id, original_code, working_code,
        mutant_bin, injected_pattern_name=combined_name)
    print(f"[Stealth] chained mutant {mutant_id}: patterns={kept_ids} "
          f"skipped={len(skipped)} trigger_kill={final_kill}")
    return {
        "status": "success",
        "mutant_id": mutant_id,
        "pattern_name": combined_name,
        "original_code": original_code,
        "mutated_code": working_code,
        "mutations_applied": final_muts,
        "mutant_binary_path": mutant_bin,
        "site_scores": site_scores,
        "trigger_kill": bool(final_kill),
        "trigger_sanitized": bool(trigger_was_sanitized),
        "trigger_bytes": list(stdin_bytes),
        "trigger_sanitize_log": list(sanitize_log),
        "stealth": True,
        "per_pattern": [{k: p[k] for k in ("pattern_id", "site", "score", "trigger_kill")} for p in kept],
        "skipped_patterns": [{k: s.get(k) for k in ("pattern_id", "site", "score", "reason") if k in s} for s in skipped],
    }


def _perform_injection(req: MutationInjectRequest):
    actual_node_id: Optional[int] = None
    row = None
    target_func_candidates: list = []
    _score_path_conditions = ""
    _score_code_loc = ""
    try:
        with get_db_connection() as conn:
            row = conn.execute(
                """SELECT t.id as program_id, t.file_path, t.original_code, t.source_file_path,
                   t.binary_path
                   FROM TargetProgram t
                   JOIN DynamicTrace d ON d.program_id = t.id
                   JOIN CornerCaseNode c ON c.trace_id = d.id
                   WHERE c.id = ?""", (req.node_id,)
            ).fetchone()
        if row:
            actual_node_id = req.node_id
            try:
                with get_db_connection() as conn:
                    nrow = conn.execute(
                        """SELECT c.node_type, c.code_location, d.execution_path
                           FROM CornerCaseNode c JOIN DynamicTrace d ON c.trace_id = d.id
                           WHERE c.id = ?""", (req.node_id,)).fetchone()
                if nrow:
                    cloc = nrow["code_location"] or ""
                    _score_code_loc = cloc
                    _score_path_conditions = nrow["execution_path"] or ""
                    target_func_candidates = _derive_target_func_list(
                        nrow["execution_path"], cloc)
                    if target_func_candidates:
                        print(f"[Injection Scope] candidates (deepest-first): {target_func_candidates}")
            except Exception as e:
                print(f"[Injection Scope] derive failed, file-wide fallback: {e}")
    except Exception as e:
        print(f"[Mutation Error] Failed to query program via CornerCaseNode: {e}")
        pass

    if not row: raise HTTPException(status_code=404, detail="corner-node not found")

    program_id, source_path, original_code = row["program_id"], row["file_path"], row["original_code"]
    source_file_path = row["source_file_path"] if "source_file_path" in row.keys() and row["source_file_path"] else source_path
    _orig_binary_db = row["binary_path"] if "binary_path" in row.keys() and row["binary_path"] else ""
    if _orig_binary_db:
        try:
            _orig_binary_host = os.path.abspath(
                os.path.join(BASE_DIR, normalize_project_relative_path(_orig_binary_db, BASE_DIR)))
            if not os.path.exists(_orig_binary_host):
                print(f"[Trigger Kill] original binary missing on host: {_orig_binary_host} (differential check will read False)")
                _orig_binary_host = ""
        except Exception as e:
            print(f"[Trigger Kill] original binary resolve failed: {e}")
            _orig_binary_host = ""
    else:
        _orig_binary_host = ""

    if not os.path.exists(MUTATION_ENGINE_BIN):
        raise Exception("MutationEngine 바이너리 누락")

    patterns = [req.pattern_id] if req.pattern_id != 0 else list(PATTERN_REGISTRY.keys())
    successful_pattern, mutated_code, mutations = None, "", []

    # compile_flags.txt 에서 컴파일 include/define 플래그들을 추출하여 Clang AST 분석 인자로 전달
    # [AST-only] -l* 제외: Clang AST 파싱은 링크하지 않으므로 라이브러리 링크 플래그만 제외.
    # _compile_regular/_compile_afl용 compile_flags.txt 원본에는 -l/-L/-Wl,-rpath 그대로 보존됨.
    compile_args = []
    flags_file = os.path.join(os.path.dirname(source_path), "compile_flags.txt")
    if os.path.exists(flags_file):
        with open(flags_file, "r") as f:
            for line in f:
                flag = line.strip()
                if flag and not flag.startswith("-l"):
                    compile_args.append(flag)

    # 도커 샌드박스의 핵심 시스템 의존성 헤더 기본 탑재 (QuantLib, Boost 헤더 해석 보장)
    compile_args.extend([
        "-I/usr/local/include",
        "-I/usr/include",
        "-I/usr/include/boost"
    ])

    last_error_detail = ""
    # MutationEngine 은 libclang-cpp.so.16 의존성이 있으므로 LLVM 16이 없는 backend 대신 sandbox 내부에서 안전하게 실행함.
    # [플랫폼 독립적 완벽 경로 매핑] normalize_project_relative_path 를 통해 모든 하이브리드 경로 완전 극복
    rel_source = normalize_project_relative_path(source_path, BASE_DIR)
    container_source_path = f"/app/{rel_source}"
    
    rel_engine = normalize_project_relative_path(MUTATION_ENGINE_BIN, BASE_DIR)
    container_engine_bin = f"/app/{rel_engine}"
    
    # 컴파일 인자 중 호스트 상의 절대 경로를 컨테이너 내부 /app 경로로 일괄 매핑
    container_compile_args = []
    for arg in compile_args:
        rel_arg = normalize_project_relative_path(arg, BASE_DIR)
        if "temp_targets/" in rel_arg or "core/" in rel_arg:
            container_compile_args.append(f"/app/{rel_arg}")
        else:
            container_compile_args.append(arg.replace("\\", "/"))

    mounts = { _host_to_docker_mount(os.path.abspath(BASE_DIR)): "/app" }

    # Stealth per-pattern chaining (opt-in): pattern_id=0 + stealth=true routes
    # here. Legacy per-function chaining below is untouched when stealth is off.
    if req.pattern_id == 0 and bool(getattr(req, "stealth", False)):
        _stealth_ctx = {
            "program_id": program_id,
            "source_path": source_path,
            "source_file_path": source_file_path,
            "host_source_path": os.path.abspath(os.path.join(BASE_DIR, rel_source)),
            "host_source_file_path": os.path.abspath(os.path.join(BASE_DIR, normalize_project_relative_path(source_file_path, BASE_DIR))) if source_file_path else "",
            "orig_binary_host": _orig_binary_host,
            "container_engine_bin": container_engine_bin,
            "container_source_path": container_source_path,
            "container_compile_args": container_compile_args,
            "mounts": mounts,
            "target_func_candidates": target_func_candidates,
            "score_path_conditions": _score_path_conditions,
            "score_code_loc": _score_code_loc,
        }
        return _perform_stealth_chain(req, original_code, _stealth_ctx)

    # [핵심 변경] Auto Detect(pattern_id=0)일 때 모든 매칭 패턴을 순차 적용
    # 각 패턴의 출력이 다음 패턴의 입력이 되어 CWE-190 + CWE-193이 동시에 주입됩니다
    all_mutations = []
    all_successful_patterns = []
    working_code = original_code  # 현재 작업 중인 코드 (패턴마다 갱신)
    host_source_path_resolved = os.path.abspath(os.path.join(BASE_DIR, rel_source))

    _tried_funcs: list = []
    site_scores: list = []
    _score_index: dict = {}
    for target_func in (target_func_candidates or [""]):
        _tried_funcs.append(target_func or "(file-wide)")
        if target_func_candidates:
            print(f"[Injection Scope] trying func: {target_func or '(file-wide)'}")
        # Stealth preset: score BEFORE engine probe; broad sites never fault.
        if target_func:
            try:
                _s, _r = score_site(target_func, original_code,
                                    _score_path_conditions)
            except Exception as e:
                print(f"[Injection Score] scorer error for {target_func}: {e}")
                _s, _r = 0, "no-constraint"
            entry = {"func": target_func, "score": int(_s), "injected": False}
            if _r:
                entry["reason"] = _r
            site_scores.append(entry)
            _score_index[target_func] = entry
            if int(_s) < NARROW_SITE_THRESHOLD:
                print(f"[Injection Score] skip func: {target_func} "
                      f"score={int(_s)} reason={_r} "
                      f"(<{NARROW_SITE_THRESHOLD}, stealth preset)")
                continue
            print(f"[Injection Score] pass func: {target_func} score={int(_s)}")
        chain_pids = patterns
        if req.pattern_id == 0:
            probed = _probe_func_patterns(container_engine_bin, container_source_path,
                                          target_func, container_compile_args, mounts)
            if probed is not None:
                if not probed:
                    print(f"[Injection Scope] no match in func: {target_func or '(file-wide)'} (skipped)")
                    continue
                chain_pids = [p for p in patterns if p in probed]
        for pid in chain_pids:
            try:
                cmd = [container_engine_bin, container_source_path, f"--pattern-id={pid}"]
                if target_func:
                    cmd.append(f"--target-func={target_func}")
                cmd.extend(["--"] + container_compile_args)
                print(f"[Mutation Trace] Executing MutationEngine inside Sandbox: {' '.join(cmd)}")
                res = _run_cmd_in_docker(cmd, mounts=mounts, network="bridge", timeout=90)

                stdout_str = res.stdout.decode('utf-8', errors='ignore') if isinstance(res.stdout, bytes) else str(res.stdout)
                stderr_str = res.stderr.decode('utf-8', errors='ignore') if isinstance(res.stderr, bytes) else str(res.stderr)

                if res.returncode != 0:
                    print(f"[Mutation Warning] MutationEngine exited with code {res.returncode}.\nStderr: {stderr_str}\nStdout: {stdout_str}")
                    last_error_detail = f"ExitCode: {res.returncode}\nStderr: {stderr_str[:500]}"
                    continue

                try:
                    output = json.loads(stdout_str)
                except json.JSONDecodeError as je:
                    print(f"[Mutation Error] Failed to parse JSON. Stdout was:\n{stdout_str}\nError: {je}")
                    last_error_detail = f"JSON Parse Error. Stdout: {stdout_str[:300]}"
                    continue

                m_code, m_list = output.get("mutated_code", ""), output.get("mutations", [])
                if m_code and m_code.strip() != working_code.strip():
                    all_successful_patterns.append(pid)
                    all_mutations.extend(m_list)
                    working_code = m_code
                    if target_func and target_func in _score_index:
                        _score_index[target_func]["injected"] = True
                    # 엔진은 매번 파일을 읽으므로 다음 패턴이 이번 결과 위에서
                    # 동작하도록 작업용 복사본(temp_targets)에만 쓴다. 원본 repo
                    # 파일(host_source_file_path)은 절대 건드리지 않는다.
                    if os.path.exists(host_source_path_resolved):
                        with open(host_source_path_resolved, "w", encoding="utf-8") as f:
                            f.write(working_code)
                    print(f"[Mutation Success] Pattern {pid} ({PATTERN_REGISTRY.get(pid, '?')}) applied! Total mutations so far: {len(all_mutations)}")
                    # Auto Detect가 아니면 첫 성공에서 멈춤 (특정 패턴 지정 시)
                    if req.pattern_id != 0:
                        break
                else:
                    last_error_detail = "Generated code was identical to working code (No mutations matched)."
            except Exception as e:
                import traceback
                tb_str = traceback.format_exc()
                print(f"[Mutation Exception] Unexpected failure:\n{tb_str}")
                last_error_detail = f"오류 유형: {type(e).__name__}\n상세 에러: {e}\n\n[파이썬 스택 트레이스]:\n{tb_str}"
                continue
        if target_func and all_successful_patterns:
            print(f"[Injection Scope] {len(all_successful_patterns)} pattern(s) so far after func: {target_func}")
    if not all_successful_patterns and len(_tried_funcs) > 1:
        last_error_detail = f"Tried funcs {_tried_funcs}: " + last_error_detail
    if site_scores and not all_successful_patterns:
        _skipped = [f"{s['func']}(score={s['score']},reason={s.get('reason')})"
                    for s in site_scores if not s.get("injected")]
        if _skipped and len(_skipped) == len(site_scores):
            last_error_detail = (f"All {len(site_scores)} candidate site(s) skipped "
                                 f"by narrow-trigger gate: " + "; ".join(_skipped)
                                 + " | " + last_error_detail)

    # [US-06] Safety restore: chaining no longer overwrites the original file
    # (working_code stays in-memory), so this only repairs external damage.
    if os.path.exists(host_source_path_resolved) and all_successful_patterns:
        try:
            with open(host_source_path_resolved, "r", encoding="utf-8") as f:
                _current = f.read()
        except Exception as e:
            print(f"[US-06] safety-restore read failed: {e}")
            _current = None
        if _current is not None and _current.strip() != original_code.strip():
            with open(host_source_path_resolved, "w", encoding="utf-8") as f:
                f.write(original_code)

    if not all_successful_patterns:
        raise Exception(f"주입 가능한 취약점 패턴 미발견\n[에러 상세]:\n{last_error_detail}")

    successful_pattern = all_successful_patterns[0]
    mutated_code = working_code
    mutations = all_mutations
    # 적용된 패턴들의 이름을 결합 (중복 제거, 순서 유지)
    combined_pattern_name = " + ".join(
        dict.fromkeys(PATTERN_REGISTRY.get(p, f"Pattern-{p}") for p in all_successful_patterns))
    req.pattern_id = all_successful_patterns[0]  # DB 저장용 (첫 번째 패턴 ID)

    mutant_binary_path = ""
    # DB에 들어있던 Linux 형태의 하이브리드 경로들을 윈도우 호스트가 안전하게 쓸 수 있는 물리적 절대 경로로 복구
    host_source_path = os.path.abspath(os.path.join(BASE_DIR, rel_source))
    host_source_file_path = os.path.abspath(os.path.join(BASE_DIR, normalize_project_relative_path(source_file_path, BASE_DIR))) if source_file_path else host_source_path

    mutant_src = os.path.join(os.path.dirname(host_source_path), f"{os.path.splitext(os.path.basename(host_source_path))[0]}_mutant.cpp")

    # [US-06] No original overwrite: only mutant_src (*_mutant.cpp) receives
    # mutated_code. host_source_file_path (original repo clone file) is never
    # written, so the pristine source stays intact for future injections.
    with open(mutant_src, "w", encoding="utf-8") as f: f.write(mutated_code)

    # ── US-06: Compilation Verification & Rollback Safety ──────────────
    mutant_bin = mutant_src.replace(".cpp", "")
    try:
        compile_err = _compile_regular(mutant_src, mutant_bin)
    except Exception as compile_exc:
        compile_err = f"Compilation exception: {type(compile_exc).__name__}: {compile_exc}"

    if compile_err:
        # [US-06 Rollback] Original source was never overwritten (mutant-only
        # writes), so rollback only needs mutant_src cleanup.
        if os.path.exists(mutant_src):
            os.remove(mutant_src)
        raise Exception(
            f"[US-06 Rollback] Mutant compilation failed. Original source untouched (never overwritten).\n"
            f"Compiler output:\n{compile_err}"
        )
    mutant_binary_path = mutant_bin

    # Trigger-kill check (differential; informational only, False never fails the task):
    # re-synthesize the SMT trigger input with the same construction the
    # solve_smt endpoint uses, run it through ORIGINAL and MUTANT binaries in
    # one docker batch, and record divergence (rc or stdout differ).
    trigger_kill = False
    try:
        trigger_kill = _check_trigger_kill(
            req.node_id, original_code, _score_path_conditions,
            _score_code_loc, _orig_binary_host, mutant_binary_path)
    except Exception as e:
        print(f"[Trigger Kill] check error (non-fatal): {e}")
        trigger_kill = False

    mutant_id = db.insert_mutant(
        program_id, actual_node_id, req.pattern_id, original_code, mutated_code, mutant_binary_path,
        injected_pattern_name=combined_pattern_name
    )
    return {
        "status": "success", 
        "mutant_id": mutant_id, 
        "pattern_name": combined_pattern_name,
        "original_code": original_code,
        "mutated_code": mutated_code,
        "mutations_applied": mutations, 
        "mutant_binary_path": mutant_binary_path or "재컴파일 실패",
        "site_scores": site_scores,
        "trigger_kill": bool(trigger_kill)
    }


def _build_trigger_stdin_bytes(trigger_input: str):
    """Map a solve_smt-style trigger_input string to raw stdin bytes.

    Assumed harness layout (test_target.cpp main, fread 8 bytes from stdin):
      buf[0] = legacy dispatch selector (<=199 common, <=240 uncommon,
               <=253 rare, ==254 critical, else abort);
      buf[1] = 0 selects the shared SIGFPE crash both binaries take;
      buf[2] = new-pattern dispatch (1..10, 0 = legacy path);
      buf[3] = sub_val, falling back to buf[0] when zero.
    """
    import ast as _ast
    ti = (trigger_input or "").strip()
    if not ti or ti.startswith(("no-constraints", "unsatisfiable", "timeout",
                                "unknown", "error", "분석 불가")):
        return None
    if ti.startswith("["):
        try:
            vals = _ast.literal_eval(ti)
            if isinstance(vals, (list, tuple)):
                return bytes([int(v) & 0xFF for v in vals])
        except Exception:
            return ti.encode("utf-8", errors="ignore")
        return None
    if ti.startswith("{"):
        try:
            model = json.loads(ti)
        except Exception:
            return ti.encode("utf-8", errors="ignore")
        if isinstance(model, dict):
            buf_keys = [k for k in model if re.fullmatch(r"buf_\d+", str(k or ""))]
            if buf_keys:
                # Mixed param/buf models: stdin controls only buf bytes.
                # Non-buf vars (loop counters, derived locals) take runtime
                # values from those bytes, so map the buf_* subset and let
                # the rest default to zero (unconstrained by the solver).
                buf = [0] * 8
                for k in buf_keys:
                    try:
                        idx = int(str(k).split("_")[1])
                        if 0 <= idx < 8:
                            buf[idx] = int(model[k]) & 0xFF
                    except (TypeError, ValueError, IndexError):
                        continue
                return bytes(buf)
            int_vals = [v for v in model.values()
                        if isinstance(v, int) and not isinstance(v, bool)]
            if int_vals:
                v0 = int(int_vals[0]) & 0xFF
                return bytes([v0, 1, 0, v0, 0, 0, 0, 0])
            return json.dumps(model, ensure_ascii=False).encode("utf-8")
        return None
    return ti.encode("utf-8", errors="ignore")


def _resolve_trigger_detail(node_id: int, original_code: str, exec_path_raw,
                           code_loc: str):
    """Resolve the SMT trigger input to (stdin_bytes, trigger_input, constraint_expr).

    Same construction the solve_smt endpoint uses: stored SMTConstraint first,
    generic path-text triples second, legacy demo-marker map third, generic
    source-mined constraints last. constraint_expr is the mined condition
    text (JSON list) the sanitizer re-checks; "" when unknown.
    """
    trigger_input = ""
    constraint_expr_text = ""
    try:
        with get_db_connection() as conn:
            srow = conn.execute(
                "SELECT trigger_input, is_solved, constraint_expr FROM SMTConstraint WHERE node_id = ?",
                (node_id,)).fetchone()
        if srow and srow["is_solved"] and srow["trigger_input"]:
            trigger_input = srow["trigger_input"]
            try:
                constraint_expr_text = srow["constraint_expr"] or ""
            except Exception:
                constraint_expr_text = ""
    except Exception as e:
        print(f"[Trigger Kill] SMTConstraint lookup failed: {e}")
    if not trigger_input:
        try:
            if isinstance(exec_path_raw, (list, tuple)):
                path_str = " -> ".join(str(p) for p in exec_path_raw)
            else:
                raw = str(exec_path_raw or "")
                try:
                    loaded = json.loads(raw)
                    if isinstance(loaded, list):
                        path_str = " -> ".join(str(p) for p in loaded)
                    else:
                        path_str = raw
                except Exception:
                    path_str = raw
            loc = code_loc or ""
            status, model, _conds = solve_generic_constraints(path_str, loc)
            if status == "sat" and isinstance(model, dict):
                trigger_input = _model_to_trigger_text(model)
                try:
                    constraint_expr_text = json.dumps(_conds, ensure_ascii=False)
                except Exception:
                    constraint_expr_text = ""
            if not trigger_input:
                legacy_conds = _legacy_marker_conditions(path_str, loc)
                if legacy_conds:
                    res = SMTSolver(timeout_sec=3.0).solve_path_constraints(
                        legacy_conds)
                    if isinstance(res, dict):
                        trigger_input = _model_to_trigger_text(res)
                        try:
                            constraint_expr_text = json.dumps(
                                legacy_conds, ensure_ascii=False)
                        except Exception:
                            constraint_expr_text = ""
            if not trigger_input:
                status, model, _conds = solve_generic_constraints(
                    path_str, loc, source_code=original_code)
                if status == "sat" and isinstance(model, dict):
                    trigger_input = _model_to_trigger_text(model)
                    try:
                        constraint_expr_text = json.dumps(
                            _conds, ensure_ascii=False)
                    except Exception:
                        constraint_expr_text = ""
        except Exception as e:
            print(f"[Trigger Kill] SMT re-solve failed: {e}")
    return (_build_trigger_stdin_bytes(trigger_input),
            trigger_input, constraint_expr_text)


def _resolve_trigger_stdin(node_id: int, original_code: str, exec_path_raw,
                           code_loc: str):
    """Thin wrapper: raw SMT-trigger stdin bytes only (None when unusable)."""
    stdin_bytes, _ti, _ce = _resolve_trigger_detail(
        node_id, original_code, exec_path_raw, code_loc)
    return stdin_bytes


# ─────────────────────────────────────────────────────────────────────────────
# Trigger sanitization: dodge pre-existing crashes before differential proof.
#
# A mined trigger can be VACUOUS: it fires a crash the ORIGINAL already takes
# (e.g. buf[1]==0 selects the shared SIGFPE guard in main before any site
# dispatch), so orig rc != 0 AND probe/mutant rc is identical and the
# differential reads "not proven" — the site is genuine, the trigger is not.
# Sanitization runs every candidate on the ORIGINAL first (single-container
# ORIG-only batch) and only admits a candidate with a clean baseline
# (orig rc == 0). Only NON-constrained (free) bytes are ever mutated —
# SMT-fixed bytes stay intact and every checkable mined condition is
# re-verified on the winner. No clean baseline -> honest no-trigger (None),
# never forced.
# ─────────────────────────────────────────────────────────────────────────────
_TRIGGER_SANITIZE_MAX_TRIES = 8  # t0 original + up to 7 dodges

_BUF_COND_RE = re.compile(
    r'^\s*buf_(\d+)\s*(==|!=|<=|>=|<|>)\s*(-?\d+)\s*$')


def _parse_constrained_buf_indices(constraint_expr_text: str) -> set:
    """SMT-fixed buf byte indices parsed from mined conditions.

    E.g. '["buf_1 == 0"]' -> {1}. Only indices named in the constraint
    expression count as fixed; solver-default zeros are free.
    """
    fixed: set = set()
    try:
        conds = json.loads(constraint_expr_text) if constraint_expr_text else []
    except Exception:
        return fixed
    if not isinstance(conds, list):
        return fixed
    for c in conds:
        if not isinstance(c, str):
            continue
        m = _BUF_COND_RE.match(c)
        if m:
            try:
                fixed.add(int(m.group(1)))
            except (TypeError, ValueError):
                continue
    return fixed


def _check_bytes_satisfy_conditions(candidate: bytes,
                                    constraint_expr_text: str) -> tuple:
    """Re-check: every CHECKABLE mined condition must hold on the candidate.

    buf_N conditions are evaluated byte-wise. Anything else (generic var
    names solved in var-space, unparseable tails) is noted and skipped —
    it was satisfied at solve time and is not decidable from raw bytes.
    Returns (ok, reason).
    """
    try:
        conds = json.loads(constraint_expr_text) if constraint_expr_text else []
    except Exception:
        return True, "unparseable-expr/nothing-checkable"
    if not isinstance(conds, list) or not conds:
        return True, "no-checkable-conditions"
    checked, skipped = 0, 0
    for c in conds:
        if not isinstance(c, str):
            skipped += 1
            continue
        m = _BUF_COND_RE.match(c)
        if not m:
            skipped += 1
            continue
        idx, op, want = int(m.group(1)), m.group(2), int(m.group(3))
        if idx >= len(candidate):
            return False, f"{c.strip()}: index out of range"
        got = candidate[idx]
        ok = {"==": got == want, "!=": got != want, "<": got < want,
              "<=": got <= want, ">": got > want, ">=": got >= want}[op]
        if not ok:
            return False, f"{c.strip()}: byte[{idx}]={got}"
        checked += 1
    return True, f"{checked}-checked/{skipped}-skipped"


def _sanitize_candidate_ladder(candidate: bytes, constrained: set,
                               buf_layout: bool) -> list:
    """Build up to 8 trigger candidates, mutating ONLY free bytes.

    t0 is the mined candidate. t1 is the targeted SIGFPE dodge
    (free buf[1] 0 -> 1). t2.. sweep free zero bytes to small nonzeros
    (hang-safe) and step a free 0xFF dispatch selector down out of the
    abort slot. Non-buf-layout (raw text protocol) candidates are never
    byte-mutated — only t0 is tested.
    """
    cands = [bytes(candidate)]
    if not buf_layout:
        return cands
    n = len(candidate)
    free = [i for i in range(n) if i not in constrained]

    def _push(b: bytes):
        if b not in cands and len(cands) < _TRIGGER_SANITIZE_MAX_TRIES:
            cands.append(b)

    if 1 in free and n > 1 and candidate[1] == 0:
        c = bytearray(candidate)
        c[1] = 1
        _push(bytes(c))
    for k in range(1, 7):
        if len(cands) >= _TRIGGER_SANITIZE_MAX_TRIES:
            break
        c = bytearray(candidate)
        for i in free:
            if c[i] == 0:
                c[i] = k
            elif i == 0 and c[i] == 0xFF:
                c[i] = max(1, 254 - k)
        _push(bytes(c))
    return cands


def _run_orig_batch(orig_binary: str, test_inputs: list,
                     timeout_per_run: int = 5) -> tuple:
    """ORIG-only single-container batch: run each input through ORIG.

    Mirrors _run_validation_batch staging/script shape but executes only
    the original binary. Returns (rc_list, error).
    """
    import shutil
    import tempfile
    rcs: list = []
    staging = tempfile.mkdtemp(prefix="faf_origonly_",
                               dir=os.path.dirname(os.path.abspath(orig_binary)))
    try:
        in_dir = os.path.join(staging, "inputs")
        os.makedirs(in_dir, exist_ok=True)
        for i, data in enumerate(test_inputs):
            with open(os.path.join(in_dir, f"in_{i:06d}"), "wb") as f:
                f.write(data)
        script = (
            "#!/bin/sh\n"
            "ORIG=\"$1\"; INDIR=\"$2\"\n"
            "for f in \"$INDIR\"/in_*; do\n"
            "  [ -e \"$f\" ] || continue\n"
            "  timeout " + str(timeout_per_run) + " \"$ORIG\" < \"$f\" > /tmp/o.out 2> /tmp/o.err; r1=$?\n"
            "  echo \"$r1\"\n"
            "done\n"
        )
        script_path = os.path.join(staging, "run_orig.sh")
        with open(script_path, "w", newline="\n") as f:
            f.write(script)
        bin_dir = os.path.dirname(os.path.abspath(orig_binary))
        mounts = {_host_to_docker_mount(bin_dir): "/m0",
                  _host_to_docker_mount(staging): "/vin"}
        c_bin = f"/m0/{os.path.basename(orig_binary)}"
        res = _run_cmd_in_docker(
            ["sh", "/vin/run_orig.sh", c_bin, "/vin/inputs"],
            mounts=mounts,
            timeout=len(test_inputs) * (timeout_per_run + 2) + 120)
        out = res.stdout.decode("utf-8", errors="ignore") if isinstance(res.stdout, bytes) else str(res.stdout or "")
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rcs.append(int(line))
            except ValueError:
                continue
        return rcs, ""
    except Exception as e:
        return rcs, str(e)
    finally:
        try:
            shutil.rmtree(staging, ignore_errors=True)
        except Exception:
            pass


def _sanitize_trigger_stdin(node_id: int, candidate: bytes, trigger_input: str,
                            constraint_expr_text: str,
                            orig_binary_path: str):
    """Admit only a trigger with a clean ORIGINAL baseline.

    Runs the ladder (t0 + dodges, free bytes only) on the ORIGINAL in one
    batch; the first candidate with orig rc == 0 that still satisfies the
    mined conditions wins. Returns (winning_bytes | None, log_lines).
    """
    log_lines: list = []
    if candidate is None:
        return None, ["no-candidate-bytes"]
    if not orig_binary_path or not os.path.exists(orig_binary_path):
        msg = "orig-binary-missing: cannot establish clean baseline; honest no-trigger"
        print(f"[Trigger Sanitize][debug] node={node_id} {msg}")
        return None, [msg]
    constrained = _parse_constrained_buf_indices(constraint_expr_text)
    ti = (trigger_input or "").strip()
    buf_layout = ti.startswith("[") or ti.startswith("{")
    if not buf_layout:
        constrained = set()
    else:
        # Generic-var models pin the solved value at bytes[0]/bytes[3] via
        # the int_vals mapping; those positions carry the solution.
        try:
            model = json.loads(ti) if ti.startswith("{") else None
        except Exception:
            model = None
        if isinstance(model, dict):
            buf_keys = [k for k in model
                        if re.fullmatch(r"buf_\d+", str(k or ""))]
            if not buf_keys:
                int_vals = [v for v in model.values()
                            if isinstance(v, int) and not isinstance(v, bool)]
                if int_vals and len(candidate) >= 4:
                    constrained = set(constrained) | {0, 3}
    ladder = _sanitize_candidate_ladder(candidate, constrained, buf_layout)
    log_lines.append(f"constrained={sorted(constrained)} tries={len(ladder)}")
    rcs, batch_err = _run_orig_batch(orig_binary_path, ladder)
    if batch_err and not rcs:
        msg = f"orig-batch-failed: {batch_err}; honest no-trigger"
        print(f"[Trigger Sanitize][debug] node={node_id} {msg}")
        return None, log_lines + [msg]
    for t, cand in enumerate(ladder):
        rc = rcs[t] if t < len(rcs) else "no-result"
        ok, why = (_check_bytes_satisfy_conditions(cand, constraint_expr_text)
                   if isinstance(rc, int) and rc == 0 else (False, "skipped"))
        if isinstance(rc, int) and rc != 0:
            why = f"pre-existing-crash rc={rc}"
        verdict = "WIN" if (rc == 0 and ok) else "reject"
        line = (f"try{t}/{len(ladder)-1} bytes={list(cand)} orig_rc={rc} "
                f"recheck={why} -> {verdict}")
        print(f"[Trigger Sanitize][debug] node={node_id} {line}")
        log_lines.append(line)
        if rc == 0 and ok:
            return cand, log_lines
    msg = "no-clean-baseline: all tries crash orig or violate constraints; honest no-trigger"
    print(f"[Trigger Sanitize][debug] node={node_id} {msg}")
    return None, log_lines + [msg]


def _check_trigger_kill(node_id: int, original_code: str, exec_path_raw,
                        code_loc: str, orig_binary_path: str,
                        mutant_binary_path: str) -> bool:
    """Differential trigger check: SAME trigger through ORIGINAL and MUTANT.

    Returns True only when the mutation causes divergence on the trigger
    (rc or stdout differ between the two binaries). The trigger is
    sanitized first: a candidate that crashes the ORIGINAL (no clean
    baseline) is dodged via free-byte mutation; when no clean baseline
    exists the trigger is vacuous (both would die identically) and this
    reads False. Unsolved nodes (no trigger bytes) or missing binaries
    read False.
    """
    stdin_raw, trigger_input, constraint_expr_text = _resolve_trigger_detail(
        node_id, original_code, exec_path_raw, code_loc)
    if stdin_raw is None:
        print(f"[Trigger Kill] no usable trigger for node {node_id}; mark False")
        return False
    if not orig_binary_path or not os.path.exists(orig_binary_path):
        print(f"[Trigger Kill] original binary missing ({orig_binary_path}); mark False")
        return False
    if not mutant_binary_path or not os.path.exists(mutant_binary_path):
        print(f"[Trigger Kill] mutant binary missing ({mutant_binary_path}); mark False")
        return False
    stdin_bytes, _san_log = _sanitize_trigger_stdin(
        node_id, stdin_raw, trigger_input, constraint_expr_text,
        orig_binary_path)
    if stdin_bytes is None:
        print(f"[Trigger Kill] vacuous trigger (no clean orig baseline) for node "
              f"{node_id}; mark False")
        return False
    try:
        results, batch_err = _run_validation_batch(
            orig_binary_path, mutant_binary_path, [stdin_bytes],
            timeout_per_run=5)
        if batch_err and not results:
            print(f"[Trigger Kill] batch failed: {batch_err}; mark False")
            return False
        for r1, r2, e in results:
            killed = bool(r1 != r2 or e == 1)
            print(f"[Trigger Kill][differential] orig_rc={r1} mut_rc={r2} "
                  f"outdiv={e} killed={killed} input_len={len(stdin_bytes)}")
            return killed
        print("[Trigger Kill] empty batch results; mark False")
        return False
    except Exception as e:
        print(f"[Trigger Kill] differential run error (non-fatal): {e}")
        return False


def _run_gemini_evaluation(mutant: dict, api_key: str):
    import google.generativeai as genai
    import json
    import re

    genai.configure(api_key=api_key)
    model_name = "gemini-2.5-flash-lite"
    try:
        model = genai.GenerativeModel(model_name)
    except Exception:
        model_name = "gemini-2.5-flash-lite"
        model = genai.GenerativeModel(model_name)
        
    prompt = f"""
You are an expert C/C++ security researcher and code quality analyst.
We have injected a mutant (vulnerability/fault) into the following C/C++ program.
We need you to evaluate the "naturalness" and "quality" of the mutated code.
A "natural" mutant is one that looks like a realistic, human-written bug, is syntactically and semantically plausible, and fits smoothly into the surrounding code context.

[Original Code]
{mutant.get('original_code', 'N/A')}

[Mutated Code]
{mutant.get('mutated_code', 'N/A')}

Please evaluate the mutated code on a scale of 1 to 10:
- 10: Extremely natural, looks exactly like a real bug a human developer would write, very hard to distinguish from the surrounding style.
- 1: Looks completely artificial, syntactically broken, or nonsensical.

Respond ONLY with a JSON object in the following format (do not include markdown block markers like ```json):
{{
  "score": <integer from 1 to 10>,
  "rationale": "<detailed explanation in Korean about why this score was given, and how realistic the bug is>"
}}
"""
    
    response = model.generate_content(prompt)
    text = response.text.strip()
    
    if text.startswith("```json"):
        text = text[7:]
    elif text.startswith("```"):
        text = text[3:]
    if text.endswith("```"):
        text = text[:-3]
    text = text.strip()
    
    try:
        data = json.loads(text)
        score = float(data.get("score", 5))
        rationale = data.get("rationale", "평가 성공")
        return score, rationale
    except Exception as e:
        score_match = re.search(r'"score"\s*:\s*(\d+)', text)
        rationale_match = re.search(r'"rationale"\s*:\s*"([^"]+)"', text)
        
        score = float(score_match.group(1)) if score_match else 5.0
        if rationale_match:
            rationale = rationale_match.group(1)
        else:
            rationale = text.replace('\n', ' ')[:500]
        return score, rationale


_VALIDATION_MAX_INPUTS = 150
_VALIDATION_PINNED_CRASH_MAX = 50

def _select_validation_inputs(by_cat: dict) -> list:
    """crash/hang 핀 고정 + queue 다양성 버킷 라운드로빈 (seed 42 고정)."""
    import random
    pinned = []
    for cat in ("crashes", "hangs"):
        pinned.extend(by_cat.get(cat, []))
    if len(pinned) > _VALIDATION_PINNED_CRASH_MAX:
        pinned = random.Random(42).sample(pinned, _VALIDATION_PINNED_CRASH_MAX)
    quota = _VALIDATION_MAX_INPUTS - len(pinned)
    buckets: dict = {}
    for b in by_cat.get("queue", []):
        buckets.setdefault((len(b) // 16, b[:4]), []).append(b)
    rnd = random.Random(42)
    for bl in buckets.values():
        rnd.shuffle(bl)
    order = sorted(buckets)
    idx = {k: 0 for k in order}
    picked = []
    while len(picked) < quota and any(idx[k] < len(buckets[k]) for k in order):
        for k in order:
            if len(picked) >= quota:
                break
            i = idx[k]
            if i < len(buckets[k]):
                picked.append(buckets[k][i])
                idx[k] += 1
    return pinned + picked


def _run_validation_batch(orig_binary: str, mut_binary: str, test_inputs: list,
                          timeout_per_run: int = 5) -> tuple:
    """원본/뮤턴트를 단일 컨테이너에서 루프 실행한다. returns (results, error)."""
    import shutil
    import tempfile
    results: list = []
    staging = tempfile.mkdtemp(prefix="faf_validate_",
                               dir=os.path.dirname(os.path.abspath(orig_binary)))
    try:
        in_dir = os.path.join(staging, "inputs")
        os.makedirs(in_dir, exist_ok=True)
        for i, data in enumerate(test_inputs):
            with open(os.path.join(in_dir, f"in_{i:06d}"), "wb") as f:
                f.write(data)
        script = (
            "#!/bin/sh\n"
            "ORIG=\"$1\"; MUT=\"$2\"; INDIR=\"$3\"\n"
            "for f in \"$INDIR\"/in_*; do\n"
            "  [ -e \"$f\" ] || continue\n"
            "  timeout " + str(timeout_per_run) + " \"$ORIG\" < \"$f\" > /tmp/o.out 2> /tmp/o.err; r1=$?\n"
            "  timeout " + str(timeout_per_run) + " \"$MUT\" < \"$f\" > /tmp/m.out 2> /tmp/m.err; r2=$?\n"
            "  if cmp -s /tmp/o.out /tmp/m.out; then e=0; else e=1; fi\n"
            "  echo \"$r1 $r2 $e\"\n"
            "done\n"
        )
        script_path = os.path.join(staging, "run.sh")
        with open(script_path, "w", newline="\n") as f:
            f.write(script)
        bin_dirs = []
        for b in (orig_binary, mut_binary):
            d = os.path.dirname(os.path.abspath(b))
            if d not in bin_dirs:
                bin_dirs.append(d)
        mounts = {_host_to_docker_mount(d): f"/m{i}" for i, d in enumerate(bin_dirs)}
        mounts[_host_to_docker_mount(staging)] = "/vin"
        c_bins = []
        for b in (orig_binary, mut_binary):
            d = os.path.dirname(os.path.abspath(b))
            c_bins.append(f"/m{bin_dirs.index(d)}/{os.path.basename(b)}")
        res = _run_cmd_in_docker(
            ["sh", "/vin/run.sh", c_bins[0], c_bins[1], "/vin/inputs"],
            mounts=mounts,
            timeout=len(test_inputs) * (timeout_per_run * 2 + 2) + 120)
        out = res.stdout.decode("utf-8", errors="ignore") if isinstance(res.stdout, bytes) else str(res.stdout or "")
        for line in out.splitlines():
            parts = line.strip().split()
            if len(parts) == 3:
                try:
                    results.append((int(parts[0]), int(parts[1]), int(parts[2])))
                except ValueError:
                    continue
        return results, ""
    except Exception as e:
        return results, str(e)
    finally:
        try:
            shutil.rmtree(staging, ignore_errors=True)
        except Exception:
            pass


_ASAN_MAX_INPUTS = 200
_ASAN_SANITY_INPUTS = 20


def _parse_asan_kind(raw: str) -> str:
    """First ERROR-kind line → short kind string (heap-buffer-overflow, detected-memory-leaks, none)."""
    raw = (raw or "").strip()
    if not raw or raw == "none":
        return "none"
    m = re.search(r"ERROR:\s*([A-Za-z]+):\s*([A-Za-z0-9_\-]+)", raw)
    if not m:
        return "unknown"
    san, kind = m.group(1), m.group(2)
    if san == "LeakSanitizer":
        return "detected-memory-leaks"
    return kind


def _run_asan_batch(orig_asan: str, mut_asan: str, test_inputs: list,
                    timeout_per_run: int = 5) -> tuple:
    """ASan lens differential: orig-asan vs mut-asan in one container, rc + stderr kind per input.

    Returns (per_input, error) where per_input items are (r1, r2, orig_kind, mut_kind).
    Kind extraction happens in-container (grep first ERROR line) so full sanitizer
    dumps never cross the docker boundary.
    """
    import shutil
    import tempfile
    per_input: list = []
    staging = tempfile.mkdtemp(prefix="faf_asan_",
                               dir=os.path.dirname(os.path.abspath(orig_asan)))
    try:
        in_dir = os.path.join(staging, "inputs")
        os.makedirs(in_dir, exist_ok=True)
        for i, data in enumerate(test_inputs):
            with open(os.path.join(in_dir, f"in_{i:06d}"), "wb") as f:
                f.write(data)
        script = (
            "#!/bin/sh\n"
            "ORIG=\"$1\"; MUT=\"$2\"; INDIR=\"$3\"\n"
            "export ASAN_OPTIONS=detect_leaks=1\n"
            "export UBSAN_OPTIONS=print_stacktrace=1\n"
            "for f in \"$INDIR\"/in_*; do\n"
            "  [ -e \"$f\" ] || continue\n"
            "  timeout " + str(timeout_per_run) + " \"$ORIG\" < \"$f\" > /tmp/o.out 2> /tmp/o.err; r1=$?\n"
            "  timeout " + str(timeout_per_run) + " \"$MUT\" < \"$f\" > /tmp/m.out 2> /tmp/m.err; r2=$?\n"
            "  o1=$(grep -m1 -o -E \"ERROR: [A-Za-z]+: [A-Za-z0-9_\\-]+\" /tmp/o.err 2>/dev/null | head -n 1)\n"
            "  m1=$(grep -m1 -o -E \"ERROR: [A-Za-z]+: [A-Za-z0-9_\\-]+\" /tmp/m.err 2>/dev/null | head -n 1)\n"
            "  if [ -z \"$o1\" ]; then o1=\"none\"; fi\n"
            "  if [ -z \"$m1\" ]; then m1=\"none\"; fi\n"
            "  echo \"$r1|$r2|$o1|$m1\"\n"
            "done\n"
        )
        script_path = os.path.join(staging, "run_asan.sh")
        with open(script_path, "w", newline="\n") as f:
            f.write(script)
        bin_dirs = []
        for b in (orig_asan, mut_asan):
            d = os.path.dirname(os.path.abspath(b))
            if d not in bin_dirs:
                bin_dirs.append(d)
        mounts = {_host_to_docker_mount(d): f"/m{i}" for i, d in enumerate(bin_dirs)}
        mounts[_host_to_docker_mount(staging)] = "/vin"
        c_bins = []
        for b in (orig_asan, mut_asan):
            d = os.path.dirname(os.path.abspath(b))
            c_bins.append(f"/m{bin_dirs.index(d)}/{os.path.basename(b)}")
        res = _run_cmd_in_docker(
            ["sh", "/vin/run_asan.sh", c_bins[0], c_bins[1], "/vin/inputs"],
            mounts=mounts,
            timeout=len(test_inputs) * (timeout_per_run * 2 + 2) + 120)
        out = res.stdout.decode("utf-8", errors="ignore") if isinstance(res.stdout, bytes) else str(res.stdout or "")
        for line in out.splitlines():
            parts = line.strip().split("|")
            if len(parts) == 4:
                try:
                    r1, r2 = int(parts[0]), int(parts[1])
                except ValueError:
                    continue
                per_input.append((r1, r2, _parse_asan_kind(parts[2]), _parse_asan_kind(parts[3])))
        return per_input, ""
    except Exception as e:
        return per_input, str(e)
    finally:
        try:
            shutil.rmtree(staging, ignore_errors=True)
        except Exception:
            pass


def _validation_task(task_id: int, mutant_id: int, api_key: Optional[str] = None):
    # [manual-only] api_key는 의도적으로 미사용(dead param)으로 유지한다.
    # User chose manual-button mode: 자동 LLM 호출을 _validation_task 내부에서
    # 수행하지 않는다(비용/지연/비결정성 방지). LLM 평가는 반드시 수동
    # POST /mutations/{id}/gemini-evaluate 경로로만 수행한다.
    # 시그니처를 유지하는 이유: POST /validate 엔드포인트가 Header
    # X-Gemini-API-Key를 그대로 전달해도 호출부가 깨지지 않게 하기 위함.
    # 향후 자동 모드 재활성화 시 이 지점에서 명시적 opt-in 플래그로 분기할 것.
    _ = api_key  # dead-param 명시 (미사용)
    try:
        mutant = db.get_mutant(mutant_id)
        program = db.get_program(mutant["program_id"]) if mutant else None
        if not program: return

        orig_binary, mut_binary = program.get("binary_path", ""), mutant.get("mutant_binary_path", "")
        
        killed_count, outdiv_count, total_runs = 0, 0, 0
        output_div_rate = 0.0
        COMPARE_INPUTS = [b"\x00" * 8, b"\xff" * 8, b"test\n", b"0\n", b"-1\n"]
        input_source = "afl"
        validated = True
        validation_note = ""

        # [US-08] AFL++ 퍼저가 생성한 입력(queue, crashes, hangs)들을 카테고리별로 로드
        by_cat: dict = {"crashes": [], "hangs": [], "queue": []}
        afl_out_dir = os.path.join(AFL_OUTPUT_BASE, str(mutant["program_id"]))

        from .data.trace_parser import _find_afl_dirs
        for subdir_name in ["crashes", "hangs", "queue"]:
            for dir_path in _find_afl_dirs(afl_out_dir, subdir_name):
                if os.path.isdir(dir_path):
                    for filename in os.listdir(dir_path):
                        if filename.startswith(".") or filename.lower() == "readme.txt":
                            continue
                        file_path = os.path.join(dir_path, filename)
                        if os.path.isfile(file_path):
                            try:
                                with open(file_path, "rb") as f:
                                    by_cat[subdir_name].append(f.read())
                            except Exception:
                                pass

        # 퍼징 입력이 존재하면 핀 고정 + 다양성 샘플링, 없으면 정적 기본 입력으로 fallback
        # [정직성] synthetic fallback은 N=5 vacuous 100%를 막기 위해 input_source로 태깅한다.
        test_inputs = _select_validation_inputs(by_cat)
        n_pinned_avail = len(by_cat.get("crashes", [])) + len(by_cat.get("hangs", []))
        if not test_inputs:
            test_inputs = COMPARE_INPUTS
            input_source = "synthetic"
            n_pinned = 0
            n_queue = 0
        else:
            input_source = "afl"
            n_pinned = min(n_pinned_avail, _VALIDATION_PINNED_CRASH_MAX)
            n_queue = len(test_inputs) - n_pinned
        n_inputs = len(test_inputs)

        if os.path.exists(orig_binary) and os.path.exists(mut_binary):
            results, batch_err = _run_validation_batch(orig_binary, mut_binary, test_inputs)
            if batch_err and not results:
                raise Exception(f"Validation batch failed: {batch_err}")
            for r1, r2, e in results:
                total_runs += 1
                # 차이(differential) 검증: 리턴코드가 다르면 killed,
                # 같고 stdout만 다르면 출력 분기로 별도 집계한다.
                if r1 != r2:
                    killed_count += 1
                elif e == 1:
                    outdiv_count += 1

        survival_rate = ((total_runs - killed_count) / total_runs * 100.0) if total_runs > 0 else 0.0
        output_div_rate = (outdiv_count / total_runs * 100.0) if total_runs > 0 else 0.0
        if total_runs == 0:
            validated = False
            validation_note = "No validation runs executed (binaries missing or batch failed); survival_rate=0.0 honest fallback, never near-pass."
        elif input_source == "synthetic":
            validated = True
            validation_note = f"Synthetic fallback: N={total_runs} hand-made inputs, not real AFL corpus. 95% gate NOT valid."
        else:
            validated = True
            if total_runs >= 100:
                validation_note = f"Real AFL corpus: N={total_runs} (pinned={n_pinned}, queue={n_queue}). 95% gate applicable."
            else:
                validation_note = f"Real AFL corpus but small N={total_runs} (pinned={n_pinned}, queue={n_queue}). 95% gate NOT valid (need N>=100)."

        # ── LLM 평가 (생존율 ≥ 95% 시) ───────────────────────────────
        # [수정] 자동 정성 평가는 수행하지 않고 수동 정성 평가만 지원
        llm_score = None
        llm_rationale = None

        db.update_mutant_validation(mutant_id, survival_rate, llm_score, llm_rationale, total_runs,
                                        output_div_rate=output_div_rate)
        TASK_STATUS[task_id] = {
            "status": "completed",
            "result": {
                "survival_rate": survival_rate,
                "output_divergence_rate": output_div_rate,
                "output_div_rate": output_div_rate,
                "llm_score": f"{int(llm_score)}/10" if llm_score is not None else "N/A",
                "llm_reasoning": llm_rationale or "평가 대기 중 또는 점수 없음",
                "total_runs": total_runs,
                "n_inputs": n_inputs,
                "n_pinned": n_pinned,
                "n_queue": n_queue,
                "killed": killed_count,
                "input_source": input_source,
                "validated": validated,
                "gate_95_valid": bool(validated and input_source == "afl" and total_runs >= 100),
                "detail": validation_note,
            }
        }
        print(f"[Validation Docker] mutant_id={mutant_id} survival_rate={survival_rate:.1f}% output_div={output_div_rate:.1f}%")
    except Exception as e:
        TASK_STATUS[task_id] = {"status": "failed", "error": str(e)}


@app.post("/api/v1/mutations/{mutant_id}/validate")
async def validate_mutant(
    mutant_id: int, 
    background_tasks: BackgroundTasks,
    x_gemini_api_key: Optional[str] = Header(None)
):
    if not db.get_mutant(mutant_id): raise HTTPException(status_code=404, detail="Mutant not found.")
    task_id = _new_task_id(f"validate_{mutant_id}")
    TASK_STATUS[task_id] = {"status": "processing"}
    background_tasks.add_task(_validation_task, task_id, mutant_id, x_gemini_api_key)
    return {"status": "accepted", "task_id": task_id}


# ─────────────────────────────────────────────────────────────────────────────
# [T12b] Blind evaluation track — contamination-free benchmark score.
# Discovery corpus (seeds_<id>/, afl queue/crashes/hangs)는 이 경로에 어떤
# 형태로도 전달되지 않는다. Fresh CSPRNG 시드만 사용하고 overlap이 검출되면
# 400 fail-closed. 검증용 replay(원본에 crash 입력 1회 실행)는 허용되나,
# 퍼저에게 입력으로 주어지지 않는다.
# ─────────────────────────────────────────────────────────────────────────────
_BLIND_SEED_LENGTHS = (8, 16, 32, 64)


def _generate_blind_seeds(seed_count: int, seed_mode: str) -> list:
    """CSPRNG(os.urandom) fresh 시드 생성. discovery corpus를 읽지 않는다. random 모듈 미사용."""
    if seed_mode == "empty":
        return [b"" for _ in range(seed_count)]
    seeds = []
    for _ in range(seed_count):
        length = _BLIND_SEED_LENGTHS[int.from_bytes(os.urandom(1), "big") % len(_BLIND_SEED_LENGTHS)]
        seeds.append(os.urandom(length))
    return seeds


def _hash_discovery_corpus(program_id: int) -> set:
    """Discovery corpus 전체(seeds_<id>/ + afl queue/crashes/hangs)의 sha256 집합. 비교 전용."""
    digests: set = set()

    def _absorb(path: str) -> None:
        try:
            if os.path.isfile(path):
                with open(path, "rb") as f:
                    digests.add(hashlib.sha256(f.read()).hexdigest())
        except Exception:
            pass

    seed_dir = os.path.join(AFL_OUTPUT_BASE, f"seeds_{program_id}")
    try:
        if os.path.isdir(seed_dir):
            for fn in os.listdir(seed_dir):
                if fn.startswith("."):
                    continue
                _absorb(os.path.join(seed_dir, fn))
    except OSError:
        pass
    try:
        from .data.trace_parser import _find_afl_dirs
    except Exception:
        _find_afl_dirs = None
    if _find_afl_dirs is not None:
        afl_out_dir = os.path.join(AFL_OUTPUT_BASE, str(program_id))
        for sub in ("crashes", "hangs", "queue"):
            try:
                for d in _find_afl_dirs(afl_out_dir, sub):
                    if os.path.isdir(d):
                        for fn in os.listdir(d):
                            if fn.startswith(".") or fn.lower() == "readme.txt":
                                continue
                            _absorb(os.path.join(d, fn))
            except OSError:
                pass
    return digests


def _run_blind_afl_docker(mut_afl_binary: str, blind_seed_dir: str,
                          blind_out_dir: str, timeout_sec: int) -> bool:
    """MUTANT AFL 바이너리만 fresh 시드로 퍼징. discovery corpus 마운트 없음."""
    bin_host = os.path.abspath(mut_afl_binary)
    prog_host = os.path.dirname(bin_host)
    if not os.path.isfile(bin_host):
        return False
    os.makedirs(blind_out_dir, exist_ok=True)
    mounts = {
        _host_to_docker_mount(prog_host): "/target",
        _host_to_docker_mount(os.path.abspath(blind_seed_dir)): "/seeds",
        _host_to_docker_mount(os.path.abspath(blind_out_dir)): "/out",
    }
    env = {
        "AFL_NO_UI": "1",
        "AFL_SKIP_CPUFREQ": "1",
        "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1",
        "AFL_AUTORESUME": "1",
        "AFL_FORKSRV_INIT_TMOUT": "5000",
    }
    cmd = [
        "timeout", str(timeout_sec),
        "afl-fuzz", "-i", "/seeds", "-o", "/out", "--",
        "/target/" + os.path.basename(bin_host),
    ]
    try:
        result = _run_cmd_in_docker(cmd, mounts=mounts, env=env, timeout=timeout_sec + 15)
        if result.returncode not in (0, 124):
            err_log = result.stderr.decode("utf-8", errors="ignore") if isinstance(result.stderr, bytes) else str(result.stderr)
            print(f"[Blind AFL] Exec Failed: {err_log[-500:]}")
            return False
    except Exception as e:
        print(f"[Blind AFL] Docker exception: {e}")
        return False
    return True


def _blind_evaluate_task(task_id: str, mutant_id: int, blind_dir: str, dir_hash: str,
                         seed_mode: str, seed_count: int, fuzz_seconds: int) -> None:
    try:
        mutant = db.get_mutant(mutant_id)
        program = db.get_program(mutant["program_id"]) if mutant else None
        if not mutant or not program:
            raise ValueError("Mutant or program not found.")
        program_id = mutant["program_id"]
        orig_binary = program.get("binary_path", "")
        mut_binary = mutant.get("mutant_binary_path", "")
        if not (orig_binary and mut_binary and os.path.exists(orig_binary) and os.path.exists(mut_binary)):
            raise ValueError("Original/mutant binaries missing.")

        seed_dir = os.path.join(blind_dir, "seeds")
        fresh_inputs: list = []
        for fn in sorted(os.listdir(seed_dir)):
            fp = os.path.join(seed_dir, fn)
            if os.path.isfile(fp):
                with open(fp, "rb") as f:
                    fresh_inputs.append(f.read())
        if not fresh_inputs:
            raise ValueError("No fresh seeds found.")

        # Phase 1 — blind differential (원본 vs 뮤턴트, fresh 시드, 단일 컨테이너 배치)
        results, batch_err = _run_validation_batch(orig_binary, mut_binary, fresh_inputs)
        if batch_err and not results:
            raise Exception(f"Blind differential batch failed: {batch_err}")
        diverged = sum(1 for (r1, r2, e) in results if r1 != r2 or e == 1)
        total = len(results)
        survival = ((total - diverged) / total * 100.0) if total > 0 else 0.0

        # Phase 1b — ASan lens (원본-asan vs 뮤턴트-asan, fresh 시드 선두 200개, rc + stderr kind 비교).
        # 주입은 그대로 두고 관찰만 추가한다. 실패해도 정상 differential은 보존하고 계속 진행한다.
        asan_diverged = 0
        asan_finding = "none"
        asan_supported = True
        asan_note = ""
        asan_total = 0
        try:
            if diverged > 0:
                asan_inputs = fresh_inputs[:_ASAN_SANITY_INPUTS]
                asan_note = f"sanity-only ({len(asan_inputs)} seeds): normal differential already diverged"
            else:
                asan_inputs = fresh_inputs[:_ASAN_MAX_INPUTS]
            prog_dir = os.path.join(TEMP_TARGETS_DIR, str(program_id))
            os.makedirs(prog_dir, exist_ok=True)
            orig_asan_bin = None
            orig_src = None
            for cand in (program.get("source_file_path"), program.get("file_path")):
                if cand and os.path.isfile(cand):
                    orig_src = cand
                    break
            if orig_src is None:
                code = program.get("original_code") or ""
                if not code.strip():
                    raise RuntimeError("original source unavailable for ASan build")
                orig_src = os.path.join(prog_dir, "orig_for_asan.cpp")
                with open(orig_src, "w", encoding="utf-8") as f:
                    f.write(code)
            orig_asan_bin = os.path.join(os.path.dirname(os.path.abspath(orig_src)), "orig_asan")
            if not os.path.exists(orig_asan_bin):
                asan_err = _compile_asan(orig_src, orig_asan_bin)
                if asan_err or not os.path.exists(orig_asan_bin):
                    raise RuntimeError(f"original ASan build failed: {(asan_err or 'binary missing at ' + orig_asan_bin)[:300]}")
            mut_asan_src = os.path.join(prog_dir, f"asan_mut_{mutant_id}.cpp")
            mut_asan_bin = os.path.join(prog_dir, f"asan_mut_{mutant_id}")
            with open(mut_asan_src, "w", encoding="utf-8") as f:
                f.write(mutant.get("mutated_code", ""))
            asan_err = _compile_asan(mut_asan_src, mut_asan_bin)
            if asan_err or not os.path.exists(mut_asan_bin):
                raise RuntimeError(f"mutant ASan build failed: {(asan_err or 'binary missing at ' + mut_asan_bin)[:300]}")
            asan_rows, asan_batch_err = _run_asan_batch(orig_asan_bin, mut_asan_bin, asan_inputs)
            if asan_batch_err and not asan_rows:
                raise RuntimeError(f"ASan differential batch failed: {asan_batch_err}")
            asan_total = len(asan_rows)
            mut_kinds: dict = {}
            for (r1, r2, ok, mk) in asan_rows:
                if r1 != r2 or ok != mk:
                    asan_diverged += 1
                    if mk != "none":
                        mut_kinds[mk] = mut_kinds.get(mk, 0) + 1
            if asan_diverged and mut_kinds:
                asan_finding = max(mut_kinds, key=lambda k: mut_kinds[k])
            elif asan_diverged:
                asan_finding = "rc-divergence"
            print(f"[Blind][ASan] mutant_id={mutant_id} diverged={asan_diverged}/{asan_total} finding={asan_finding}")
        except Exception as e:
            asan_supported = False
            asan_note = str(e)[:300]
            print(f"[Blind][ASan] lens unsupported, normal differential intact: {asan_note}")

        # Phase 2 — blind rediscovery (MUTANT AFL 바이너리만, fresh 시드만)
        prog_dir = os.path.join(TEMP_TARGETS_DIR, str(program_id))
        os.makedirs(prog_dir, exist_ok=True)
        blind_src = os.path.join(prog_dir, f"blind_mut_{mutant_id}.cpp")
        with open(blind_src, "w", encoding="utf-8") as f:
            f.write(mutant.get("mutated_code", ""))
        blind_afl_bin = os.path.join(prog_dir, f"blind_mut_{mutant_id}_afl")
        compile_err = _compile_afl(blind_src, blind_afl_bin)
        if compile_err or not os.path.exists(blind_afl_bin):
            raise Exception(f"Blind mutant AFL build failed: {compile_err}")
        blind_out = os.path.join(blind_dir, "out")
        os.makedirs(blind_out, exist_ok=True)
        start_ts = time.time()
        _run_blind_afl_docker(blind_afl_bin, seed_dir, blind_out, fuzz_seconds)

        from .data.trace_parser import _find_afl_dirs
        crash_files: list = []
        for d in _find_afl_dirs(blind_out, "crashes"):
            if os.path.isdir(d):
                for fn in sorted(os.listdir(d)):
                    if fn.startswith(".") or fn.lower() == "readme.txt":
                        continue
                    fp = os.path.join(d, fn)
                    if os.path.isfile(fp):
                        crash_files.append(fp)
        found = 1 if crash_files else 0
        ttfc = None
        if found:
            ttfc = max(0.0, min((min(os.path.getmtime(p) for p in crash_files) - start_ts),
                                float(fuzz_seconds)))

        # Attribution: 각 신규 crash를 원본에 1회씩 replay (퍼저 입력이 아님).
        if crash_files:
            crash_inputs = []
            for fp in crash_files:
                try:
                    with open(fp, "rb") as f:
                        crash_inputs.append(f.read())
                except Exception:
                    pass
            if crash_inputs:
                attr_results, _ = _run_validation_batch(orig_binary, mut_binary, crash_inputs)
                repro_on_orig = sum(1 for (r1, _r2, _e) in attr_results if r1 != 0)
                print(f"[Blind] attribution: {repro_on_orig}/{len(crash_inputs)} crash(es) also crash original")

        db.update_mutant_blind(mutant_id, survival, diverged, found, ttfc, dir_hash,
                               asan_diverged=asan_diverged, asan_finding=asan_finding)
        TASK_STATUS[task_id] = {
            "status": "completed",
            "result": {
                "mode": "blind",
                "seeds": {"mode": seed_mode, "count": seed_count, "dir_hash": dir_hash},
                "differential": {"total": total, "diverged": diverged, "survival": survival},
                "asan": {
                    "supported": asan_supported,
                    "note": asan_note,
                    "total": asan_total,
                    "diverged": asan_diverged,
                    "finding": asan_finding,
                },
                "rediscovery": {
                    "found": found,
                    "time_to_first_crash_s": ttfc,
                    "crashes": len(crash_files),
                },
                "contamination_check": {"overlap_bytes": 0},
            },
        }
        print(f"[Blind] mutant_id={mutant_id} survival={survival:.1f}% diverged={diverged}/{total} "
              f"found={found} ttfc={ttfc} overlap_bytes=0")
    except Exception as e:
        TASK_STATUS[task_id] = {"status": "failed", "error": str(e)}
        traceback.print_exc()


class BlindEvaluateRequest(BaseModel):
    fuzz_seconds: int = 60
    seed_count: int = 100
    seed_mode: str = "random"


@app.post("/api/v1/mutations/{mutant_id}/blind-evaluate")
async def blind_evaluate_mutant(mutant_id: int, req: BlindEvaluateRequest,
                                background_tasks: BackgroundTasks):
    mutant = db.get_mutant(mutant_id)
    if not mutant:
        raise HTTPException(status_code=404, detail="Mutant not found.")
    fuzz_seconds = max(5, min(int(req.fuzz_seconds or 60), 3600))
    seed_count = max(1, min(int(req.seed_count or 100), 500))
    seed_mode = (req.seed_mode or "random").strip().lower()
    if seed_mode not in ("random", "empty"):
        raise HTTPException(status_code=400, detail="seed_mode must be 'random' or 'empty'.")
    program = db.get_program(mutant["program_id"])
    orig_binary = (program or {}).get("binary_path", "")
    mut_binary = mutant.get("mutant_binary_path", "") or ""
    if not (orig_binary and mut_binary and os.path.exists(orig_binary) and os.path.exists(mut_binary)):
        raise HTTPException(status_code=400, detail="Original/mutant binaries missing; compile before blind evaluation.")
    task_id = _new_task_id(f"blind_{mutant_id}")
    blind_dir = os.path.abspath(os.path.join(AFL_OUTPUT_BASE, f"blind_{mutant_id}_{task_id.split('_')[-1]}"))
    seed_dir = os.path.join(blind_dir, "seeds")
    os.makedirs(seed_dir, exist_ok=True)
    try:
        fresh = _generate_blind_seeds(seed_count, seed_mode)
        fresh_hex: list = []
        for i, data in enumerate(fresh):
            with open(os.path.join(seed_dir, f"seed_{i:06d}"), "wb") as f:
                f.write(data)
            fresh_hex.append(hashlib.sha256(data).hexdigest())
        dh = hashlib.sha256()
        for sh in sorted(fresh_hex):
            dh.update(bytes.fromhex(sh))
        dir_hash = dh.hexdigest()
        discovered = _hash_discovery_corpus(mutant["program_id"])
        overlap_bytes = sum(len(fresh[i]) for i, h in enumerate(fresh_hex) if h in discovered)
        n_overlap = sum(1 for h in fresh_hex if h in discovered)
        print(f"[Blind] mutant_id={mutant_id} fresh={seed_count} mode={seed_mode} "
              f"dir_hash={dir_hash[:12]}... overlap={n_overlap} bytes={overlap_bytes}")
        if n_overlap:
            raise HTTPException(
                status_code=400,
                detail=f"Contamination guard tripped: {n_overlap} fresh seed(s) collide "
                       f"with discovery corpus ({overlap_bytes} bytes). Aborting blind run.",
            )
    except HTTPException:
        shutil.rmtree(blind_dir, ignore_errors=True)
        raise
    except Exception as e:
        shutil.rmtree(blind_dir, ignore_errors=True)
        raise HTTPException(status_code=500, detail=str(e))
    TASK_STATUS[task_id] = {"status": "processing"}
    background_tasks.add_task(_blind_evaluate_task, task_id, mutant_id, blind_dir,
                              dir_hash, seed_mode, seed_count, fuzz_seconds)
    return {"status": "accepted", "task_id": task_id}


@app.post("/api/v1/mutations/{mutant_id}/gemini-evaluate")
async def gemini_evaluate_mutant(
    mutant_id: int,
    x_gemini_api_key: Optional[str] = Header(None)
):
    """[US-xx] Run Gemini evaluation for a specific mutant manually"""
    mutant = db.get_mutant(mutant_id)
    if not mutant:
        raise HTTPException(status_code=404, detail="Mutant not found.")

    # 3-level key resolution: Header -> env -> built-in default. Empty/whitespace는 다음 단계로 폴백.
    header_key = (x_gemini_api_key or "").strip()
    env_key = (os.environ.get("GEMINI_API_KEY") or "").strip()
    default_key = (GEMINI_API_KEY_DEFAULT or "").strip()
    key = header_key or env_key or default_key
    if not key:
        raise HTTPException(status_code=400, detail="Gemini API Key is missing. Pass X-Gemini-API-Key header, or set GEMINI_API_KEY env, or set GEMINI_API_KEY_DEFAULT in backend/api.py.")

    try:
        llm_score, llm_rationale = _run_gemini_evaluation(mutant, key)
        # 수동 경로에서는 배치 검증 지표(survival/total_execs/output_div)를 절대 덮어쓰지 않는다.
        # DB 기존값을 그대로 전달하여 AFL+LLM 공존을 보장한다 (기본값 0.0/0 사용 금지).
        db.update_mutant_validation(
            mutant_id,
            survival_rate=mutant.get("survival_rate"),
            llm_score=llm_score,
            llm_rationale=llm_rationale,
            total_execs=mutant.get("total_execs"),
            output_div_rate=mutant.get("output_div_rate")
        )
        return {"status": "success", "llm_score": llm_score, "llm_rationale": llm_rationale}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Gemini API Error: {str(e)}")


@app.get("/api/v1/mutations/{mutant_id}/report")
async def generate_report(mutant_id: int):
    if not db.get_mutant(mutant_id): raise HTTPException(status_code=404, detail="Mutant not found.")
    # [T2] PDF export is frontend-only (see frontend/app.py create_pdf_report);
    # the previous dummy b"%PDF-1.4..." payload was a silent fake, so fail loudly.
    raise HTTPException(status_code=501, detail="PDF export is frontend-only (see frontend/app.py create_pdf_report)")


@app.get("/api/v1/mutations/history")
async def get_mutations_history():
    """[US-09] DB의 실측 결함 주입 및 검증 기록 목록을 반환"""
    history_records = db.get_mutant_history()
    result = []
    import difflib
    for rec in history_records:
        pattern_name = rec.get("injected_pattern_name") or PATTERN_REGISTRY.get(rec.get("injected_pattern_id"), "Unknown Pattern")
        
        # 원본과 뮤턴트 코드 간의 diff 계산
        orig_code = rec.get("original_code", "")
        mut_code = rec.get("mutated_code", "")
        diff_lines = list(difflib.unified_diff(
            orig_code.splitlines(keepends=True),
            mut_code.splitlines(keepends=True),
            fromfile='original',
            tofile='mutated'
        ))
        diff_str = "".join(diff_lines)
        
        # 이 프로그램에 등록된 모든 코너 케이스의 SMT 제약 조건 및 트리거 입력 조회
        constraints = db.get_program_constraints(rec.get("program_id"))
        
        # 이력 리스트 렌더링에 적합하도록 필드 정규화
        result.append({
            "id": rec.get("mutant_id"),
            "timestamp": rec.get("created_at") or rec.get("validated_at") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "file": os.path.basename(rec.get("file_path") or "unknown.cpp"),
            "location": rec.get("code_location") or "Unknown location",
            "pattern": pattern_name,
            "total_execs": rec.get("total_execs") or db.get_trace_count(rec.get("program_id")) or 100,
            "survival_rate": rec.get("survival_rate") if rec.get("survival_rate") is not None else 0.0,
            "output_divergence": rec.get("output_div_rate") if rec.get("output_div_rate") is not None else 0.0,
            "blind_survival": rec.get("blind_survival"),
            "blind_diverged": rec.get("blind_diverged"),
            "blind_found": rec.get("blind_found"),
            "blind_ttfc": rec.get("blind_ttfc"),
            "blind_seed_hash": rec.get("blind_seed_hash"),
            "asan_diverged": rec.get("asan_diverged"),
            "asan_finding": rec.get("asan_finding"),
            "llm_score": f"{int(rec.get('llm_score'))}/10" if rec.get("llm_score") is not None else "N/A",
            "llm_reasoning": rec.get("llm_rationale") or "평가 대기 중 또는 점수 없음",
            "retry_count": 0,
            "z3_condition": rec.get("constraint_expr") or "N/A",
            "trigger_input": rec.get("trigger_input") or "N/A",
            "constraints": constraints,
            "diff": diff_str
        })
    return result

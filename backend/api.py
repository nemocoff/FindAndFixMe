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
        # [US-RCT] 터미널 상태는 재현 패키지용 JSON으로 보관 (실패해도 상태 저장에 영향 없음)
        try:
            if isinstance(value, dict) and value.get("status") in ("completed", "failed"):
                _persist_task_status(key, value)
        except Exception as e:
            print(f"[TaskLog] hook skipped: {e}")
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

db = TraceDBManager()  # [2026-12-06] FAF_DB_PATH env가 있으면 WSL-native DB를 정본으로 사용 (db_manager._resolve_db_path)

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


def _resolve_host_path(path: str) -> str:
    """[US-HIDE] DB Linux(/app/...) 경로를 Windows 호스트 실경로로 정규화.

    - 이미 존재하면 그대로 반환한다.
    - /app/... 형태면 BASE_DIR 기준으로 재결합해 존재 여부를 확인한다.
    - 둘 다 없으면 원본을 반환한다 (호출자가 honest-fail 처리).
    """
    if not path:
        return path
    try:
        if os.path.exists(path):
            return path
        _rel = normalize_project_relative_path(path, BASE_DIR)
        _cand = os.path.abspath(os.path.join(BASE_DIR, _rel))
        if os.path.exists(_cand):
            return _cand
    except Exception:
        pass
    return path

# [US-RCT] 비동기 작업 결과 JSON 보관 (재현 패키지용). 터미널 상태만 저장.
_TASK_LOG_DIR = os.path.abspath(os.environ.get("TASK_LOG_DIR", os.path.join(TEMP_TARGETS_DIR, "task_logs")))
_TASK_LOG_MAX_FILES = 500


def _persist_task_status(key: str, value: dict) -> None:
    """TASK_STATUS 터미널 상태(completed/failed)를 JSON 파일로 보관한다.

    재현 패키지 근거물. 저장 실패는 호출자에게 전파하지 않는다.
    """
    try:
        if not isinstance(value, dict) or value.get("status") not in ("completed", "failed"):
            return
        os.makedirs(_TASK_LOG_DIR, exist_ok=True)
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(key))[:120]
        fp = os.path.join(_TASK_LOG_DIR, f"task_{safe}.json")
        with open(fp, "w", encoding="utf-8") as f:
            json.dump({"task_id": key,
                       "saved_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                       "status": value}, f, ensure_ascii=False, default=str)
        try:
            files = sorted(
                (os.path.join(_TASK_LOG_DIR, n) for n in os.listdir(_TASK_LOG_DIR)
                 if n.startswith("task_") and n.endswith(".json")),
                key=os.path.getmtime)
            while len(files) > _TASK_LOG_MAX_FILES:
                old = files.pop(0)
                try:
                    os.remove(old)
                except OSError:
                    pass
        except OSError:
            pass
    except Exception as e:
        print(f"[TaskLog] persist skipped: {e}")

DOCKER_IMAGE = os.environ.get("DOCKER_IMAGE", "findandfixme/aflplusplus:latest")
# [US-INTUIT] 커버리지 수집용 이미지 (단일 원천, env override 가능).
# backend.api.DOCKER_IMAGE 패턴을 따른다: 신규 하드코딩 문자열 금지.
COVERAGE_IMAGE = os.environ.get("COVERAGE_IMAGE", "findandfixme-sandbox")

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
    target_func_override: Optional[str] = None  # [US-RCT] 무작위 대조군: 노드 유도 함수 대신 명시 함수에 주입
    skip_narrow_gate: bool = False  # [US-RCT] 무작위 대조군: stealth 협소 사이트 게이트 생략

class GithubTargetRequest(BaseModel):
    repo_url: str
    target_file: str
    linker_flags: Optional[list[str]] = None
    apt_packages: Optional[list[str]] = None


class MutationsInjectAllRequest(BaseModel):
    program_id: int
    node_ids: Optional[list[int]] = None
    mode: str = "corner"  # "corner" | "random" — random은 무작위 대조군 (seed 기록)
    random_k: int = 20  # random 모드 시도 쌍(node, pattern) 수
    random_seed: Optional[int] = None  # None이면 SystemRandom 시드 생성 후 결과에 기록
    func_allowlist: Optional[list[str]] = None  # [US-INTUIT] random 풀을 이 함수들로 제한 (직관 코너=미도달 함수 주입용)
    frame_label: Optional[str] = None  # [US-INTUIT] sampling_frame 표기 override (기본값 'random-function')
    pid_allowlist: Optional[list[int]] = None  # [US-HIDE] random 공간을 이 pid들로 제한 (균형 RCT 결손 채움용)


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
    # [FDP-harness mutant-only] added-only: primary가 LLVMFuzzerTestOneInput을
    # 포함하면(FDP 하네스형 단일 TU) 다른 LLVMFuzzerTestOneInput 보유 파일은
    # 함께 컴파일하지 않는다. 기존 다파일 타겟(helpers without main)은 그대로
    # 함께 링크하므로 non-FDP 동작은 불변. mutant 컴파일 시 원본 하네스까지
    # 같이 묶어 `multiple definition of LLVMFuzzerTestOneInput`이 나던 문제를
    # 방지한다 (program 87 fuzzeuropeanoption p15 재현).
    _primary_has_fuzzer = False
    try:
        with open(os.path.abspath(source_path), "r", encoding="utf-8", errors="ignore") as _pf:
            _primary_has_fuzzer = "LLVMFuzzerTestOneInput" in _pf.read()
    except Exception as _e:
        print(f"[_collect_sources_and_flags] primary fuzzer scan skip: {_e}")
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
                    _content = src_f.read()
                    if "main(" in _content:
                        continue
                    if _primary_has_fuzzer and "LLVMFuzzerTestOneInput" in _content:
                        print(f"[_collect_sources_and_flags] skip duplicate fuzzer entry {full_p} (FDP single-TU mutant-only build)")
                        continue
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
def _has_main_definition(content: str) -> bool:
    """소스 텍스트에 main 정의가 있으면 True. 주석/문자열 오탐은 허용한다.

    오탐 시 shim을 붙이지 않고 기존 동작을 유지하므로(안전 방향) 정밀 파싱은 하지 않는다.
    """
    return re.search(r"(^|[\s;{}])main\s*\(", content, re.M) is not None


def _sources_need_stdin_shim(all_sources_host: list) -> bool:
    """libFuzzer 하네스이면 stdin shim main으로 링크해야 한다.

    조건: 어딘가에 LLVMFuzzerTestOneInput이 있고, 어느 소스에도 main 정의가
    없을 때. main이 있으면 기존 동작 유지(중복 main 방지).
    """
    has_entry = False
    for p in all_sources_host:
        try:
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except OSError:
            continue
        if os.path.basename(p) == "stdin_shim.cpp":
            continue
        if "LLVMFuzzerTestOneInput" in content:
            has_entry = True
        if _has_main_definition(content):
            return False
    return has_entry


def _strip_fuzzer_sanitizer(flags: list) -> list:
    """-fsanitize=fuzzer 조각만 제거한다 (libFuzzer 드라이버 무한루프 방지).

    결합형(-fsanitize=fuzzer,address)은 fuzzer 조각만 덜어낸다.
    부정형(-fno-sanitize=...)은 손대지 않는다.
    """
    out = []
    for f in flags:
        if f == "-fsanitize=fuzzer":
            continue
        m = re.match(r"^(-fsanitize=)(.+)$", f)
        if m and "fuzzer" in m.group(2).split(","):
            rest = ",".join(x for x in m.group(2).split(",") if x != "fuzzer")
            if rest:
                out.append(m.group(1) + rest)
            continue
        out.append(f)
    return out


def _maybe_link_stdin_shim(all_sources_host: list, container_sources: list,
                           extra_flags: list, prog_dir_host: str):
    """libFuzzer 하네스면 stdin shim을 추가하고 fuzzer 런타임을 제거한다.

    returns (container_sources, extra_flags) — 하네스가 아니면 입력 그대로.
    AFL 퍼징용 _compile_afl에는 적용하지 않는다 (forkserver 경로 유효).
    """
    if not _sources_need_stdin_shim(all_sources_host):
        return container_sources, extra_flags
    shim_src = os.path.join(BASE_DIR, "backend", "data", "stdin_shim.cpp")
    shim_dest = os.path.join(prog_dir_host, "stdin_shim.cpp")
    try:
        shutil.copy(shim_src, shim_dest)
    except Exception as e:
        print(f"[StdinShim] copy failed (continuing without shim): {e}")
        return container_sources, extra_flags
    container_sources = list(container_sources) + ["/target/stdin_shim.cpp"]
    extra_flags = _strip_fuzzer_sanitizer(list(extra_flags))
    print("[StdinShim] libFuzzer harness detected: linking stdin shim, "
          "fuzzer runtime stripped (validation binaries exit after one input)")
    return container_sources, extra_flags


def _compile_regular(source_path: str, binary_path: str) -> str:
    prog_dir_host = os.path.dirname(os.path.abspath(source_path))
    mounts = {_host_to_docker_mount(prog_dir_host): "/target"}

    # instrument.cpp 복사하여 빌드에 참여시킴
    inst_src = os.path.join(BASE_DIR, "backend", "data", "instrument.cpp")
    inst_dest = os.path.join(prog_dir_host, "instrument.cpp")
    if os.path.exists(inst_src):
        shutil.copy(inst_src, inst_dest)

    all_sources_host, container_sources, extra_flags, include_flags, linker_paths = _collect_sources_and_flags(source_path)
    container_sources, extra_flags = _maybe_link_stdin_shim(
        all_sources_host, container_sources, extra_flags, prog_dir_host)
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
    container_sources, extra_flags = _maybe_link_stdin_shim(
        all_sources_host, container_sources, extra_flags, prog_dir_host)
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
        "afl_binary_path": program.get("afl_binary_path"),
        "commit_sha": program.get("commit_sha")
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
            dirs[:] = sorted(d for d in dirs if d != ".git")  # [US-RCT] 순회 순서 결정성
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

        # [US-RCT] 커밋 SHA 핀 고정 (재현성): 동일 URL 재실행 시 HEAD가 바뀌어도
        # 어떤 커밋을 측정한 것인지 추적 가능. 실패해도 파이프라인은 계속된다.
        _commit_sha = ""
        try:
            _rev = _run_subprocess(["git", "-C", repo_dir, "rev-parse", "HEAD"], timeout=30)
            if _rev.returncode == 0:
                _rout = _rev.stdout.decode("utf-8", errors="ignore") if isinstance(_rev.stdout, bytes) else str(_rev.stdout or "")
                _commit_sha = _rout.strip().split()[0] if _rout.strip() else ""
                print(f"[Git] pinned commit {_commit_sha} for program_id {program_id}")
        except Exception as e:
            print(f"[Git] rev-parse skipped: {e}")
        if _commit_sha:
            try:
                with get_db_connection() as conn:
                    try:
                        conn.execute("ALTER TABLE TargetProgram ADD COLUMN commit_sha TEXT")
                    except Exception:
                        pass
                    conn.execute("UPDATE TargetProgram SET commit_sha=? WHERE id=?",
                                 (_commit_sha, program_id))
                    conn.commit()
            except Exception as e:
                print(f"[Git] commit_sha persist skipped: {e}")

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


def _load_seeker_uncovered_funcs(program_id: int, tag: Optional[str] = None,
                                 min_uncovered: int = 1) -> dict:
    """[US-HIDE] hiding-corner 자동 해석: 최신 seeker_cov JSON에서 미도달 함수 로드.

    - output/seeker_cov_<pid>_<tag>.json 중 최신(mtime) 1건을 정본으로 사용한다
      (tag 지정 시 해당 태그만). seeker 변경 시 커버리지 재생성이 필요하다는
      Seeker 규약(AGENTS.md §9)을 따른다.
    - uncovered_funcs 중 uncovered>=min_uncovered인 함수명만 반환한다.
    - 파일이 없으면 POST /target/{id}/seeker → POST /target/{id}/seeker/coverage
      순으로 먼저 수행하라는 명확한 에러를 발생시킨다 (조용한 빈 풀 금지).
    returns {"funcs": [...], "json_path": ..., "tag": ...}.
    """
    import glob as _glob
    _pat = os.path.join(BASE_DIR, "output", f"seeker_cov_{int(program_id)}_*.json")
    _cands = sorted(_glob.glob(_pat), key=lambda p: os.path.getmtime(p))
    if tag:
        _tagged = [p for p in _cands if p.endswith(f"_{tag}.json")]
        if _tagged:
            _cands = _tagged
    if not _cands:
        raise ValueError(
            f"seeker coverage missing for program {program_id} "
            f"(output/seeker_cov_{program_id}_*.json 없음). "
            f"POST /target/{program_id}/seeker → "
            f"POST /target/{program_id}/seeker/coverage 순으로 먼저 수집할 것.")
    _path = _cands[-1]
    try:
        with open(_path, encoding="utf-8") as _f:
            _full = json.load(_f)
    except (OSError, ValueError) as _e:
        raise ValueError(f"seeker coverage JSON 읽기 실패 ({_path}): {_e}")
    _unf = (_full.get("uncovered_funcs") or []) if isinstance(_full, dict) else []
    _funcs = [d.get("name") for d in _unf
              if isinstance(d, dict) and d.get("name")
              and int(d.get("uncovered", 0) or 0) >= int(min_uncovered or 1)]
    # 순서 유지 + 중복 제거
    _seen: set = set()
    _ordered: list = []
    for _fn in _funcs:
        if _fn not in _seen:
            _seen.add(_fn)
            _ordered.append(_fn)
    _tag = os.path.basename(_path)[len(f"seeker_cov_{int(program_id)}_"):-len(".json")] or "seeker"
    return {"funcs": _ordered, "json_path": _path, "tag": _tag}


def _load_corner_funcs(program_id: int) -> dict:
    """[US-HIDE] 통일 기전용 corner 함수 풀: 코너 노드 실행경로 함수 집합.

    mode=random(skip-gate)으로 주입하되 allowlist만 corner/uncovered로
    다르게 해 위치 효과만 남길 때 사용한다. score-gate corner 모드와 달리
    양쪽 프레임이 동일 기전(skip-gate)이므로 기전 교란이 제거된다.
    """
    _funcs: list = []
    with get_db_connection() as conn:
        _rows = conn.execute(
            """SELECT d.execution_path, c.code_location FROM CornerCaseNode c
               JOIN DynamicTrace d ON c.trace_id = d.id
               WHERE d.program_id=?""", (int(program_id),)).fetchall()
        for _r in _rows:
            try:
                for _fn in _derive_target_func_list(_r["execution_path"],
                                                    _r["code_location"] or ""):
                    if _fn and _fn not in _funcs:
                        _funcs.append(_fn)
            except Exception:
                continue
    return {"funcs": _funcs, "n": len(_funcs)}


def _load_seeker_covered_funcs(program_id: int, tag: Optional[str] = None) -> dict:
    """[US-HIDE] seeker 커버 함수 풀 (hiding-corner 대조군용).

    output/seeker_cov_<pid>_<tag>.json에서 exec_lines>0 and uncovered==0인
    함수만 반환한다 (seeker가 전 줄 실행 = 완전히 커버됨).
    _load_seeker_uncovered_funcs의 loose 정의(uncovered>=1, 부분 커버 포함)와
    달리 여기는 엄격한 완전 커버만 해당한다. strict hiding 테스트의 대조군
    (covered-function 프레임) allowlist로 쓴다. tag 미지정시 최신 파일.
    """
    import glob as _glob
    _pat = os.path.join(BASE_DIR, "output", f"seeker_cov_{int(program_id)}_*.json")
    _cands = sorted(_glob.glob(_pat), key=lambda p: os.path.getmtime(p))
    if tag:
        _tagged = [p for p in _cands if p.endswith(f"_{tag}.json")]
        if _tagged:
            _cands = _tagged
    if not _cands:
        raise ValueError(
            f"seeker coverage missing for program {program_id}. "
            f"POST /target/{program_id}/seeker → "
            f"POST /target/{program_id}/seeker/coverage 순으로 먼저 수집할 것.")
    _path = _cands[-1]
    try:
        with open(_path, encoding="utf-8") as _f:
            _full = json.load(_f)
    except (OSError, ValueError) as _e:
        raise ValueError(f"seeker coverage JSON 읽기 실패 ({_path}): {_e}")
    _unf = (_full.get("uncovered_funcs") or []) if isinstance(_full, dict) else []
    _funcs: list = []
    for _d in _unf:
        if not isinstance(_d, dict) or not _d.get("name"):
            continue
        try:
            _exec = int(_d.get("exec_lines", 0) or 0)
            _un = int(_d.get("uncovered", 0) or 0)
        except (TypeError, ValueError):
            continue
        if _exec > 0 and _un <= 0 and _d["name"] not in _funcs:
            _funcs.append(_d["name"])
    _tag = os.path.basename(_path)[len(f"seeker_cov_{int(program_id)}_"):-len(".json")] or "seeker"
    return {"funcs": _funcs, "json_path": _path, "tag": _tag}


def _load_seeker_fully_uncovered_funcs(program_id: int, tag: Optional[str] = None) -> dict:
    """[US-HIDE] seeker 완전 미도달 함수 풀 (strict hiding-corner용).

    exec_lines>0 and uncovered>=exec_lines인 함수만 반환한다 (한 줄도 실행 안 됨).
    기존 uncovered-function 프레임의 loose 정의(부분 커버 포함, 95명 중 27명만
    strict 해당)와 달리 여기는 진짜 hiding 자리만 해당한다.
    frame_label='hiding-strict'와 함께 쓴다.
    """
    import glob as _glob
    _pat = os.path.join(BASE_DIR, "output", f"seeker_cov_{int(program_id)}_*.json")
    _cands = sorted(_glob.glob(_pat), key=lambda p: os.path.getmtime(p))
    if tag:
        _tagged = [p for p in _cands if p.endswith(f"_{tag}.json")]
        if _tagged:
            _cands = _tagged
    if not _cands:
        raise ValueError(
            f"seeker coverage missing for program {program_id}. "
            f"POST /target/{program_id}/seeker → "
            f"POST /target/{program_id}/seeker/coverage 순으로 먼저 수집할 것.")
    _path = _cands[-1]
    try:
        with open(_path, encoding="utf-8") as _f:
            _full = json.load(_f)
    except (OSError, ValueError) as _e:
        raise ValueError(f"seeker coverage JSON 읽기 실패 ({_path}): {_e}")
    _unf = (_full.get("uncovered_funcs") or []) if isinstance(_full, dict) else []
    _funcs: list = []
    for _d in _unf:
        if not isinstance(_d, dict) or not _d.get("name"):
            continue
        try:
            _exec = int(_d.get("exec_lines", 0) or 0)
            _un = int(_d.get("uncovered", 0) or 0)
        except (TypeError, ValueError):
            continue
        if _exec > 0 and _un >= _exec and _d["name"] not in _funcs:
            _funcs.append(_d["name"])
    _tag = os.path.basename(_path)[len(f"seeker_cov_{int(program_id)}_"):-len(".json")] or "seeker"
    return {"funcs": _funcs, "json_path": _path, "tag": _tag}


def _perform_inject_random(program_id: int, pool: Optional[list] = None,
                           random_k: int = 20,
                           random_seed: Optional[int] = None,
                           func_allowlist: Optional[list] = None,
                           frame_label: Optional[str] = None,
                           pid_allowlist: Optional[list] = None) -> dict:
    """[US-RCT] 무작위 대조군 주입: 프로그램 전체 함수 중 균일 무작위 (func, pattern)
    쌍을 시도한다. 코너 선택 주입의 비교 기준선용.

    - 샘플링 프레임이 코너군이 아니다: 전체 DynamicTrace 실행경로에서 함수
      풀을 만든 뒤 균일로 뽑는다. 코너가 0개여도 동작한다 (코너-리스 폴백).
      node_id 앵커는 코너가 있을 때만 사용하고, 없으면 None으로 기록된다.
      실제 주입 위치는 target_func_override가 결정한다.
    - narrow-site 게이트를 생략한다 (skip_narrow_gate=True).
    - seed 미지정 시 SystemRandom으로 생성하고 결과에 기록한다 (재현 가능).
    - 각 쌍은 최대 1회 시도하며, 엔진 미매칭이면 honest-fail(skipped + reason).
    - 성공한 뮤턴트는 MutantRecord.is_control=1,
      sampling_frame=<frame_label 또는 'random-function'>,
      injected_func=<실제 주입 함수>로 표시한다.
    - [US-INTUIT] func_allowlist가 있으면 풀을 그 함수들로 제한한다
      (직관 코너=찾는 쪽 미도달 함수에만 심기용).
    """
    import random as _rr
    pool = list(pool or [])
    seed = random_seed if random_seed is not None else _rr.SystemRandom().randint(0, 2 ** 31 - 1)
    rng = _rr.Random(seed)
    pids = sorted(PATTERN_REGISTRY.keys())
    # [US-HIDE] pid_allowlist가 있으면 패턴 공간을 제한한다 (균형 RCT 결손 채움용).
    if pid_allowlist:
        _want_pids = sorted({int(p) for p in pid_allowlist if int(p) in PATTERN_REGISTRY})
        if not _want_pids:
            raise Exception(f"pid_allowlist matched no registry patterns for program {program_id}")
        pids = _want_pids
        print(f"[Inject-All random][US-HIDE] pid allowlist pids={pids}")
    try:
        k = max(int(random_k or 0), 0)
    except Exception:
        k = 20
    # [US-RCT] 전체 트레이스에서 함수 풀 구축 (코너 풀과 무관한 무작위 위치).
    func_pool: list = []
    try:
        with get_db_connection() as conn:
            trows = conn.execute(
                "SELECT execution_path FROM DynamicTrace WHERE program_id=? "
                "AND execution_path IS NOT NULL", (program_id,)).fetchall()
        for _tr in trows:
            try:
                for _fn in _derive_target_func_list(_tr["execution_path"], ""):
                    if _fn and _fn not in func_pool:
                        func_pool.append(_fn)
            except Exception:
                continue
    except Exception as e:
        print(f"[Inject-All random] func pool failed: {e}")
    if not func_pool:
        raise Exception(f"no functions found in traces for program {program_id}")
    # [US-INTUIT] allowlist 제한 (직관 코너 주입용).
    _frame = (frame_label or "").strip() or "random-function"
    if func_allowlist:
        _want = [f for f in func_allowlist if f in func_pool]
        if not _want:
            raise Exception(f"func_allowlist matched no traced functions for program {program_id}")
        func_pool = _want
        print(f"[Inject-All random] allowlist frame={_frame} pool={len(func_pool)}")
    elif _frame == "uncovered-function":
        # [US-HIDE] 1. hiding-corner 자동 해석: allowlist 미지정 시 최신
        # seeker_cov JSON에서 미도달 함수를 로드해 AFL-trace 풀과 교차한다
        # (AFL도달 ∩ seeker미도달). seeker 커버리지가 없으면 정직 실패.
        _auto = _load_seeker_uncovered_funcs(program_id)
        _want = [f for f in _auto.get("funcs", []) if f in func_pool]
        if not _want:
            raise Exception(
                f"uncovered-function auto-allowlist empty for program {program_id} "
                f"(seeker_cov={_auto.get('json_path')}, AFL ∩ seeker-uncovered 교집합 없음). "
                f"seeker가 너무 약하거나(전부 미도달) 너무 강하면(전부 도달) hiding 주입 풀이 빈다.")
        func_pool = _want
        print(f"[Inject-All random][US-HIDE] auto uncovered frame={_frame} "
              f"pool={len(func_pool)} src={_auto.get('json_path')}")
    # [US-RCT/A] 앵커는 코너가 있을 때만 사용한다. 코너-리스 프로그램에서도
    # 대조군은 동작해야 하므로, 앵커가 없어도 주입한다(node_id=None 기록).
    anchor_ids = [c["id"] for c in pool] if pool else []
    space = [(f, pid) for f in func_pool for pid in pids]
    picks = rng.sample(space, min(k if k else len(space), len(space))) if space and k else []
    mutants: list = []
    per_pattern: list = []
    for func, pid in picks:
        nid = rng.choice(anchor_ids) if anchor_ids else None
        pname = PATTERN_REGISTRY.get(pid, f"Pattern-{pid}")
        try:
            single = MutationInjectRequest(node_id=nid if nid is not None else -1,
                                           pattern_id=pid, stealth=False,
                                           target_func_override=func, skip_narrow_gate=True)
            done = _perform_injection(single, program_id_hint=program_id)
            mid = done.get("mutant_id")
            # [US-RCT] 바이너리 스냅샷: _perform_injection은 프로그램당 하나의
            # mutant 경로를 재사용하므로, 대조군 뮤턴트끼리 바이너리를 공유하는
            # 결함을 방지한다 (corner inject-all의 _bin_p{pid} 스냅샷과 동일 취지).
            # 스냅샷 없이 검증하면 전부 마지막 빌드 바이너리를 재측정하게 된다.
            try:
                _bin = done.get("mutant_binary_path") or ""
                _new_bin = ""
                if _bin and os.path.exists(_bin):
                    _old_src = _bin + ".cpp"
                    _new_bin = f"{_bin}_ctrl{mid}"
                    _new_src = _new_bin + ".cpp"
                    if os.path.exists(_old_src):
                        shutil.copy2(_old_src, _new_src)
                    shutil.copy2(_bin, _new_bin)
                    with get_db_connection() as conn:
                        conn.execute("UPDATE MutantRecord SET mutant_binary_path=? WHERE id=?",
                                     (_new_bin, mid))
                        conn.commit()
                    done["mutant_binary_path"] = _new_bin
                with get_db_connection() as conn:
                    conn.execute("UPDATE MutantRecord SET is_control=1, sampling_frame=?, injected_func=? WHERE id=?", (_frame, func, mid))
                    conn.commit()
            except Exception as e:
                print(f"[Inject-All random] is_control/snapshot failed for mutant {mid}: {e}")
            mutants.append({"mutant_id": mid,
                            "node_id": nid,
                            "func": func,
                            "pattern_id": pid, "pattern_name": pname,
                            "is_control": 1,
                            "sampling_frame": _frame,
                            "original_code": done.get("original_code"),
                            "mutated_code": done.get("mutated_code"),
                            "mutations_applied": done.get("mutations_applied", []),
                            "mutant_binary_path": done.get("mutant_binary_path"),
                            "trigger_input": ""})
            per_pattern.append({"pattern_id": pid, "pattern_name": pname,
                                "status": "injected", "node_id": nid,
                                "func": func, "mutant_id": mid})
        except Exception as e:
            traceback.print_exc()
            per_pattern.append({"pattern_id": pid, "pattern_name": pname,
                                "status": "skipped", "node_id": nid,
                                "func": func,
                                "reason": str(e)[:500]})
    return {"status": "success", "program_id": program_id, "mode": "random",
            "sampling_frame": _frame, "random_seed": seed, "random_k": k,
            "n_func_pool": len(func_pool), "n_anchor_nodes": len(anchor_ids),
            "mutants": mutants, "per_pattern": per_pattern}


def _perform_inject_all(program_id: int, node_ids: Optional[list[int]] = None,
                        mode: str = "corner",
                        random_k: int = 20,
                        random_seed: Optional[int] = None,
                        func_allowlist: Optional[list] = None,
                        frame_label: Optional[str] = None,
                        pid_allowlist: Optional[list] = None) -> dict:
    """Full-coverage injection: explicit pid 1..20, legacy first-success semantics.

    For each pid, probe-guided node selection reuses the existing probe
    helper (_probe_func_patterns) to find the rarest queue corner whose
    execution path CONTAINS an engine match at a narrow (score-gated,
    passing) site, then injects the explicit pid via _perform_injection()
    (stealth OFF, so the legacy per-function chain with first-success break
    applies unchanged; at most 3 inject attempts per pattern). Honest-fail:
    unmatchable stays skipped with reason, never force-injected.
    Added-only response keys; single-inject untouched.

    mode="random": 무작위 대조군. 코너 점수/게이트와 무관하게 (func, pid) 쌍을
    전체 트레이스 함수 풀에서 균일 무작위로 시도한다. 코너가 0개여도
    동작한다. 성공분은 MutantRecord.is_control=1로 표시된다.
    seed는 결과에 기록되어 동일 조건 재현이 가능하다.
    """
    if (mode or "corner") == "random":
        # [US-RCT/A] random 모드는 코너 풀을 요구하지 않는다. 앵커용으로
        # 코너가 있으면 전달하고, 없어도 전체 함수 풀에서 뽑는다.
        _anchor_pool: list = []
        try:
            with get_db_connection() as conn:
                _arows = conn.execute(
                    """SELECT c.id, c.node_type, c.exec_frequency
                       FROM CornerCaseNode c
                       JOIN DynamicTrace d ON c.trace_id = d.id
                       WHERE d.program_id = ?""",
                    (program_id,)).fetchall()
            _anchor_pool = [dict(r) for r in _arows]
            if node_ids:
                _wanted = set(node_ids)
                _anchor_pool = [c for c in _anchor_pool if c["id"] in _wanted]
        except Exception as e:
            print(f"[Inject-All random] anchor lookup skipped: {e}")
            _anchor_pool = []
        return _perform_inject_random(program_id, _anchor_pool,
                                      random_k=random_k,
                                      random_seed=random_seed,
                                      func_allowlist=func_allowlist,
                                      frame_label=frame_label,
                                      pid_allowlist=pid_allowlist)
    if (mode or "corner") != "corner":
        raise Exception(f"unknown inject-all mode: {mode!r} (expected 'corner'|'random')")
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
    # [FDP/compile-parity] added-only: compile include 집합을 probe용 엔진 인자에 그대로 추가
    try:
        _pdir = ""
        try:
            _cand = os.path.abspath(_src_path) if _src_path else ""
            if _cand and os.path.exists(_cand):
                _pdir = os.path.dirname(_cand)
            else:
                _joined = os.path.abspath(os.path.join(
                    BASE_DIR, normalize_project_relative_path(_src_path or "", BASE_DIR)))
                if os.path.exists(_joined):
                    _pdir = os.path.dirname(_joined)
        except Exception:
            _pdir = ""
        for _tok in _engine_parity_args(_pdir, _container_cargs):
            if _tok not in _container_cargs:
                _container_cargs.append(_tok)
    except Exception as _e:
        print(f"[Inject-All parity] skipped: {_e}")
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
            # [US-RCT/B] corner군도 실제 주입 함수를 응답에 포함한다.
            _injf = done.get("injected_func") or ""
            per_pattern.append({"pattern_id": pid, "pattern_name": pname,
                                "status": "injected", "node_id": used_node,
                                "func": _injf,
                                "mutant_id": done.get("mutant_id")})
            mutants.append({"mutant_id": done.get("mutant_id"),
                            "node_id": used_node,
                            "func": _injf,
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
            result = _perform_inject_all(req.program_id, req.node_ids,
                                         getattr(req, "mode", "corner"),
                                         getattr(req, "random_k", 20),
                                         getattr(req, "random_seed", None),
                                         getattr(req, "func_allowlist", None),
                                         getattr(req, "frame_label", None),
                                         getattr(req, "pid_allowlist", None))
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


_ENGINE_RESOURCE_DIR_CACHE = {"value": None}


def _get_engine_resource_dir() -> str:
    """DOCKER_IMAGE 내부 clang++ resource-dir (캐시, 실패 시 빈 문자열).

    MutationEngine은 clang-16 LibTooling 링크이지만 DOCKER_IMAGE
    (findandfixme/aflplusplus:latest)는 llvm-19만 FDP 헤더를 싣고 있어
    기본 리소스 디렉토리로는 `fuzzer/FuzzedDataProvider.h` 해석 + 최신
    libstdc++/glibc 헤더(Boost cstdint 등) 파싱이 실패한다. 컴파일 경로의
    clang++(19)와 동일한 리소스 디렉토리를 엔진 호출에 그대로 전달하기
    위해 `clang++ -print-resource-dir` 결과를 1회 조회해 캐시한다.
    """
    cached = _ENGINE_RESOURCE_DIR_CACHE.get("value")
    if cached:
        return cached
    try:
        proc = subprocess.run(
            ["docker", "run", "--rm", DOCKER_IMAGE,
             "clang++", "-print-resource-dir"],
            capture_output=True, text=True, timeout=30,
        )
        out = (proc.stdout or "").strip().splitlines()
        cand = out[-1].strip() if out else ""
        if cand.startswith("/"):
            _ENGINE_RESOURCE_DIR_CACHE["value"] = cand
            return cand
    except Exception as e:
        print(f"[Engine parity] resource-dir detect failed: {e}")
    return ""


def _engine_parity_args(prog_dir_host: str, existing_args: list) -> list:
    """컴파일 경로 include 집합을 엔진 호출에 그대로 전달 (added-only).

    `_collect_sources_and_flags`(= `_compile_regular`/`_compile_afl` 경로)가
    쓰는 집합 중 엔진 호출에 빠져 있던 것들만 반환한다. 기존 args는 유지
    하며, 매처/게이트 로직에는 손대지 않는다:
      - `-std=c++17` (compile 명시값과 동일)
      - `-fsanitize=fuzzer` (LLVMFuzzerTestOneInput 소스 스캔, compile과 동일 조건)
      - prog-dir `-I/app/...` 2건 + repo `-I.../repo` (compile `-I/target` 계열의 /app 대응)
      - clang resource-dir (DOCKER_IMAGE의 `clang++ -print-resource-dir`,
        감지 실패 시에만 양 이미지 FDP `-I` 폴백)
    반환 토큰은 이미 컨테이너(`/app`, `/usr/...`) 기준이므로 추가 매핑 없이
    `container_compile_args`에 그대로 append하면 된다.
    """
    existing = set(existing_args or [])
    extra: list = []

    def _has(tok: str) -> bool:
        return tok in existing or tok in extra

    if not any(a == "-std" or a.startswith("-std=") for a in existing):
        extra.append("-std=c++17")
    if "-fsanitize=fuzzer" not in existing:
        try:
            need_fuzzer = False
            if prog_dir_host and os.path.isdir(prog_dir_host):
                for fn in os.listdir(prog_dir_host):
                    if fn.endswith((".cpp", ".cc", ".cxx")):
                        try:
                            with open(os.path.join(prog_dir_host, fn),
                                      "r", encoding="utf-8", errors="ignore") as ff:
                                if "LLVMFuzzerTestOneInput" in ff.read():
                                    need_fuzzer = True
                                    break
                        except Exception:
                            continue
            if need_fuzzer:
                extra.append("-fsanitize=fuzzer")
        except Exception as e:
            print(f"[Engine parity] fuzzer scan failed: {e}")
    try:
        if prog_dir_host:
            rel_prog = normalize_project_relative_path(
                os.path.abspath(prog_dir_host), BASE_DIR)
            if rel_prog and rel_prog != ".":
                app_prog = f"/app/{rel_prog}"
                parent = os.path.dirname(rel_prog)
                app_parent = f"/app/{parent}" if parent else "/app"
                for cand in (f"-I{app_prog}", f"-I{app_parent}"):
                    if not _has(cand):
                        extra.append(cand)
                if os.path.exists(os.path.join(prog_dir_host, "repo")):
                    cand = f"-I{app_prog}/repo"
                    if not _has(cand):
                        extra.append(cand)
    except Exception as e:
        print(f"[Engine parity] prog-dir include failed: {e}")
    try:
        resdir = _get_engine_resource_dir()
        if resdir:
            tok = f"-resource-dir={resdir}"
            if not _has(tok):
                extra.append(tok)
            # resource-dir가 자동 추가하는 <resdir>/include가 FDP를 해결하므로
            # 타 버전 헤더를 함께 -I로 넣지 않는다 (16/19 혼합 시 boost/cstdint 파싱 깨짐).
        else:
            for cand in ("-I/usr/lib/llvm-19/lib/clang/19/include",
                         "-I/usr/lib/llvm-16/lib/clang/16/include"):
                if not _has(cand):
                    extra.append(cand)
    except Exception as e:
        print(f"[Engine parity] resource fallback failed: {e}")
    return extra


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
    with open(tmp_host_path, "w", encoding="utf-8", newline="") as f:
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
    m_code = (m_code or "").replace("\r\n", "\n")  # [VACUOUS-BAN] CRLF 정규화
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
    working_code = (original_code or "").replace("\r\n", "\n")  # [VACUOUS-BAN] LF 정규화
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
            working_code = (new_code or "").replace("\r\n", "\n")  # [VACUOUS-BAN] LF 정규화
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
                with open(host_src, "w", encoding="utf-8", newline="") as f:
                    f.write(original_code)
                print("[Stealth] restored external modification of original source")
        except Exception as e:
            print(f"[Stealth] original-source safety check failed: {e}")

    base = os.path.basename(ctx["host_source_path"])
    stem = os.path.splitext(base)[0]
    mutant_src = os.path.join(os.path.dirname(ctx["host_source_path"]),
                              f"{stem}_mutant.cpp")
    with open(mutant_src, "w", encoding="utf-8", newline="") as f:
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


def _perform_injection(req: MutationInjectRequest, program_id_hint: Optional[int] = None):
    """단일 뮤턴트 주입. program_id_hint는 [US-RCT] 코너-리스 폴백용이다.

    무작위 대조군(random baseline)은 target_func_override로 주입하므로
    코너 앵커가 없어도 된다: CornerCaseNode 조인이 실패하고 override가
    있으면 TargetProgram을 program_id_hint로 직접 조회한다. 이때
    actual_node_id는 None(DB nullable)으로 기록된다.
    """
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

    # [US-RCT] 무작위 대조군: 노드 유도 함수 대신 명시 함수에 주입한다.
    # node_id는 프로그램 컨텍스트 조회용 앵커로만 사용된다.
    if getattr(req, "target_func_override", None):
        target_func_candidates = [req.target_func_override]
        print(f"[Injection Scope] override func (random baseline): {req.target_func_override}")

    if not row:
        # [US-RCT/A] 코너-리스 폴백: override 주입이면 프로그램 직접 조회.
        _hint = program_id_hint
        if getattr(req, "target_func_override", None) and _hint is not None:
            try:
                with get_db_connection() as conn:
                    prow = conn.execute(
                        """SELECT id as program_id, file_path, original_code,
                                  source_file_path, binary_path
                           FROM TargetProgram WHERE id=?""", (_hint,)).fetchone()
                if prow:
                    row = prow
                    actual_node_id = None
                    print(f"[Injection Scope] corner-less fallback: program {_hint} "
                          f"direct lookup for override func")
            except Exception as e:
                print(f"[Mutation Error] corner-less program lookup failed: {e}")
        if not row:
            raise HTTPException(status_code=404, detail="corner-node not found")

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

    # [FDP/compile-parity] added-only: 컴파일 경로의 include 집합을 엔진 호출에 그대로 전달
    try:
        _prog_dir = ""
        try:
            _cand = os.path.abspath(source_path) if source_path else ""
            if _cand and os.path.exists(_cand):
                _prog_dir = os.path.dirname(_cand)
            else:
                _joined = os.path.abspath(os.path.join(BASE_DIR, rel_source)) if rel_source else ""
                if _joined and os.path.exists(_joined):
                    _prog_dir = os.path.dirname(_joined)
                elif rel_source:
                    _prog_dir = os.path.dirname(os.path.abspath(os.path.join(BASE_DIR, rel_source)))
        except Exception:
            _prog_dir = ""
        for _tok in _engine_parity_args(_prog_dir, container_compile_args):
            if _tok not in container_compile_args:
                container_compile_args.append(_tok)
    except Exception as _e:
        print(f"[Injection parity] skipped: {_e}")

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
    working_code = (original_code or "").replace("\r\n", "\n")  # 현재 작업 중인 코드 (패턴마다 갱신, LF 정규화)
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
            if int(_s) < NARROW_SITE_THRESHOLD and not getattr(req, "skip_narrow_gate", False):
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
                # [VACUOUS-BAN] CRLF 정규화 + 빈 변이 거부. Windows text-mode 쓰기가
                # 디스크 파일을 CRLF로 바꾸면, 엔진 무매칭 출력(원본 그대로)도
                # strip 비교를 통과해 동작 동일 vacuous 뮤턴트가 기록됐었다
                # (program 98에서 66건 실측). 줄바꿈을 LF로 통일하고, 변이
                # 레코드가 비어 있으면 성공으로 치지 않는다.
                m_code = (m_code or "").replace("\r\n", "\n")
                if m_code and (m_list or []) and m_code.strip() != working_code.strip():
                    all_successful_patterns.append(pid)
                    all_mutations.extend(m_list)
                    working_code = m_code
                    if target_func and target_func in _score_index:
                        _score_index[target_func]["injected"] = True
                    # 엔진은 매번 파일을 읽으므로 다음 패턴이 이번 결과 위에서
                    # 동작하도록 작업용 복사본(temp_targets)에만 쓴다. 원본 repo
                    # 파일(host_source_file_path)은 절대 건드리지 않는다.
                    if os.path.exists(host_source_path_resolved):
                        # [VACUOUS-BAN] newline="" 로 LF 바이트 그대로 기록 (CRLF 변환 방지).
                        with open(host_source_path_resolved, "w", encoding="utf-8", newline="") as f:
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
        # [VACUOUS-BAN] 비교 전 CRLF 정규화 (디스크 CRLF 잔재와 DB LF 비교 시 오판 방지).
        _cur_norm = (_current or "").replace("\r\n", "\n")
        _orig_norm = (original_code or "").replace("\r\n", "\n")
        if _current is not None and _cur_norm.strip() != _orig_norm.strip():
            with open(host_source_path_resolved, "w", encoding="utf-8", newline="") as f:
                f.write(_orig_norm)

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
    with open(mutant_src, "w", encoding="utf-8", newline="") as f: f.write(mutated_code)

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
    # [US-RCT/B] 실제 주입 함수 기록 (도달 여부 분리 집계용).
    # override 주입이면 명시 함수, 아니면 injected 플래그가 선 site.
    _injected_funcs: list = []
    try:
        if getattr(req, "target_func_override", None):
            _injected_funcs = [req.target_func_override]
        else:
            _injected_funcs = [s.get("func") for s in (site_scores or [])
                               if s.get("injected") and s.get("func")]
    except Exception:
        _injected_funcs = []
    _injected_func = ",".join([f for f in _injected_funcs if f][:4])
    try:
        # [US-HIDE] 2. injected_func exact + sampling_frame 명시.
        # override 주입(random 대조군)은 _perform_inject_random이 is_control=1/
        # sampling_frame=<frame>으로 덮어쓰므로, 여기서는 corner/single 경로만
        # 'corner'로 고정한다 (NULL 잔존 시 reachability가 COALESCE로 'corner'
        # 추론하던 관대한 동작을 명시값으로 대체, 구행 호환은 유지).
        if getattr(req, "target_func_override", None):
            if _injected_func:
                with get_db_connection() as conn:
                    conn.execute("UPDATE MutantRecord SET injected_func=? WHERE id=?",
                                 (_injected_func, mutant_id))
                    conn.commit()
        else:
            with get_db_connection() as conn:
                if _injected_func:
                    conn.execute("UPDATE MutantRecord SET injected_func=?, "
                                 "sampling_frame=COALESCE(sampling_frame,'corner') WHERE id=?",
                                 (_injected_func, mutant_id))
                else:
                    conn.execute("UPDATE MutantRecord SET "
                                 "sampling_frame=COALESCE(sampling_frame,'corner') WHERE id=?",
                                 (mutant_id,))
                conn.commit()
    except Exception as e:
        print(f"[Injection] injected_func persist skipped for {mutant_id}: {e}")
    return {
        "status": "success", 
        "mutant_id": mutant_id, 
        "pattern_name": combined_pattern_name,
        "original_code": original_code,
        "mutated_code": mutated_code,
        "mutations_applied": mutations, 
        "mutant_binary_path": mutant_binary_path or "재컴파일 실패",
        "injected_func": _injected_func,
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

# [US-HIDE] 찾는 쪽 입력 정책 (AFL-queue 재사용 영구 차단).
# - DISCOVERY(발견용): AFL queue/crashes/hangs + seeds_<id>/ — 마이닝/코너 선정 전용.
#   kill 판정(validate/asan/blind-differential/hidden-gate H0)에 사용하면
#   답안지로 채점하는 셈이라 위치 효과가 구조적으로 소멸한다. 절대 금지.
# - FINDER(검증용): seeker smoke(고정 배터리, repo 복사 제외) + 결정적 fresh JSON.
#   discovery corpus와 바이트 단위로 겹치면 fail-closed로 거부한다.
_FINDER_TARGET_N = 100
_FINDER_JSON_SEED_TAG = "finder-v1"


def _select_discovery_inputs(by_cat: dict) -> list:
    """[DISCOVERY-ONLY] crash/hang 핀 고정 + queue 다양성 버킷 라운드로빈 (seed 42 고정).

    마이닝 분석(코너 선정 통계) 전용. kill 판정에 전달하면 오염이므로,
    kill 경로에서는 호출 자체가 차단된다 (_collect_validation_inputs 스텁 참조).
    """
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


def _collect_discovery_inputs(program_id: int) -> tuple:
    """[DISCOVERY-ONLY] AFL 산출물에서 발견용 입력 집합을 재현 가능하게 재구성한다.

    마이닝(코너 선정 통계)/도달 분석(discovery-reachability) 전용.
    kill 판정(validate/asan/seeker-kill 제외한 differential, hidden-gate H0)에
    이 값을 전달하는 것은 [HIDE-BAN] 위반이다. 검증용은 _collect_finder_inputs.
    returns (by_cat, test_inputs, n_pinned_avail, input_source).
    """
    by_cat: dict = {"crashes": [], "hangs": [], "queue": []}
    afl_out_dir = os.path.join(AFL_OUTPUT_BASE, str(program_id))
    try:
        from .data.trace_parser import _find_afl_dirs
    except Exception:
        _find_afl_dirs = None
    if _find_afl_dirs is not None:
        for subdir_name in ("crashes", "hangs", "queue"):
            try:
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
            except OSError:
                continue
    test_inputs = _select_discovery_inputs(by_cat)
    n_pinned_avail = len(by_cat.get("crashes", [])) + len(by_cat.get("hangs", []))
    input_source = "afl" if test_inputs else "synthetic"
    if not test_inputs:
        test_inputs = [b"\x00" * 8, b"\xff" * 8, b"test\n", b"0\n", b"-1\n"]
    return by_cat, test_inputs, n_pinned_avail, input_source


def _select_validation_inputs(by_cat: dict) -> list:  # noqa: D103
    """[HIDE-BAN] AFL-queue 기반 검증 선택기는 폐기됐다. _select_discovery_inputs(분석 전용)를 쓸 것."""
    raise RuntimeError("[HIDE-BAN] _select_validation_inputs는 AFL-queue 재사용 경로라 차단됐다. "
                       "kill 판정은 _collect_finder_inputs를, 마이닝 분석은 _select_discovery_inputs를 쓸 것.")


def _collect_validation_inputs(program_id: int) -> tuple:  # noqa: D103
    """[HIDE-BAN] AFL-queue 기반 검증 수집기는 폐기됐다. _collect_finder_inputs를 쓸 것."""
    raise RuntimeError("[HIDE-BAN] _collect_validation_inputs는 AFL-queue 재사용 경로라 차단됐다. "
                       "kill 판정은 _collect_finder_inputs(program_id)를, "
                       "마이닝/도달 분석은 _collect_discovery_inputs(program_id)를 쓸 것.")


def _generate_finder_json_seeds(program_id: int, n: int) -> list:
    """[US-HIDE] 결정적 fresh JSON 시드 n개 (재현 가능, discovery를 읽지 않는다).

    blind의 CSPRNG(_generate_blind_seeds)와 달리 seed가 고정돼 있어
    DB만으로 검증 입력을 재계산할 수 있다. 구조는 blind json 모드와 동등한
    유효 JSON 변형이다.
    """
    import random as _random
    import string as _string
    _rng = _random.Random(f"{_FINDER_JSON_SEED_TAG}-{int(program_id)}")
    _seeds: list = []
    for _ in range(max(int(n or 0), 0)):
        _kind = _rng.randrange(7)
        try:
            if _kind == 0:
                _seeds.append(b'{"a":1,"b":[1,2,3],"c":{"d":null}}')
            elif _kind == 1:
                _m = _rng.randrange(1, 8)
                _arr = ",".join(str(_rng.randrange(-10000, 10000)) for _ in range(_m))
                _seeds.append(("[" + _arr + "]").encode())
            elif _kind == 2:
                _keys = ["k%d" % _rng.randrange(10000) for _ in range(_rng.randrange(1, 5))]
                _obj = ",".join('"%s":%s' % (k, _rng.choice(
                    ["1", "-2.5", "true", "false", "null", '"x"'])) for k in _keys)
                _seeds.append(("{" + _obj + "}").encode())
            elif _kind == 3:
                _s = "".join(_rng.choice(_string.ascii_letters) for _ in range(_rng.randrange(1, 32)))
                _seeds.append(('"%s"' % _s).encode())
            elif _kind == 4:
                _seeds.append(str(_rng.randrange(-1000000, 1000000)).encode())
            elif _kind == 5:
                _depth = _rng.randrange(1, 4)
                _s = '{"a":1}'
                for _d in range(_depth):
                    _s = '{"n":' + _s + '}'
                _seeds.append(_s.encode())
            else:
                _seeds.append(b'{"cjson_bundle_smoke": [1, {"x": "y"}], "t": true}')
        except Exception:
            _seeds.append(b'{"a":1}')
    return _seeds


def _collect_finder_inputs(program_id: int, target_n: int = _FINDER_TARGET_N) -> tuple:
    """[US-HIDE] 찾는 쪽 검증 입력 집합 (kill 판정 정본).

    구성: seeker smoke(고정 배터리, repo 복사 제외 — discovery seeds와 겹치지 않음)
    + 결정적 fresh JSON. AFL queue/crashes/hangs는 일절 포함하지 않는다.
    returns (test_inputs, input_source, meta).
    input_source 예: 'finder:seeker-smoke+json(n=100)'.
    """
    _smoke: list = []
    _seeker_tag = "no-seeker"
    try:
        from .data import seeker as _seeker_mod
        _sdir = _seeker_mod.seeker_dir(AFL_OUTPUT_BASE, int(program_id))
        _manifest = _seeker_mod.read_manifest(AFL_OUTPUT_BASE, int(program_id))
        if _manifest:
            _seeker_tag = "seeker"
        if os.path.isdir(_sdir):
            for _fn in sorted(os.listdir(_sdir)):
                # repo_* 는 discovery seeds 복사물이므로 제외한다 (오염 방지).
                if not _fn.startswith("smoke_"):
                    continue
                _fp = os.path.join(_sdir, _fn)
                if os.path.isfile(_fp):
                    try:
                        with open(_fp, "rb") as _f:
                            _smoke.append(_f.read())
                    except OSError:
                        continue
    except Exception as _e:
        print(f"[Finder] seeker smoke load skipped: {_e}")
    _need = max(int(target_n or 0), 1) - len(_smoke)
    _fresh = _generate_finder_json_seeds(program_id, _need) if _need > 0 else []
    _inputs = list(_smoke) + list(_fresh)
    _src = (f"finder:seeker-smoke({len(_smoke)})+json({len(_fresh)})"
            f"[{_seeker_tag}]")
    _meta = {"n_smoke": len(_smoke), "n_json": len(_fresh),
             "n_total": len(_inputs), "seeker_tag": _seeker_tag,
             "target_n": int(target_n or 0)}
    return _inputs, _src, _meta


def _assert_no_discovery_overlap(program_id: int, inputs: list) -> dict:
    """[US-HIDE] fail-closed 오염 검사: 검증 입력이 discovery와 1바이트라도 겹치면 거부.

    kill 판정 직전에 실제 바이트로 검사하므로, 수집 함수를 바꿔치기해도
    우회는 loud failure가 된다.
    """
    _disc = _hash_discovery_corpus(int(program_id))
    _overlap = sum(1 for _b in (inputs or [])
                   if hashlib.sha256(_b).hexdigest() in _disc)
    if _overlap:
        raise Exception(
            f"[HIDE-BAN] finder inputs overlap discovery corpus "
            f"({_overlap}/{len(inputs or [])} inputs). "
            f"검증을 거부한다 (fail-closed). 수집 경로를 점검할 것.")
    return {"n_inputs": len(inputs or []), "overlap": 0}


def _finder_covered_funcs(program_id: int) -> dict:
    """[US-HIDE] finder-reachability용 seeker 커버 함수 집합 (Docker 없음).

    최신 output/seeker_cov_<pid>_*.json에서 covered = exec - uncovered로
    계산한다. 파일이 없으면 covered=∅ + missing 플래그 (도달 판정 불가).
    """
    import glob as _glob
    _pat = os.path.join(BASE_DIR, "output", f"seeker_cov_{int(program_id)}_*.json")
    _cands = sorted(_glob.glob(_pat), key=lambda p: os.path.getmtime(p))
    if not _cands:
        return {"funcs": [], "json_path": "", "missing": True}
    _path = _cands[-1]
    try:
        with open(_path, encoding="utf-8") as _f:
            _full = json.load(_f)
    except (OSError, ValueError) as _e:
        raise ValueError(f"seeker coverage JSON 읽기 실패 ({_path}): {_e}")
    _unf = (_full.get("uncovered_funcs") or []) if isinstance(_full, dict) else []
    _covered: list = []
    for _d in _unf:
        if not isinstance(_d, dict) or not _d.get("name"):
            continue
        try:
            _exec = int(_d.get("exec_lines", 0) or 0)
            _un = int(_d.get("uncovered", 0) or 0)
        except (TypeError, ValueError):
            continue
        if _exec > 0 and _un < _exec:
            _covered.append(_d["name"])
    return {"funcs": _covered, "json_path": _path, "missing": False}


def _load_seeker_kill_map(program_id: int) -> Optional[dict]:
    """[US-HIDE] seeker 직접 kill 실측 맵 읽기 (output/seeker_kill_<pid>_*.json).

    없으면 None (H0는 finder-rc 대리로 폴백하고 출처를 명시한다).
    """
    import glob as _glob
    _pat = os.path.join(BASE_DIR, "output", f"seeker_kill_{int(program_id)}_*.json")
    _cands = sorted(_glob.glob(_pat), key=lambda p: os.path.getmtime(p))
    if not _cands:
        return None
    try:
        with open(_cands[-1], encoding="utf-8") as _f:
            _full = json.load(_f)
    except (OSError, ValueError):
        return None
    _m: dict = {}
    for _e in (_full.get("per_mutant") or []):
        try:
            _m[int(_e.get("mutant_id"))] = bool(_e.get("killed"))
        except (TypeError, ValueError):
            continue
    _tag = os.path.basename(_cands[-1])
    return {"killed": _m, "json_path": _cands[-1], "tag": _tag,
            "n_inputs": _full.get("n_inputs")}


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
            # -k 2: ASan 런타임이 SIGTERM을 무시하고(symbolizer 좀비 + report 덤프 중
            # 블로킹 — mutant 241 orig_asan 2시간 hang 실측) 무한 대기하는 것을
            # 방지. TERM 후 2초 내 미종료 시 SIGKILL. 출력 포맷 불변.
            "  timeout -k 2 " + str(timeout_per_run) + " \"$ORIG\" < \"$f\" > /tmp/o.out 2> /tmp/o.err; r1=$?\n"
            "  timeout -k 2 " + str(timeout_per_run) + " \"$MUT\" < \"$f\" > /tmp/m.out 2> /tmp/m.err; r2=$?\n"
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
            timeout=len(test_inputs) * (timeout_per_run * 2 + 6) + 120)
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

        # [US-HIDE] Windows 호스트에서 /app/... DB 경로는 존재 체크 전에 정규화한다.
        orig_binary = _resolve_host_path(program.get("binary_path", ""))
        mut_binary = _resolve_host_path(mutant.get("mutant_binary_path", ""))
        
        killed_count, outdiv_count, total_runs = 0, 0, 0
        output_div_rate = 0.0

        # [US-HIDE][HIDE-BAN] kill 판정은 찾는 쪽 입력만 사용한다.
        # AFL queue/crashes/hangs(discovery)는 답안지이므로 여기서 로드 자체가 금지다.
        # _collect_discovery_inputs를 이 함수에서 호출하는 것은 위반이며,
        # 아래 fail-closed 검사가 바이트 단위로 재확인한다.
        test_inputs, input_source, _finder_meta = _collect_finder_inputs(
            mutant["program_id"], _FINDER_TARGET_N)
        _assert_no_discovery_overlap(mutant["program_id"], test_inputs)
        validated = True
        validation_note = ""
        n_pinned = 0
        n_queue = len(test_inputs)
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
            # [HIDE-BAN] 0런 측정은 DB를 덮어쓰지 않는다 (false-H0/false-H2 방지).
            # 과거 측정값이 있으면 보존하고, 없으면 NULL 그대로(H1) 둔다.
            # bulk 집계에서는 failed로 잡힌다.
            _msg = ("No validation runs executed (binaries missing or batch failed). "
                    "기존 측정값을 보존하고 failed로 기록한다; 0.0 fallback 쓰기 금지.")
            print(f"[Validation Docker] mutant_id={mutant_id} NO RUNS; preserving existing row.")
            TASK_STATUS[task_id] = {"status": "failed", "error": _msg}
            return
        else:
            validated = True
            if total_runs >= 100:
                validation_note = (f"Finder inputs: N={total_runs} ({input_source}). "
                                   f"95% gate applicable (AFL-queue 미사용).")
            else:
                validation_note = (f"Finder inputs but small N={total_runs} ({input_source}). "
                                   f"95% gate NOT valid (need N>=100).")

        # ── LLM 평가 (생존율 ≥ 95% 시) ───────────────────────────────
        # [수정] 자동 정성 평가는 수행하지 않고 수동 정성 평가만 지원
        llm_score = None
        llm_rationale = None

        db.update_mutant_validation(mutant_id, survival_rate, llm_score, llm_rationale, total_runs,
                                        output_div_rate=output_div_rate,
                                        validation_input_source=input_source)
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
                "input_hashes": [hashlib.md5(_b).hexdigest() for _b in test_inputs],
                "n_pinned": n_pinned,
                "n_queue": n_queue,
                "killed": killed_count,
                "input_source": input_source,
                "validated": validated,
                "gate_95_valid": bool(validated and str(input_source).startswith("finder") and total_runs >= 100),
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


class MutationsValidateAllRequest(BaseModel):
    program_id: int
    mutant_ids: Optional[list[int]] = None  # None이면 프로그램 전체 대상
    sample_k: Optional[int] = None  # 지정 시 seed 고정 무작위 표본만 검증 (선택편향 명시용)
    sample_seed: Optional[int] = 42
    only_unvalidated: bool = True  # True면 survival_rate IS NULL인 것만 (기본값)


def _validate_all_task(task_id: str, program_id: int,
                       mutant_ids: Optional[list],
                       sample_k: Optional[int],
                       sample_seed: Optional[int],
                       only_unvalidated: bool) -> None:
    """[US-RCT] 프로그램 단위 벌크 검증: 기존 _validation_task를 mutant별로 순차 재사용.

    검증 N 확대용. 샘플링은 random.Random(seed) 고정으로 재현 가능하며,
    seed와 표본 크기를 결과에 기록한다. 개별 실패는 건너뛰고 집계한다.
    """
    import random as _random
    try:
        if mutant_ids:
            ids = [int(m) for m in mutant_ids]
        else:
            with get_db_connection() as conn:
                rows = conn.execute(
                    "SELECT id, survival_rate FROM MutantRecord WHERE program_id=? ORDER BY id",
                    (program_id,)).fetchall()
                ids = [r["id"] for r in rows
                       if (not only_unvalidated) or r["survival_rate"] is None]
        if sample_k is not None and sample_k < len(ids):
            rng = _random.Random(sample_seed if sample_seed is not None else 42)
            ids = sorted(rng.sample(ids, sample_k))
        total = len(ids)
        done_ok, done_fail, surv_sum, surv_n, gate_n = 0, 0, 0.0, 0, 0
        TASK_STATUS[task_id] = {"status": "processing",
                               "progress": {"done": 0, "total": total}}
        for i, mid in enumerate(ids, 1):
            sub = f"{task_id}:{mid}"
            try:
                _validation_task(sub, mid)
                res = (TASK_STATUS.get(sub) or {}).get("result") or {}
                if res.get("total_runs", 0) > 0:
                    surv_sum += float(res.get("survival_rate", 0.0))
                    surv_n += 1
                    if res.get("gate_95_valid"):
                        gate_n += 1
                    done_ok += 1
                else:
                    # completed지만 실행 0건(바이너리 누락/배치 실패) → 미측정으로 집계
                    done_fail += 1
            except Exception as e:
                traceback.print_exc()
                TASK_STATUS[sub] = {"status": "failed", "error": str(e)}
                done_fail += 1
            TASK_STATUS[task_id] = {"status": "processing",
                                   "progress": {"done": i, "total": total,
                                                "ok": done_ok, "failed": done_fail}}
        TASK_STATUS[task_id] = {
            "status": "completed",
            "result": {
                "program_id": program_id,
                "n_total": total,
                "n_ok": done_ok,
                "n_failed": done_fail,
                "mean_survival_rate": (surv_sum / surv_n) if surv_n else None,
                "n_survival_measured": surv_n,
                "n_gate_95_valid": gate_n,
                "sample_k": sample_k,
                "sample_seed": sample_seed,
                "only_unvalidated": only_unvalidated,
                "detail": (f"Bulk validated {done_ok}/{total} mutants "
                           f"(failed {done_fail})."),
            },
        }
    except Exception as e:
        traceback.print_exc()
        TASK_STATUS[task_id] = {"status": "failed", "error": str(e)}


@app.post("/api/v1/mutations/validate-all")
async def validate_all_mutants(req: MutationsValidateAllRequest,
                               background_tasks: BackgroundTasks):
    """[US-RCT] 프로그램 단위 벌크 검증 접수. 개별 검증과 동일 판정식을 재사용한다."""
    with get_db_connection() as conn:
        prog = conn.execute("SELECT id FROM TargetProgram WHERE id=?",
                            (req.program_id,)).fetchone()
    if not prog:
        raise HTTPException(status_code=404, detail="program not found")
    task_id = _new_task_id(f"validateall_{req.program_id}")
    TASK_STATUS[task_id] = {"status": "processing",
                            "progress": {"done": 0, "total": 0}}
    background_tasks.add_task(_validate_all_task, task_id, req.program_id,
                              req.mutant_ids, req.sample_k, req.sample_seed,
                              req.only_unvalidated)
    return {"status": "accepted", "task_id": task_id}


class AsanAllRequest(BaseModel):
    program_id: int
    mutant_ids: Optional[list[int]] = None  # None이면 프로그램 전체 대상
    only_unvalidated_asan: bool = True  # True면 asan_diverged IS NULL인 것만


def _asan_all_task(task_id: str, program_id: int,
                   mutant_ids: Optional[list],
                   only_unvalidated_asan: bool) -> None:
    """[US-ANL] 프로그램 단위 벌크 ASan differential (oracle 강화용).

    finder 입력(_collect_finder_inputs, 결정적 fresh JSON + seeker smoke)을
    orig-asan vs mutant-asan에 통과시켜 stderr kind + rc 분기를 관측한다. 퍼징 없음.
    AFL-queue(discovery)를 이 함수에 전달하는 것은 [HIDE-BAN] 위반이며,
    아래 fail-closed 검사가 바이트 단위로 재확인한다.
    mutant당 1회 orig-asan 빌드(공유) + 1회 mutant-asan 빌드 + 배치 1회.
    결과는 MutantRecord.asan_diverged/asan_finding(+asan_input_source)에만 기록한다
    (blind_*/survival_* 등 기존 측정값 불변).
    """
    try:
        with get_db_connection() as conn:
            if mutant_ids:
                ids = [int(m) for m in mutant_ids]
            else:
                q = "SELECT id FROM MutantRecord WHERE program_id=? "
                if only_unvalidated_asan:
                    q += "AND asan_diverged IS NULL "
                q += "ORDER BY id"
                ids = [r["id"] for r in conn.execute(q, (program_id,)).fetchall()]
        test_inputs, input_source, _finder_meta = _collect_finder_inputs(
            program_id, min(_FINDER_TARGET_N, _ASAN_MAX_INPUTS))
        _assert_no_discovery_overlap(program_id, test_inputs)
        asan_inputs = list(test_inputs[:_ASAN_MAX_INPUTS])
        # 원본 ASan 바이너리 1회 빌드 (공유)
        with get_db_connection() as conn:
            prog = conn.execute("SELECT * FROM TargetProgram WHERE id=?",
                                (program_id,)).fetchone()
        if not prog:
            raise ValueError(f"program {program_id} not found")
        prog = dict(prog)
        prog_dir = os.path.join(TEMP_TARGETS_DIR, str(program_id))
        os.makedirs(prog_dir, exist_ok=True)
        orig_src = None
        for cand in (prog.get("source_file_path"), prog.get("file_path")):
            if cand and os.path.isfile(cand):
                orig_src = cand
                break
        if orig_src is None:
            code = prog.get("original_code") or ""
            if not code.strip():
                raise ValueError("original source unavailable for ASan build")
            orig_src = os.path.join(prog_dir, "orig_for_asan_bulk.cpp")
            with open(orig_src, "w", encoding="utf-8") as f:
                f.write(code)
        orig_asan_bin = os.path.join(os.path.dirname(os.path.abspath(orig_src)),
                                     "orig_asan_bulk")
        if not os.path.exists(orig_asan_bin):
            asan_err = _compile_asan(orig_src, orig_asan_bin)
            if asan_err or not os.path.exists(orig_asan_bin):
                raise Exception(f"original ASan build failed: {(asan_err or '')[:300]}")
        total = len(ids)
        done_ok, done_fail = 0, 0
        per_mutant: list = []
        TASK_STATUS[task_id] = {"status": "processing",
                                "progress": {"done": 0, "total": total}}
        for i, mid in enumerate(ids, 1):
            try:
                with get_db_connection() as conn:
                    mrow = conn.execute("SELECT * FROM MutantRecord WHERE id=?",
                                        (mid,)).fetchone()
                if not mrow:
                    raise ValueError(f"mutant {mid} not found")
                mrow = dict(mrow)
                mut_src = os.path.join(prog_dir, f"asan_bulk_mut_{mid}.cpp")
                with open(mut_src, "w", encoding="utf-8") as f:
                    f.write(mrow.get("mutated_code", ""))
                mut_asan_bin = os.path.join(prog_dir, f"asan_bulk_mut_{mid}")
                asan_err = _compile_asan(mut_src, mut_asan_bin)
                if asan_err or not os.path.exists(mut_asan_bin):
                    raise Exception(f"mutant ASan build failed: {(asan_err or '')[:200]}")
                asan_rows, asan_batch_err = _run_asan_batch(
                    orig_asan_bin, mut_asan_bin, asan_inputs)
                if asan_batch_err and not asan_rows:
                    raise Exception(f"ASan batch failed: {asan_batch_err}")
                mut_kinds: dict = {}
                asan_diverged = 0
                for (r1, r2, ok_, mk) in asan_rows:
                    if r1 != r2 or ok_ != mk:
                        asan_diverged += 1
                        if mk != "none":
                            mut_kinds[mk] = mut_kinds.get(mk, 0) + 1
                finding = (max(mut_kinds, key=lambda k: mut_kinds[k])
                           if asan_diverged and mut_kinds
                           else ("rc-divergence" if asan_diverged else "none"))
                with get_db_connection() as conn:
                    try:
                        conn.execute("ALTER TABLE MutantRecord ADD COLUMN asan_input_source TEXT")
                    except Exception:
                        pass
                    conn.execute("UPDATE MutantRecord SET asan_diverged=?, asan_finding=?, asan_input_source=? WHERE id=?",
                                 (asan_diverged, finding, input_source, mid))
                    conn.commit()
                per_mutant.append({"mutant_id": mid, "asan_total": len(asan_rows),
                                   "asan_diverged": asan_diverged,
                                   "asan_finding": finding, "status": "measured"})
                done_ok += 1
            except Exception as e:
                traceback.print_exc()
                per_mutant.append({"mutant_id": mid, "status": "skipped",
                                   "reason": str(e)[:300]})
                done_fail += 1
            finally:
                for p in (os.path.join(prog_dir, f"asan_bulk_mut_{mid}.cpp"),
                          os.path.join(prog_dir, f"asan_bulk_mut_{mid}")):
                    try:
                        if os.path.exists(p):
                            os.remove(p)
                    except Exception:
                        pass
            TASK_STATUS[task_id] = {"status": "processing",
                                    "progress": {"done": i, "total": total,
                                                 "ok": done_ok, "failed": done_fail}}
        TASK_STATUS[task_id] = {
            "status": "completed",
            "result": {"program_id": program_id, "n_total": total,
                       "n_ok": done_ok, "n_failed": done_fail,
                       "n_inputs": len(asan_inputs),
                       "input_source": input_source,
                       "per_mutant": per_mutant,
                       "detail": ("ASan differential on finder inputs "
                                  f"({done_ok}/{total} measured, {input_source}). "
                                  f"AFL-queue 미사용.")},
        }
    except Exception as e:
        traceback.print_exc()
        TASK_STATUS[task_id] = {"status": "failed", "error": str(e)}


@app.post("/api/v1/mutations/asan-all")
async def asan_all_mutants(req: AsanAllRequest,
                           background_tasks: BackgroundTasks):
    """[US-ANL] 프로그램 단위 벌크 ASan differential 접수 (oracle 강화용, 퍼징 없음)."""
    with get_db_connection() as conn:
        prog = conn.execute("SELECT id FROM TargetProgram WHERE id=?",
                            (req.program_id,)).fetchone()
    if not prog:
        raise HTTPException(status_code=404, detail="program not found")
    task_id = _new_task_id(f"asanall_{req.program_id}")
    TASK_STATUS[task_id] = {"status": "processing",
                            "progress": {"done": 0, "total": 0}}
    background_tasks.add_task(_asan_all_task, task_id, req.program_id,
                              req.mutant_ids, req.only_unvalidated_asan)
    return {"status": "accepted", "task_id": task_id}


def _compute_reachability(program_id: int) -> dict:
    """[US-RCT/B] 도달 여부 분리 집계 — 추가 Docker 실행 없음 (DISCOVERY-reachability).

    방법: 발견용 입력 집합(= _collect_discovery_inputs와 동일 규칙으로
    재구성한 AFL corpus 선택)을 md5로 DynamicTrace.input_hash와 조인해
    각 입력의 실행경로 함수 집합을 구하고, 뮤턴트 주입 함수가 그 합집합에
    포함되는지로 판정한다. 마이닝 분석(어디까지 도달했나) 전용이다.

    [HIDE-BAN] 이 값은 kill 판정에 쓸 수 없다. 검증 입력이 finder로 바뀐 뒤로
    discovery-reachability와 finder-kill은 서로 다른 분포를 본다. 은닉 판정은
    hidden-gate의 reached_finder(seeker 커버리지 기준)를 볼 것.

    - reached & survived → 진짜 은닉 (이 비율로 군을 비교해야 함)
    - unreached → 생존 당연 (코너군은 여기 몰려야 함)
    - unknown → 검증 입력이 synthetic(DB 미등록)이거나 주입 함수 불명
    DB 스키마 변경 없음(읽기 전용). 검증 입력 산출물이 바뀌면 결과가
    바뀌므로 input_source/n_inputs를 함께 반환한다.
    """
    _by_cat, _inputs, _n_pinned_avail, _src = _collect_discovery_inputs(program_id)
    val_hashes = [hashlib.md5(b).hexdigest() for b in _inputs]
    with get_db_connection() as conn:
        trows = conn.execute(
            "SELECT input_hash, execution_path FROM DynamicTrace "
            "WHERE program_id=? AND execution_path IS NOT NULL",
            (program_id,)).fetchall()
        hash_funcs: dict = {}
        for _tr in trows:
            try:
                _fns = set(_derive_target_func_list(_tr["execution_path"], ""))
            except Exception:
                _fns = set()
            if _fns:
                hash_funcs[_tr["input_hash"]] = _fns
        mrows = conn.execute(
            """SELECT m.id, m.injected_pattern_id, m.survival_rate, m.total_execs,
                      m.is_control,
                      COALESCE(m.sampling_frame,
                               CASE WHEN m.is_control=1 THEN 'random-unknown'
                                    ELSE 'corner' END) AS frame,
                      m.injected_func, c.code_location,
                      (SELECT d2.execution_path FROM CornerCaseNode c2
                        JOIN DynamicTrace d2 ON c2.trace_id = d2.id
                       WHERE c2.id = m.node_id) AS node_path
               FROM MutantRecord m
               LEFT JOIN CornerCaseNode c ON m.node_id = c.id
               WHERE m.program_id=? AND m.survival_rate IS NOT NULL
               ORDER BY m.id""",
            (program_id,)).fetchall()
    val_known = sum(1 for h in val_hashes if h in hash_funcs)
    val_union: set = set()
    for h in val_hashes:
        _fns = hash_funcs.get(h)
        if _fns:
            val_union |= set(_fns)
    per_mutant: list = []
    buckets = {"reached_killed": 0, "reached_survived": 0,
               "unreached": 0, "unknown": 0}
    by_frame: dict = {}
    for _m in mrows:
        _mid = _m["id"]
        _inj = (_m["injected_func"] or "").strip()
        if _inj:
            _mfuncs = [f.strip() for f in _inj.split(",") if f.strip()]
            _fsrc = "injected_func(exact)"
        else:
            try:
                _mfuncs = _derive_target_func_list(
                    _m["node_path"] or "", _m["code_location"] or "")
            except Exception:
                _mfuncs = []
            _fsrc = "node_path(approx: injected_func 미기록 구버전)"
        _frame = _m["frame"] or "corner"
        _fb = by_frame.setdefault(_frame, {"reached_killed": 0,
                                           "reached_survived": 0,
                                           "unreached": 0, "unknown": 0})
        _surv = _m["survival_rate"]
        _killed = bool((100.0 - (float(_surv) if _surv is not None else 100.0)) > 0)
        if not _mfuncs or _src == "synthetic":
            _reached: Optional[bool] = None
            _hits = 0
        else:
            _hits = sum(1 for _fn in _mfuncs if _fn in val_union)
            _reached = _hits > 0
        if _reached is None:
            buckets["unknown"] += 1
            _fb["unknown"] += 1
            _bucket = "unknown"
        elif _reached:
            if _killed:
                buckets["reached_killed"] += 1
                _fb["reached_killed"] += 1
                _bucket = "reached_killed"
            else:
                buckets["reached_survived"] += 1
                _fb["reached_survived"] += 1
                _bucket = "reached_survived"
        else:
            buckets["unreached"] += 1
            _fb["unreached"] += 1
            _bucket = "unreached"
        per_mutant.append({"mutant_id": _mid,
                           "pattern_id": _m["injected_pattern_id"],
                           "frame": _frame,
                           "mutant_funcs": _mfuncs,
                           "func_source": _fsrc,
                           "reached": _reached,
                           "bucket": _bucket,
                           "survival_rate": _surv,
                           "killed": _killed})
    return {"program_id": program_id,
            "validation": {"input_source": _src, "n_inputs": len(val_hashes),
                           "n_known_inputs": val_known,
                           "n_union_funcs": len(val_union)},
            "n_validated": len(mrows),
            "buckets": buckets, "by_frame": by_frame,
            "per_mutant": per_mutant,
            "note": ("reached&survived=진짜 은닉(군 비교 지표), "
                     "unreached=도달 불가로 생존 당연, "
                     "unknown=synthetic 입력 또는 주입함수 불명. "
                     "injected_func 미기록 구버전 corner는 노드 경로 전체와 겹치면 "
                     "reached로 본다(관대한 근사, func_source에 표기). "
                     "신규 주입분은 injected_func exact 판정.")}


@app.get("/api/v1/mutations/reachability")
async def get_reachability(program_id: int):
    """[US-RCT/B] 도달 여부 분리 집계 (읽기 전용, Docker 실행 없음)."""
    with get_db_connection() as conn:
        prog = conn.execute("SELECT id FROM TargetProgram WHERE id=?",
                            (program_id,)).fetchone()
    if not prog:
        raise HTTPException(status_code=404, detail="program not found")
    try:
        return _compute_reachability(int(program_id))
    except HTTPException:
        raise
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))


def _compute_hidden_gate(program_id: int) -> dict:
    """[US-HIDE] 3. blind+ASan gate 판정 (읽기 전용, Docker 실행 없음).

    AGENTS.md §10 H-게이트를 DB 측정값으로 재현한다:
    - H0: 찾는 쪽 kill → 은닉 실패. seeker 직접 kill 실측 파일이 있으면
      그것을 정본으로 쓰고, 없으면 finder-rc kill로 폴백한다 (출처 표기).
      AFL-queue 기반 rc는 [HIDE-BAN] 이후 생성될 수 없으며, 레거시 행은
      validation_input_source=NULL → 'legacy-unknown'으로 표기한다.
    - H1: 어디서도 무발현 → vacuous/미검증, hidden 아님
    - H2(hidden): 찾는 쪽 0kill 이면서 blind-rc kill 또는 ASan kill 또는
      blind rediscovery(found) → 진짜 은닉
    - H3: 강한 눈으로도 무발현 → 미달성, 주장 금지

    blind/asan 미측정(NULL)은 해당 채널 무발현으로 보수 집계한다 (낙관 hidden 방지).
    reached_finder는 seeker 커버리지(exec-uncovered) 기준 도달 여부다.
    """
    _reach = _compute_reachability(int(program_id))
    _by_id = {m.get("mutant_id"): m for m in (_reach.get("per_mutant") or [])}
    try:
        _finder_cov = _finder_covered_funcs(int(program_id))
        _finder_set = set(_finder_cov.get("funcs", []))
        _finder_missing = bool(_finder_cov.get("missing"))
    except Exception:
        _finder_set = set()
        _finder_missing = True
    _seeker_map = _load_seeker_kill_map(int(program_id))
    _seeker_killed = (_seeker_map or {}).get("killed", {}) if _seeker_map else {}
    _h0_src = (_seeker_map or {}).get("tag", "") if _seeker_map else ""
    with get_db_connection() as conn:
        _rows = conn.execute(
            """SELECT id, injected_pattern_id, survival_rate, total_execs,
                      blind_survival, blind_diverged, blind_found,
                      asan_diverged, asan_finding, is_control,
                      COALESCE(sampling_frame,
                               CASE WHEN is_control=1 THEN 'random-unknown'
                                    ELSE 'corner' END) AS frame,
                      injected_func,
                      validation_input_source,
                      asan_input_source
               FROM MutantRecord WHERE program_id=? ORDER BY id""",
            (program_id,)).fetchall()
    _per: list = []
    _buckets = {"H0_seeker_killed": 0, "H1_vacuous": 0,
                "H2_hidden": 0, "H3_unreached_strong": 0}
    _by_frame: dict = {}
    _n_legacy = 0
    for _r in _rows:
        _mid = _r["id"]
        _surv = _r["survival_rate"]
        # [US-HIDE] total_execs==0인 honest-fallback 0.0은 미측정으로 처리한다
        # (Windows /app/... 미정규화 시절의 false-H0 방지).
        _rc_runs = int(_r["total_execs"] or 0)
        _rc_measured = bool(_surv is not None and _rc_runs > 0)
        _rc_source = (_r["validation_input_source"]
                      or ("legacy-unknown" if _rc_measured else "unmeasured"))
        if _rc_measured and not str(_rc_source).startswith("finder"):
            _n_legacy += 1
        _rc_kill = bool(_rc_measured and float(_surv) < 100.0)
        if _mid in _seeker_killed:
            _h0_kill = bool(_seeker_killed[_mid])
            _h0_how = f"seeker-kill:{_h0_src}"
        else:
            _h0_kill = _rc_kill
            _h0_how = f"finder-rc:{_rc_source}" if _rc_measured else "unmeasured"
        _blind_kill = bool((_r["blind_survival"] is not None
                            and float(_r["blind_survival"]) < 100.0)
                           or ((_r["blind_diverged"] or 0) > 0))
        _asan_kill = bool((_r["asan_diverged"] or 0) > 0)
        _found = bool((_r["blind_found"] or 0) == 1)
        _strong_kill = bool(_blind_kill or _asan_kill or _found)
        if _h0_kill:
            _gate = "H0_seeker_killed"
        elif _strong_kill:
            _gate = "H2_hidden"
        elif not _rc_measured:
            _gate = "H1_vacuous"
        else:
            # rc 측정됐고 생존, 강한 눈도 무발현
            _blind_measured = bool(_r["blind_survival"] is not None
                                   or _r["asan_diverged"] is not None)
            _gate = "H3_unreached_strong" if _blind_measured else "H1_vacuous"
        _buckets[_gate] += 1
        _frame = _r["frame"] or "corner"
        _fb = _by_frame.setdefault(
            _frame, {"H0_seeker_killed": 0, "H1_vacuous": 0,
                     "H2_hidden": 0, "H3_unreached_strong": 0})
        _fb[_gate] += 1
        _rm = _by_id.get(_mid, {})
        _inj = (_r["injected_func"] or "").strip()
        _mfuncs = [f.strip() for f in _inj.split(",") if f.strip()] if _inj else []
        _reached_finder = (None if _finder_missing or not _mfuncs
                           else any(_fn in _finder_set for _fn in _mfuncs))
        _per.append({"mutant_id": _mid,
                     "pattern_id": _r["injected_pattern_id"],
                     "frame": _frame,
                     "injected_func": _r["injected_func"],
                     "reached": _rm.get("reached"),
                     "reach_bucket": _rm.get("bucket"),
                     "reached_finder": _reached_finder,
                     "survival_rate": _surv,
                     "total_execs": _r["total_execs"],
                     "rc_source": _rc_source,
                     "rc_killed": _rc_kill,
                     "h0_killed": _h0_kill,
                     "h0_source": _h0_how,
                     "blind_survival": _r["blind_survival"],
                     "blind_diverged": _r["blind_diverged"],
                     "blind_found": _r["blind_found"],
                     "asan_diverged": _r["asan_diverged"],
                     "asan_finding": _r["asan_finding"],
                     "asan_source": (_r["asan_input_source"] or
                                     ("legacy-unknown"
                                      if _r["asan_diverged"] is not None else "unmeasured")),
                     "strong_kill": _strong_kill,
                     "gate": _gate})
    _n_h2 = _buckets["H2_hidden"]
    _n_total = len(_rows)
    return {"program_id": program_id,
            "n_total": _n_total,
            "n_legacy_afl": _n_legacy,
            "buckets": _buckets,
            "by_frame": _by_frame,
            "H2_rate": (_n_h2 / _n_total) if _n_total else None,
            "per_mutant": _per,
            "finder_coverage_missing": _finder_missing,
            "seeker_kill_present": bool(_seeker_map),
            "note": ("H0=seeker 직접 kill 실측이 있으면 정본, 없으면 finder-rc 폴백(출처 표기). "
                     "AFL-queue 기반 kill은 [HIDE-BAN] 이후 생성 불가; 레거시는 legacy-unknown. "
                     "H2=찾는쪽생존+강한눈(blind-rc/ASan/rediscovery)발현만 hidden. "
                     "H1=미측정/vacuous, H3=강한눈도 무발현(주장 금지). "
                     "blind/asan NULL은 무발현으로 보수 집계. "
                     "reached=discovery 기준(분석용), reached_finder=seeker 커버리지 기준(은닉용).")}


@app.get("/api/v1/mutations/hidden-gate")
async def get_hidden_gate(program_id: int):
    """[US-HIDE] blind+ASan gate 판정 조회 (읽기 전용, Docker 실행 없음)."""
    with get_db_connection() as conn:
        prog = conn.execute("SELECT id FROM TargetProgram WHERE id=?",
                            (program_id,)).fetchone()
    if not prog:
        raise HTTPException(status_code=404, detail="program not found")
    try:
        return _compute_hidden_gate(int(program_id))
    except HTTPException:
        raise
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))


def _fisher_exact_2x2(a: int, b: int, c: int, d: int) -> dict:
    """[US-HIDE] 2x2 Fisher 정확검정 (two-sided, scipy 없이 math.comb로 구현).

    [[a, b],
     [c, d]] — a=H2_A, b=nonH2_A, c=H2_B, d=nonH2_B.
    주변합 고정 하에서 관측표보다 확률이 낮거나 같은 모든 표의 확률합을
    two-sided p로 반환한다. N이 크면(>200) 정규근사 경고를 첨부한다.
    """
    import math as _math
    try:
        _n = int(a + b + c + d)
        if _n <= 0:
            return {"p_two_sided": None, "odds_ratio": None, "note": "empty table"}
        _r1, _r2, _c1 = int(a + b), int(c + d), int(a + c)
        def _prob(_x: int) -> float:
            _y = _c1 - _x
            if _x < 0 or _y < 0 or (_r1 - _x) < 0 or (_r2 - _y) < 0:
                return 0.0
            try:
                return ((_math.comb(_r1, _x) * _math.comb(_r2, _y))
                        / _math.comb(_n, _c1))
            except ValueError:
                return 0.0
        _p_obs = _prob(int(a))
        _lo = max(0, _c1 - _r2)
        _hi = min(_r1, _c1)
        _p = sum(_prob(_x) for _x in range(_lo, _hi + 1) if _prob(_x) <= _p_obs + 1e-12)
        try:
            _or = (float(a) * float(d) / (float(b) * float(c)))
            if b == 0 or c == 0:
                _or = float("inf") if (a > 0 and d > 0) else 0.0
        except ZeroDivisionError:
            _or = None
        return {"p_two_sided": max(0.0, min(1.0, float(_p))),
                "odds_ratio": _or,
                "note": ("exact enumeration" if _n <= 200 else
                         "N>200: exact값이나 검정력 부족 주의")}
    except Exception as _e:
        return {"p_two_sided": None, "odds_ratio": None, "note": f"fisher failed: {_e}"}


def _compute_rct_compare(program_id: int, frame_a: str = "corner",
                         frame_b: str = "uncovered-function",
                         min_total_execs: int = 100,
                         balanced: bool = False,
                         balance_seed: int = 42,
                         require_finder_source: bool = False) -> dict:
    """[US-HIDE] pid-통제 RCT 비교 (읽기 전용, Docker 실행 없음).

    - hidden-gate per_mutant를 frame_a vs frame_b로 나누고, 양쪽에 모두
      존재하는 pattern_id(겹치는 pid)에만 한정한다 (패턴 교란 통제).
    - H1_vacuous(미측정)는 제외하고 H0+H2+H3(측정완료)만 비교한다.
      min_total_execs(N>=100) gate-valid 필터를 기본 적용한다.
    - 2x2 [[H2_A, nonH2_A],[H2_B, nonH2_B]] Fisher two-sided로 증명 판정.
    - balanced=True면 pid별 셀당 동일 N으로 사후 subsample한다
      (셀당 min_n으로 고정 seed 다운샘플, min_n==0인 pid는 제외).
      전향적 균형주입의 대용이 아니라 N-불균형 제거용이다.
    - require_finder_source=True면 rc 출처가 finder:*인 행만 포함한다
      (레거시 AFL-queue 측정 제외, 증명용 엄격 필터).
    """
    import random as _random
    _g = _compute_hidden_gate(int(program_id))
    _per = _g.get("per_mutant") or []
    _fa = (frame_a or "corner").strip() or "corner"
    _fb = (frame_b or "uncovered-function").strip() or "uncovered-function"
    _pa = {m.get("pattern_id") for m in _per if m.get("frame") == _fa}
    _pb = {m.get("pattern_id") for m in _per if m.get("frame") == _fb}
    _overlap = sorted(p for p in (_pa & _pb) if p is not None)
    _filt: list = []
    _n_excluded_legacy = 0
    for m in _per:
        if m.get("frame") not in (_fa, _fb):
            continue
        if m.get("pattern_id") not in _overlap:
            continue
        if m.get("gate") == "H1_vacuous":
            continue
        try:
            if int(m.get("total_execs") or 0) < int(min_total_execs or 0):
                continue
        except (TypeError, ValueError):
            continue
        if require_finder_source and not str(m.get("rc_source") or "").startswith("finder"):
            _n_excluded_legacy += 1
            continue
        _filt.append(m)
    _balanced_pids: list = []
    _balanced_n: dict = {}
    if balanced:
        _rng = _random.Random(int(balance_seed or 42))
        _bal: list = []
        for _pid in _overlap:
            _sa = sorted([m for m in _filt if m.get("frame") == _fa
                          and m.get("pattern_id") == _pid],
                         key=lambda x: x.get("mutant_id"))
            _sb = sorted([m for m in _filt if m.get("frame") == _fb
                          and m.get("pattern_id") == _pid],
                         key=lambda x: x.get("mutant_id"))
            _n = min(len(_sa), len(_sb))
            if _n <= 0:
                continue
            _balanced_pids.append(_pid)
            _balanced_n[str(_pid)] = _n
            # 고정 seed 셔플 후 앞에서 _n개 (결정적, mutant_id 정렬 후 셔플)
            _sa_s = list(_sa)
            _sb_s = list(_sb)
            _rng.shuffle(_sa_s)
            _rng.shuffle(_sb_s)
            _bal.extend(_sa_s[:_n])
            _bal.extend(_sb_s[:_n])
        _filt = _bal
        _overlap = _balanced_pids
    def _rate(_fr: str) -> dict:
        _s = [m for m in _filt if m.get("frame") == _fr]
        _h2 = sum(1 for m in _s if m.get("gate") == "H2_hidden")
        return {"n": len(_s), "h2": _h2,
                "rate": (_h2 / len(_s)) if _s else None}
    _ra, _rb = _rate(_fa), _rate(_fb)
    _a_h2, _a_n = _ra["h2"], _ra["n"]
    _b_h2, _b_n = _rb["h2"], _rb["n"]
    _tab = [[_a_h2, _a_n - _a_h2], [_b_h2, _b_n - _b_h2]]
    _f = _fisher_exact_2x2(_a_h2, _a_n - _a_h2, _b_h2, _b_n - _b_h2)
    _per_pid: dict = {}
    for _pid in _overlap:
        _sa = [m for m in _filt if m.get("frame") == _fa and m.get("pattern_id") == _pid]
        _sb = [m for m in _filt if m.get("frame") == _fb and m.get("pattern_id") == _pid]
        _per_pid[str(_pid)] = {
            _fa: {"n": len(_sa), "h2": sum(1 for m in _sa if m.get("gate") == "H2_hidden")},
            _fb: {"n": len(_sb), "h2": sum(1 for m in _sb if m.get("gate") == "H2_hidden")}}
    _underpowered = bool((_a_n + _b_n) < 20 or min(_a_n, _b_n) < 5)
    return {"program_id": program_id, "frame_a": _fa, "frame_b": _fb,
            "min_total_execs": min_total_execs,
            "overlap_pids": _overlap, "n_overlap_pids": len(_overlap),
            "n_compared": len(_filt),
            "n_excluded_legacy": _n_excluded_legacy,
            "require_finder_source": bool(require_finder_source),
            "frame_a_stats": _ra, "frame_b_stats": _rb,
            "table_2x2_H2_vs_nonH2": _tab,
            "fisher": _f,
            "per_pid": _per_pid,
            "underpowered": _underpowered,
            "balanced": bool(balanced),
            "balance_seed": int(balance_seed or 42) if balanced else None,
            "balanced_per_pid_n": _balanced_n if balanced else {},
            "conclusion": ("증명 불가(검정력 부족 또는 p>=0.05): N을 늘리고 pid-balance를 맞출 것"
                           if (_underpowered or (_f.get("p_two_sided") is None)
                               or float(_f.get("p_two_sided") or 1.0) >= 0.05)
                           else "H2율 차이 유의(p<0.05): frame 효과가 pid 통제 하에 유지됨"),
            "note": ("겹치는 pid + H1제외 + N>=gate 필터의 엄격 비교. "
                     "underpowered면 결론 금지. "
                     + ("balanced=True면 pid별 셀당 min_n 사후 subsample(전향 균형주입 대용 아님). " if balanced else "")
                     + ("require_finder_source=True면 finder:* 출처만 포함(레거시 AFL 제외, 증명용). " if require_finder_source else "")
                     + "is_control/ narrow-gate 처리 차이는 frame 정의에 포함되므로, "
                     "동일 pid 내에서도 주입기전 차이는 잔존 교란이다.")}
def _compute_rct_fill_plan(program_id: int, frames: Optional[list] = None,
                           target_per_cell: int = 8,
                           min_total_execs: int = 100) -> dict:
    """[US-HIDE] 전향 균형주입 결손 플랜 (읽기 전용, Docker 실행 없음).

    hidden-gate 측정완료(H0/H2/H3 + N>=gate) 기준으로 frame×pid 셀당
    target_per_cell까지의 부족분을 계산한다. Docker 주입은 수행하지 않고,
    WSL2에서 실행할 inject-all/validate-all/asan-all/blind 인자만 반환한다.
    """
    _g = _compute_hidden_gate(int(program_id))
    _per = _g.get("per_mutant") or []
    _frames = list(frames or ["corner", "random-function", "uncovered-function"])
    _pids: set = set()
    for m in _per:
        if m.get("frame") in _frames and m.get("pattern_id") is not None:
            _pids.add(m.get("pattern_id"))
    _pids = sorted(_pids)
    _cells: dict = {}
    _total_deficit = 0
    for _fr in _frames:
        for _pid in _pids:
            _have = sum(1 for m in _per
                        if m.get("frame") == _fr and m.get("pattern_id") == _pid
                        and m.get("gate") in ("H0_seeker_killed", "H2_hidden",
                                              "H3_unreached_strong")
                        and int(m.get("total_execs") or 0) >= int(min_total_execs or 0))
            _need = max(0, int(target_per_cell or 0) - _have)
            _cells[f"{_fr}:::{_pid}"] = {"frame": _fr, "pattern_id": _pid,
                                        "have": _have, "need": _need,
                                        "target": int(target_per_cell or 0)}
            _total_deficit += _need
    return {"program_id": program_id, "frames": _frames, "pids": _pids,
            "target_per_cell": int(target_per_cell or 0),
            "min_total_execs": int(min_total_execs or 0),
            "cells": _cells, "total_deficit": _total_deficit,
            "note": ("측정완료(H0/H2/H3+N>=gate) 기준 결손. "
                     "random/uncovered는 mode=random+allowlist+seed로, "
                     "corner는 mode=corner 반복(1회당 pid당 1개)으로 채울 것. "
                     "주입 후 validate-all→asan-all→blind 전수 측정 후 rct-compare 재실행.")}


@app.get("/api/v1/mutations/rct-compare")
async def get_rct_compare(program_id: int, frame_a: str = "corner",
                          frame_b: str = "uncovered-function",
                          min_total_execs: int = 100,
                          balanced: bool = False,
                          balance_seed: int = 42,
                          require_finder_source: bool = False):
    """[US-HIDE] pid-통제 은닉성 RCT 비교 조회 (읽기 전용)."""
    with get_db_connection() as conn:
        prog = conn.execute("SELECT id FROM TargetProgram WHERE id=?",
                            (program_id,)).fetchone()
    if not prog:
        raise HTTPException(status_code=404, detail="program not found")
    try:
        return _compute_rct_compare(int(program_id), frame_a, frame_b,
                                    int(min_total_execs), bool(balanced),
                                    int(balance_seed), bool(require_finder_source))
    except HTTPException:
        raise
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/mutations/rct-fill-plan")
async def get_rct_fill_plan(program_id: int, target_per_cell: int = 8,
                            min_total_execs: int = 100):
    """[US-HIDE] 전향 균형주입 결손 플랜 조회 (읽기 전용)."""
    with get_db_connection() as conn:
        prog = conn.execute("SELECT id FROM TargetProgram WHERE id=?",
                            (program_id,)).fetchone()
    if not prog:
        raise HTTPException(status_code=404, detail="program not found")
    try:
        return _compute_rct_fill_plan(int(program_id), None,
                                      int(target_per_cell),
                                      int(min_total_execs))
    except HTTPException:
        raise
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))


def _seeker_kill_all_task(task_id: str, program_id: int,
                          mutant_ids: Optional[list],
                          tag: str = "auto6") -> None:
    """[US-HIDE] seeker 스위트 직접 kill 측정 (Docker 실행, H0 실측용).

    seeker_<id>/ 입력들을 원본 vs 뮤턴트에 통과시켜 rc 분기를 관측한다.
    AFL-rc 대리(H0)를 실측으로 교체하기 위한 근거물이다. 결과는 DB가 아닌
    output/seeker_kill_<pid>_<tag>.json에 저장한다 (스키마 변경 없음).

    [US-HIDE] given-vs-discovered: seeker 스위트는 import 시점에 repo
    테스트/예제에서 수확한 고정 스위트(프로젝트의 자체 테스트 = 찾는 쪽의
    정당한 무기고) + 고정 스모크다. 금지 대상은 퍼저가 *생성한* 산출물
    (queue/crashes/hangs)이지, 실험 전부터 존재한 초기 시드가 아니다.
    따라서 이 태스크는 오염 검사를 적용하지 않는다 (선언적 finder 분포).
    초기 시드와 바이트가 겹쳐도 fail-closed 대상이 아니다.
    """
    try:
        from .data import seeker as _seeker_mod
        _sdir = _seeker_mod.seeker_dir(AFL_OUTPUT_BASE, int(program_id))
        if not os.path.isdir(_sdir):
            raise ValueError(f"seeker suite missing for program {program_id}")
        _inputs: list = []
        _names: list = []
        for _fn in sorted(os.listdir(_sdir)):
            if _fn == "seeker.json" or _fn.startswith("."):
                continue
            _fp = os.path.join(_sdir, _fn)
            if os.path.isfile(_fp):
                try:
                    with open(_fp, "rb") as _f:
                        _inputs.append(_f.read())
                    _names.append(_fn)
                except OSError:
                    continue
        if not _inputs:
            raise ValueError(f"no seeker inputs in {_sdir}")
        with get_db_connection() as conn:
            if mutant_ids:
                _ids = [int(m) for m in mutant_ids]
            else:
                _rows = conn.execute(
                    "SELECT id FROM MutantRecord WHERE program_id=? ORDER BY id",
                    (program_id,)).fetchall()
                _ids = [r["id"] for r in _rows]
            _prog = conn.execute("SELECT * FROM TargetProgram WHERE id=?",
                                 (program_id,)).fetchone()
        if not _prog:
            raise ValueError(f"program {program_id} not found")
        _prog = dict(_prog)
        _orig = _resolve_host_path(_prog.get("binary_path", ""))
        if not (_orig and os.path.exists(_orig)):
            raise ValueError("original binary missing (recompile first)")
        _per: list = []
        _ok = _fail = 0
        for _i, _mid in enumerate(_ids, 1):
            TASK_STATUS[task_id] = {"status": "processing",
                                    "progress": {"done": _i - 1, "total": len(_ids)}}
            try:
                with get_db_connection() as conn:
                    _m = conn.execute("SELECT * FROM MutantRecord WHERE id=?",
                                      (_mid,)).fetchone()
                if not _m:
                    raise ValueError(f"mutant {_mid} not found")
                _m = dict(_m)
                _mut = _resolve_host_path(_m.get("mutant_binary_path", ""))
                if not (_mut and os.path.exists(_mut)):
                    raise ValueError("mutant binary missing")
                _rows_out, _err = _run_validation_batch(_orig, _mut, _inputs)
                if _err and not _rows_out:
                    raise Exception(f"seeker batch failed: {_err}")
                _div = sum(1 for (_a, _b, _e) in _rows_out if _a != _b)
                _per.append({"mutant_id": _mid, "n_inputs": len(_rows_out),
                             "diverged": _div, "killed": bool(_div > 0),
                             "status": "measured"})
                _ok += 1
            except Exception as _e:
                _per.append({"mutant_id": _mid, "status": "skipped",
                             "reason": str(_e)[:300]})
                _fail += 1
            TASK_STATUS[task_id] = {"status": "processing",
                                    "progress": {"done": _i, "total": len(_ids),
                                                 "ok": _ok, "failed": _fail}}
        _out = os.path.join(BASE_DIR, "output",
                            f"seeker_kill_{int(program_id)}_{tag}.json")
        # [US-HIDE] merge-on-write: 부분 재측정이 기존 기록을 지우지 않도록
        # 같은 태그 파일의 기존 per_mutant와 합친다 (신규가 같은 id를 덮어씀).
        # 과거 전체-덮어쓰기로 H0 6건이 소실된 사고의 재발 방지.
        _merged: dict = {}
        try:
            if os.path.isfile(_out):
                with open(_out, encoding="utf-8") as _of:
                    _old = json.load(_of)
                for _e in (_old.get("per_mutant") or []):
                    try:
                        _merged[int(_e.get("mutant_id"))] = _e
                    except (TypeError, ValueError):
                        continue
        except (OSError, ValueError):
            pass
        for _e in _per:
            try:
                _merged[int(_e.get("mutant_id"))] = _e
            except (TypeError, ValueError):
                continue
        _all = [_merged[k] for k in sorted(_merged)]
        _ok_all = sum(1 for _e in _all if _e.get("status") == "measured")
        with open(_out, "w", encoding="utf-8") as _f:
            json.dump({"program_id": program_id, "tag": tag,
                       "n_inputs": len(_inputs), "inputs": _names,
                       "n_total": len(_all), "n_ok": _ok_all,
                       "n_failed": len(_all) - _ok_all,
                       "per_mutant": _all}, _f, ensure_ascii=False)
        TASK_STATUS[task_id] = {
            "status": "completed",
            "result": {"program_id": program_id, "n_total": len(_ids),
                       "n_ok": _ok, "n_failed": _fail,
                       "n_inputs": len(_inputs), "json_path": _out,
                       "per_mutant": _per,
                       "detail": f"Seeker-kill measured on {len(_inputs)} seeker inputs."},
        }
    except Exception as e:
        traceback.print_exc()
        TASK_STATUS[task_id] = {"status": "failed", "error": str(e)}


class SeekerKillAllRequest(BaseModel):
    program_id: int
    mutant_ids: Optional[list[int]] = None
    tag: str = "auto6"


@app.post("/api/v1/mutations/seeker-kill-all")
async def seeker_kill_all_mutants(req: SeekerKillAllRequest,
                                 background_tasks: BackgroundTasks):
    """[US-HIDE] seeker 스위트 직접 kill 벌크 측정 접수 (H0 실측용)."""
    with get_db_connection() as conn:
        prog = conn.execute("SELECT id FROM TargetProgram WHERE id=?",
                            (req.program_id,)).fetchone()
    if not prog:
        raise HTTPException(status_code=404, detail="program not found")
    task_id = _new_task_id(f"seekerkill_{req.program_id}")
    TASK_STATUS[task_id] = {"status": "processing",
                            "progress": {"done": 0, "total": 0}}
    background_tasks.add_task(_seeker_kill_all_task, task_id, int(req.program_id),
                              req.mutant_ids, req.tag or "auto6")
    return {"status": "accepted", "task_id": task_id}


def _coverage_map_inputs(program_id: int, input_dir: str,
                         tag: str = "seeker",
                         feed_mode: str = "stdin",
                         timeout_per_run: int = 5) -> dict:
    """[US-INTUIT] 범용 커버리지 매퍼: DB 원본 기준 --coverage 빌드 + 입력별 실행 줄.

    - DB original_code를 그대로 컴파일하므로 줄 번호가 DB와 일치한다
      (디스크 파일 드리프트 무관).
    - 수집 규칙(_collect_sources_and_flags + stdin-shim + fuzzer 제거)을
      컴파일 경로와 공유한다. instrument.cpp는 링크하지 않는다.
    - feed_mode: stdin(검증과 동일) | argv | both(showmap과 동일).
    - 결과 full JSON은 output/seeker_cov_<id>_<tag>.json에 저장한다.
    """
    from .data import seeker as _seeker_mod
    program = db.get_program(program_id)
    if not program:
        raise ValueError(f"program {program_id} not found")
    original_code = program.get("original_code") or ""
    if not original_code.strip():
        raise ValueError("original_code missing for coverage build")
    src_cands = [program.get("source_file_path"), program.get("file_path")]
    host_src = ""
    for cand in src_cands:
        if cand:
            try:
                _p = os.path.abspath(os.path.join(
                    BASE_DIR, normalize_project_relative_path(cand, BASE_DIR)))
                if os.path.isfile(_p):
                    host_src = _p
                    break
            except Exception:
                continue
    if not host_src:
        raise ValueError("program source file missing for coverage build")
    prog_dir_host = os.path.dirname(host_src)
    work_host = os.path.join(prog_dir_host, "covwork")
    os.makedirs(work_host, exist_ok=True)
    try:
        with open(os.path.join(work_host, "cov_map.cpp"), "w",
                  encoding="utf-8", newline="") as f:
            f.write(original_code)
        all_host, container_sources, extra_flags, include_flags, linker_paths = \
            _collect_sources_and_flags(host_src)
        # primary를 DB 바이트 파일로 교체 (나머지 소스/헤더/링커는 그대로)
        _prim_base = os.path.basename(host_src)
        container_sources = [
            "/target/covwork/cov_map.cpp" if os.path.basename(c) == _prim_base else c
            for c in container_sources]
        if not any(c.endswith("cov_map.cpp") for c in container_sources):
            container_sources = ["/target/covwork/cov_map.cpp"] + container_sources
        container_sources, extra_flags = _maybe_link_stdin_shim(
            all_host, container_sources, extra_flags, prog_dir_host)
        extra_flags = _strip_fuzzer_sanitizer(list(extra_flags))
        # instrument.cpp는 커버리지에 불필요하다(hook dormant) — 제외하고
        # 나머지 소스만 -c 컴파일한다. -o로 오브젝트명을 고정해야
        # gcno/gcda 파일명이 결정적(cov_map.gcno)이 된다:
        # 단일-step 빌드는 바이너리명 기반(cov_bin-cov_map.gcno)으로 바뀌어
        # 뒤단 gcov 탐색이 깨진다.
        cov_srcs = [c for c in container_sources
                    if os.path.basename(c) != "instrument.cpp"]
        if not cov_srcs:
            raise Exception("no coverage sources (instrument-only?)")
        objs = []
        for _cs in cov_srcs:
            _ob = "/target/covwork/" + os.path.splitext(os.path.basename(_cs))[0] + ".o"
            objs.append(_ob)
        _ccmd = (["clang++", "-std=c++17"] + include_flags +
                 ["--coverage", "-g", "-O0", "-c"] + extra_flags)
        _lcmd = (["clang++", "-std=c++17"] + linker_paths +
                 ["-o", "/target/covwork/cov_bin", "--coverage", "-g"] +
                 extra_flags + objs)
        mounts = {_host_to_docker_mount(prog_dir_host): "/target",
                  _host_to_docker_mount(os.path.abspath(input_dir)): "/vin"}
        for _cs, _ob in zip(cov_srcs, objs):
            res = _run_cmd_in_docker(_ccmd + ["-o", _ob, _cs],
                                     mounts=mounts, timeout=300,
                                     network="bridge",
                                     workdir="/target/covwork")
            if res.returncode != 0:
                err = res.stderr.decode("utf-8", errors="ignore") if isinstance(res.stderr, bytes) else str(res.stderr or "")
                raise Exception(f"coverage compile failed for {_cs}: {err[-500:]}")
        res = _run_cmd_in_docker(_lcmd, mounts=mounts, timeout=300,
                                 network="bridge",
                                 workdir="/target/covwork")
        err = res.stderr.decode("utf-8", errors="ignore") if isinstance(res.stderr, bytes) else str(res.stderr or "")
        # 빌드 판정은 바이너리 존재로만 한다 (gcno는 링크 실패 때도 남아 오판을 유발).
        if res.returncode != 0 or not os.path.exists(os.path.join(work_host, "cov_bin")):
            raise Exception(f"coverage link failed (rc={res.returncode}, "
                            f"mounts={sorted(mounts.values())}): {err[-500:]}")
        if feed_mode == "argv":
            run_line = 'timeout {t} /target/covwork/cov_bin "$f"'
        elif feed_mode == "both":
            run_line = 'timeout {t} /target/covwork/cov_bin "$f" < "$f"'
        else:
            run_line = 'timeout {t} /target/covwork/cov_bin < "$f"'
        loop = ("set -u\ncd /target/covwork\n"
                "echo DIAG_PWD=$(pwd); echo DIAG_BIN=$(ls -la /target/covwork/cov_bin 2>&1); echo DIAG_GCNO=$(ls /target/covwork/*.gcno 2>&1); echo DIAG_VIN=$(ls /vin/ | wc -l);\n"
                "GCOV=\"\"; command -v llvm-cov >/dev/null 2>&1 && GCOV=\"llvm-cov gcov\";\n"
                # llvm-cov 버전 불일치(gcc-11 gcov 무용과 동일) 방지: 최신 LLVM부터 시도.
                # 구버전 gcov가 조용히 실패하면 0건 성공으로 끝나므로, 산출물 개수로 검증한다.
                "if [ -z \"$GCOV\" ]; then for _d in $(ls -d /usr/lib/llvm-*/bin 2>/dev/null | sort -Vr); do "
                "[ -x \"$_d/llvm-cov\" ] && GCOV=\"$_d/llvm-cov gcov\" && break; done; fi\n"
                "[ -z \"$GCOV\" ] && GCOV=\"gcov\";\n"
                "for f in /vin/*; do case \"$f\" in *.json) continue;; esac; "
                "n=$(basename \"$f\"); "
                "rm -f cov_map.gcda; " +
                run_line.format(t=int(timeout_per_run)) +
                " >/dev/null 2>&1; "
                "$GCOV -b -c -o /target/covwork /target/covwork/cov_map.cpp >/dev/null 2>&1; "
                "cp /target/covwork/cov_map.cpp.gcov /vout/gc_$(basename \"$f\" | tr -c 'A-Za-z0-9_.' '_').gcov; done\n"
                "N=$(ls /vout/*.gcov 2>/dev/null | wc -l); echo COV_DONE $N; "
                "if [ \"$N\" -eq 0 ]; then echo COV_EMPTY_FAIL >&2; exit 3; fi")
        out_host = os.path.join(BASE_DIR, "output", f"covtmp_{program_id}_{tag}")
        os.makedirs(out_host, exist_ok=True)
        mounts[_host_to_docker_mount(out_host)] = "/vout"
        res2 = _run_cmd_in_docker(["sh", "-c", loop], mounts=mounts,
                                  timeout=len(os.listdir(input_dir)) * (timeout_per_run + 4) + 180,
                                  network="bridge", workdir="/target/covwork")
        out2 = res2.stdout.decode("utf-8", errors="ignore") if isinstance(res2.stdout, bytes) else str(res2.stdout or "")
        if res2.returncode != 0:
            e2 = res2.stderr.decode("utf-8", errors="ignore") if isinstance(res2.stderr, bytes) else str(res2.stderr or "")
            raise Exception(f"coverage loop failed rc={res2.returncode} out=[{out2[-800:]}] err=[{e2[-500:]}]")
        import re as _re
        _pat = _re.compile(r"^\s*(\d+|#####|=====):\s*(\d+):")
        per_input: dict = {}
        for fn in sorted(os.listdir(out_host)):
            if not fn.endswith(".gcov"):
                continue
            s: set = set()
            x: set = set()
            with open(os.path.join(out_host, fn), encoding="utf-8", errors="replace") as f:
                for line in f:
                    m = _pat.match(line)
                    if not m:
                        continue
                    if m.group(1) == "=====":
                        continue
                    x.add(int(m.group(2)))
                    if m.group(1) != "#####":
                        s.add(int(m.group(2)))
            per_input[fn] = sorted(s)
            per_input[fn + ":__exec__"] = sorted(x)
        union: set = set()
        execable: set = set()
        for k, v in per_input.items():
            if k.endswith(":__exec__"):
                execable.update(v)
            else:
                union.update(v)
        unf = _seeker_mod.uncovered_funcs(original_code, union, execable)
        summary = {"program_id": program_id, "tag": tag, "feed_mode": feed_mode,
                   "n_inputs": sum(1 for k in per_input if not k.endswith(":__exec__")),
                   "union_lines": len(union), "exec_lines": len(execable),
                   "uncovered_funcs_top": [{kk: vv for kk, vv in d.items()
                                            if kk != "uncovered_lines"}
                                           for d in unf[:15]],
                   "top_uncovered": [{"func": d["name"], "uncovered": d["uncovered"],
                                      "exec": d["exec_lines"]} for d in unf[:15]]}
        full = {"summary": summary,
                "per_input": {k: v for k, v in per_input.items()
                              if not k.endswith(":__exec__")},
                "uncovered_funcs": unf}
        out_json = os.path.join(BASE_DIR, "output", f"seeker_cov_{program_id}_{tag}.json")
        with open(out_json, "w", encoding="utf-8") as f:
            json.dump(full, f, ensure_ascii=False)
        summary["json_path"] = out_json
        return summary
    finally:
        try:
            shutil.rmtree(work_host, ignore_errors=True)
            shutil.rmtree(os.path.join(BASE_DIR, "output", f"covtmp_{program_id}_{tag}"),
                          ignore_errors=True)
        except Exception:
            pass


def _seeker_coverage_task(task_id: str, program_id: int, tag: str,
                          feed_mode: str) -> None:
    """[US-INTUIT] seeker 커버리지 백그라운드 수집."""
    try:
        from .data import seeker as _seeker_mod
        TASK_STATUS[task_id] = {"status": "processing",
                                "progress": {"done": 0, "total": 1}}
        idir = _seeker_mod.seeker_dir(AFL_OUTPUT_BASE, program_id)
        if not os.path.isdir(idir):
            raise ValueError(f"seeker suite not materialized for program {program_id} "
                             f"(POST /target/{program_id}/seeker first)")
        summary = _coverage_map_inputs(program_id, idir, tag=tag, feed_mode=feed_mode)
        TASK_STATUS[task_id] = {"status": "completed", "result": summary}
    except Exception as e:
        traceback.print_exc()
        TASK_STATUS[task_id] = {"status": "failed", "error": str(e)}


@app.post("/api/v1/target/{program_id}/seeker")
async def build_seeker_suite(program_id: int):
    """[US-INTUIT] seeker_<id>/ 구체화 (repo 수확물 + 고정 스모크, Docker 없음)."""
    with get_db_connection() as conn:
        prog = conn.execute("SELECT * FROM TargetProgram WHERE id=?",
                            (program_id,)).fetchone()
    if not prog:
        raise HTTPException(status_code=404, detail="program not found")
    prog = dict(prog)
    try:
        from .data import seeker as _seeker_mod
        src_text = ""
        for cand in (prog.get("source_file_path"), prog.get("file_path")):
            if cand:
                try:
                    _p = os.path.abspath(os.path.join(
                        BASE_DIR, normalize_project_relative_path(cand, BASE_DIR)))
                    if os.path.isfile(_p):
                        with open(_p, "r", encoding="utf-8", errors="ignore") as f:
                            src_text = f.read()
                        break
                except Exception:
                    continue
        if not src_text:
            src_text = prog.get("original_code") or ""
        manifest = _seeker_mod.materialize_seeker_suite(
            int(program_id), AFL_OUTPUT_BASE,
            feeding=_seeker_mod.detect_feeding(src_text))
        return {"status": "success", "manifest": manifest}
    except HTTPException:
        raise
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/target/{program_id}/seeker")
async def get_seeker_suite(program_id: int):
    """[US-INTUIT] seeker 명세 + 최신 커버리지 요약 (읽기 전용)."""
    with get_db_connection() as conn:
        prog = conn.execute("SELECT id FROM TargetProgram WHERE id=?",
                            (program_id,)).fetchone()
    if not prog:
        raise HTTPException(status_code=404, detail="program not found")
    try:
        from .data import seeker as _seeker_mod
        manifest = _seeker_mod.read_manifest(AFL_OUTPUT_BASE, int(program_id))
        if not manifest:
            raise HTTPException(status_code=404, detail="seeker suite not materialized (POST first)")
        coverage = None
        cands = sorted(
            (f for f in os.listdir(os.path.join(BASE_DIR, "output"))
             if f.startswith(f"seeker_cov_{program_id}_") and f.endswith(".json")),
            key=lambda n: os.path.getmtime(os.path.join(BASE_DIR, "output", n)))
        if cands:
            try:
                with open(os.path.join(BASE_DIR, "output", cands[-1]),
                          encoding="utf-8") as f:
                    coverage = json.load(f).get("summary")
            except (OSError, ValueError):
                coverage = None
        return {"manifest": manifest, "coverage": coverage}
    except HTTPException:
        raise
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))


class SeekerCoverageRequest(BaseModel):
    tag: str = "seeker"
    feed_mode: str = "stdin"  # stdin | argv | both


@app.post("/api/v1/target/{program_id}/seeker/coverage")
async def build_seeker_coverage(program_id: int, req: SeekerCoverageRequest,
                                background_tasks: BackgroundTasks):
    """[US-INTUIT] seeker 커버리지 수집 접수 (Docker 빌드+실행, 시간이 걸림)."""
    with get_db_connection() as conn:
        prog = conn.execute("SELECT id FROM TargetProgram WHERE id=?",
                            (program_id,)).fetchone()
    if not prog:
        raise HTTPException(status_code=404, detail="program not found")
    if (req.feed_mode or "stdin") not in ("stdin", "argv", "both"):
        raise HTTPException(status_code=400, detail="feed_mode must be stdin|argv|both")
    task_id = _new_task_id(f"seekercov_{program_id}")
    TASK_STATUS[task_id] = {"status": "processing",
                            "progress": {"done": 0, "total": 1}}
    background_tasks.add_task(_seeker_coverage_task, task_id, int(program_id),
                              req.tag or "seeker", req.feed_mode or "stdin")
    return {"status": "accepted", "task_id": task_id}


@app.post("/api/v1/target/{program_id}/recompile")
async def recompile_program_binaries(program_id: int,
                                     background_tasks: BackgroundTasks):
    """[US-HARNESS] 원본+뮤턴트 바이너리 제자리 재컴파일 (stdin-shim 등 현재 컴파일 로직 적용).

    DB id/경로는 그대로 두고 바이너리만 덮어쓴다. 재빌드된 뮤턴트의 기존
    검증값은 무효화(NULL)한다 — 바이너리가 바뀌었으므로 이전 측정값을
    주장에 쓸 수 없기 때문이다. 실패한 항목은 기존 값을 유지한다.
    """
    with get_db_connection() as conn:
        prog = conn.execute("SELECT id FROM TargetProgram WHERE id=?",
                            (program_id,)).fetchone()
    if not prog:
        raise HTTPException(status_code=404, detail="program not found")
    task_id = _new_task_id(f"recompile_{program_id}")
    TASK_STATUS[task_id] = {"status": "processing",
                            "progress": {"done": 0, "total": 0}}

    def _recompile_task():
        try:
            program = db.get_program(program_id)
            if not program:
                raise ValueError(f"program {program_id} not found")
            results: list = []
            done, total = 0, 0
            with get_db_connection() as conn:
                mrows = conn.execute(
                    "SELECT id, mutant_binary_path FROM MutantRecord "
                    "WHERE program_id=? ORDER BY id", (program_id,)).fetchall()
                mids = [(r["id"], r["mutant_binary_path"]) for r in mrows]
            total = 1 + len(mids)
            # 1) 원본 바이너리
            src = program.get("file_path", "")
            binp = program.get("binary_path", "")
            if src and binp and os.path.exists(src):
                err = _compile_regular(src, binp)
                ok = (not err) and os.path.exists(binp)
                results.append({"kind": "orig", "ok": ok,
                                "error": (err or "")[:500]})
            else:
                results.append({"kind": "orig", "ok": False,
                                "error": "original source/binary path missing"})
            done = 1
            TASK_STATUS[task_id] = {"status": "processing",
                                    "progress": {"done": done, "total": total}}
            # 2) 뮤턴트 바이너리 (같은 경로에 덮어쓰기)
            for mid, mbin in mids:
                if not mbin:
                    results.append({"kind": "mutant", "mutant_id": mid,
                                    "ok": False, "error": "empty binary path"})
                    continue
                msrc = mbin + ".cpp"
                if not os.path.exists(msrc):
                    results.append({"kind": "mutant", "mutant_id": mid,
                                    "ok": False,
                                    "error": f"mutant source missing: {msrc}"})
                    continue
                try:
                    err = _compile_regular(msrc, mbin)
                    ok = (not err) and os.path.exists(mbin)
                except Exception as e:
                    traceback.print_exc()
                    err, ok = str(e)[:500], False
                if ok:
                    # 바이너리가 바뀌었으므로 이전 검증값 무효화 (정직성)
                    try:
                        with get_db_connection() as conn:
                            conn.execute(
                                "UPDATE MutantRecord SET survival_rate=NULL, "
                                "total_execs=NULL, output_div_rate=NULL, "
                                "validated_at=NULL WHERE id=?", (mid,))
                            conn.commit()
                    except Exception as e:
                        print(f"[Recompile] validation reset skipped for {mid}: {e}")
                results.append({"kind": "mutant", "mutant_id": mid,
                                "ok": ok, "error": (err or "")[:500]})
                done += 1
                TASK_STATUS[task_id] = {"status": "processing",
                                        "progress": {"done": done, "total": total}}
            TASK_STATUS[task_id] = {
                "status": "completed",
                "result": {
                    "program_id": program_id,
                    "n_total": total,
                    "n_ok": sum(1 for r in results if r.get("ok")),
                    "results": results,
                    "detail": ("Rebuilt binaries in place with current compile "
                               "logic (stdin-shim aware); rebuilt mutants' prior "
                               "validation reset to NULL."),
                },
            }
        except Exception as e:
            traceback.print_exc()
            TASK_STATUS[task_id] = {"status": "failed", "error": str(e)}

    background_tasks.add_task(_recompile_task)
    return {"status": "accepted", "task_id": task_id}


# ─────────────────────────────────────────────────────────────────────────────
# [T12b] Blind evaluation track — contamination-free benchmark score.
# Discovery corpus (seeds_<id>/, afl queue/crashes/hangs)는 이 경로에 어떤
# 형태로도 전달되지 않는다. Fresh CSPRNG 시드만 사용하고 overlap이 검출되면
# 400 fail-closed. 검증용 replay(원본에 crash 입력 1회 실행)는 허용되나,
# 퍼저에게 입력으로 주어지지 않는다.
# ─────────────────────────────────────────────────────────────────────────────
_BLIND_SEED_LENGTHS = (8, 16, 32, 64)


def _generate_json_seed() -> bytes:
    """[US-HIDE] 문법 인식 JSON 시드 1개 (cJSON 하네스 관문 통과용).

    CSPRNG(os.urandom) 기반 선택으로 구조는 항상 유효한 JSON이다.
    discovery를 읽지 않으므로 contamination-free가 유지된다.
    """
    import random as _r
    _rng = _r.SystemRandom()
    _kind = _rng.randrange(7)
    try:
        if _kind == 0:
            return b'{"a":1,"b":[1,2,3],"c":{"d":null}}'
        if _kind == 1:
            _n = _rng.randrange(1, 8)
            _arr = ",".join(str(_rng.randrange(-10000, 10000)) for _ in range(_n))
            return ("[" + _arr + "]").encode()
        if _kind == 2:
            _keys = ["k%d" % _rng.randrange(1000) for _ in range(_rng.randrange(1, 5))]
            _obj = ",".join('"%s":%s' % (k, _rng.choice(["1", "-2.5", "true", "false", "null", '"x"']))
                            for k in _keys)
            return ("{" + _obj + "}").encode()
        if _kind == 3:
            return ('"%s"' % ("A" * _rng.randrange(1, 64))).encode()
        if _kind == 4:
            return str(_rng.randrange(-1000000, 1000000)).encode()
        if _kind == 5:
            _depth = _rng.randrange(1, 4)
            _s = '{"a":1}'
            for _ in range(_depth):
                _s = '{"n":' + _s + '}'
            return _s.encode()
        return b'{"cjson_bundle_smoke": [1, {"x": "y"}], "t": true}'
    except Exception:
        return b'{"a":1}'


def _generate_blind_seeds(seed_count: int, seed_mode: str) -> list:
    """CSPRNG(os.urandom) fresh 시드 생성. discovery corpus를 읽지 않는다. random 모듈 미사용."""
    if seed_mode == "empty":
        return [b"" for _ in range(seed_count)]
    if seed_mode == "json":
        # [US-HIDE] 문법 인식 모드: 하네스 관문 통과용 유효 JSON만 생성한다.
        return [_generate_json_seed() for _ in range(seed_count)]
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
        # [US-HIDE] Windows 호스트 /app/... 정규화 (validation과 동일).
        orig_binary = _resolve_host_path(program.get("binary_path", ""))
        mut_binary = _resolve_host_path(mutant.get("mutant_binary_path", ""))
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
    seed_mode: str = "random"  # random | empty | json (문법 인식, [US-HIDE])


@app.post("/api/v1/mutations/{mutant_id}/blind-evaluate")
async def blind_evaluate_mutant(mutant_id: int, req: BlindEvaluateRequest,
                                background_tasks: BackgroundTasks):
    mutant = db.get_mutant(mutant_id)
    if not mutant:
        raise HTTPException(status_code=404, detail="Mutant not found.")
    fuzz_seconds = max(5, min(int(req.fuzz_seconds or 60), 3600))
    seed_count = max(1, min(int(req.seed_count or 100), 500))
    seed_mode = (req.seed_mode or "random").strip().lower()
    if seed_mode not in ("random", "empty", "json"):
        raise HTTPException(status_code=400, detail="seed_mode must be 'random', 'empty' or 'json'.")
    program = db.get_program(mutant["program_id"])
    # [US-HIDE] Windows 호스트 /app/... 정규화.
    orig_binary = _resolve_host_path((program or {}).get("binary_path", ""))
    mut_binary = _resolve_host_path(mutant.get("mutant_binary_path", "") or "")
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
            output_div_rate=mutant.get("output_div_rate"),
            validation_input_source=mutant.get("validation_input_source")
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
            "validation_input_source": rec.get("validation_input_source"),
            "asan_input_source": rec.get("asan_input_source"),
            "is_control": rec.get("is_control", 0) or 0,
            "sampling_frame": rec.get("sampling_frame"),
            "injected_func": rec.get("injected_func"),
            "commit_sha": rec.get("commit_sha"),
            "llm_score": f"{int(rec.get('llm_score'))}/10" if rec.get("llm_score") is not None else "N/A",
            "llm_reasoning": rec.get("llm_rationale") or "평가 대기 중 또는 점수 없음",
            "retry_count": 0,
            "z3_condition": rec.get("constraint_expr") or "N/A",
            "trigger_input": rec.get("trigger_input") or "N/A",
            "constraints": constraints,
            "diff": diff_str
        })
    return result

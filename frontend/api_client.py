import os
import requests
import time

API_BASE_URL = os.environ.get("FINDANDFIXME_API_URL", "http://localhost:8000/api/v1")
# 네트워크 연결 타임아웃 및 읽기 타임아웃 기본값 (연결 10초, 읽기 30초)
DEFAULT_REQ_TIMEOUT = (10, 30) 

def _make_request(method, url, api_key=None, **kwargs):
    """모든 HTTP 요청을 처리하는 내부 헬퍼 (에러 메시지 파싱 포함)"""
    if "timeout" not in kwargs:
        kwargs["timeout"] = DEFAULT_REQ_TIMEOUT
    if api_key:
        if "headers" not in kwargs:
            kwargs["headers"] = {}
        kwargs["headers"]["X-Gemini-API-Key"] = api_key
        
    try:
        response = requests.request(method, url, **kwargs)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.HTTPError as e:
        # 백엔드에서 보내준 상세 에러 메시지(detail) 추출
        try:
            err_detail = e.response.json().get("detail", str(e))
        except ValueError:
            err_detail = e.response.text or str(e)
        raise Exception(f"API Error [{e.response.status_code}]: {err_detail}")
    except requests.exceptions.RequestException as e:
        raise Exception(f"Network Error: {str(e)}")

def upload_targets(files_list):
    """files_list: List of (file_name, file_content) tuples"""
    files = [("files", (name, content)) for name, content in files_list]
    return _make_request("POST", f"{API_BASE_URL}/target", files=files)

def compile_target(program_id, wait=False):
    res_json = _make_request("POST", f"{API_BASE_URL}/target/{program_id}/compile")
    # 대형 프로젝트 컴파일을 위해 타임아웃을 300초로 넉넉히 줌
    if wait and res_json.get("task_id"):
        return wait_for_task(res_json["task_id"], timeout=300)
    return res_json

def collect_traces(program_id, fuzz_seconds=60, wait=False):
    res_json = _make_request("GET", f"{API_BASE_URL}/target/{program_id}/traces", params={"fuzz_seconds": fuzz_seconds})
    if wait and res_json.get("task_id"):
        # 실측 대상(최대 150개) 전체를 병렬 Docker로 돌리고 역해독 및 DB 적재하는 연산 시간을 고려하여 
        # 타임아웃을 fuzz_seconds + 240초로 넉넉하게 확장합니다.
        return wait_for_task(res_json["task_id"], timeout=fuzz_seconds + 240)
    return res_json

def get_corner_cases(program_id):
    return _make_request("GET", f"{API_BASE_URL}/target/{program_id}/corner-cases")

def get_trace_tree(program_id):
    return _make_request("GET", f"{API_BASE_URL}/target/{program_id}/tree-map")

def get_task_status(task_id: str):
    return _make_request("GET", f"{API_BASE_URL}/task/{task_id}")

def wait_for_task(task_id: str, timeout: int = 120, interval: int = 2):
    """비동기 작업이 완료될 때까지 폴링합니다."""
    start_time = time.time()
    while time.time() - start_time < timeout:
        status_res = get_task_status(task_id)
        if status_res.get("status") == "completed":
            return status_res.get("result", {}) # 성공 시 내장된 result 딕셔너리 반환
        elif status_res.get("status") == "failed":
            raise Exception(f"Task failed in background: {status_res.get('error')}")
        time.sleep(interval)
    raise Exception(f"Task {task_id} timed out after {timeout} seconds")

def inject_mutation(node_id, pattern_id, wait=False):
    payload = {"node_id": node_id, "pattern_id": pattern_id}
    res_json = _make_request("POST", f"{API_BASE_URL}/mutations/inject", json=payload)
    if wait and res_json.get("task_id"):
        return wait_for_task(res_json["task_id"], timeout=180)
    return res_json

def inject_all_mutations(program_id, node_ids=None, wait=False, mode="corner", random_k=20, random_seed=None, func_allowlist=None, frame_label=None, pid_allowlist=None):
    payload = {"program_id": program_id, "mode": mode, "random_k": random_k}
    if node_ids is not None:
        payload["node_ids"] = node_ids
    if random_seed is not None:
        payload["random_seed"] = random_seed
    if func_allowlist is not None:
        payload["func_allowlist"] = func_allowlist
    if frame_label is not None:
        payload["frame_label"] = frame_label
    if pid_allowlist is not None:
        payload["pid_allowlist"] = pid_allowlist
    res_json = _make_request("POST", f"{API_BASE_URL}/mutations/inject-all", json=payload)
    # 20 patterns x up to 3 nodes: allow generous timeout (20 x 180s worst-case
    # is too long to block on; poll up to 1800s when wait=True).
    if wait and res_json.get("task_id"):
        return wait_for_task(res_json["task_id"], timeout=1800, interval=5)
    return res_json

def solve_smt(node_id):
    payload = {"node_id": node_id}
    return _make_request("POST", f"{API_BASE_URL}/smt/solve", json=payload)

def validate_mutant(mutant_id, api_key=None, wait=False):
    res_json = _make_request("POST", f"{API_BASE_URL}/mutations/{mutant_id}/validate", api_key=api_key)
    if wait and res_json.get("task_id"):
        return wait_for_task(res_json["task_id"], timeout=120)
    return res_json

def validate_all_mutants(program_id, mutant_ids=None, sample_k=None, sample_seed=42, only_unvalidated=True, wait=False, timeout=1800):
    """[US-RCT] 프로그램 단위 벌크 검증. 개별 검증과 동일 판정식을 재사용한다."""
    payload = {"program_id": program_id, "only_unvalidated": only_unvalidated, "sample_seed": sample_seed}
    if mutant_ids is not None:
        payload["mutant_ids"] = mutant_ids
    if sample_k is not None:
        payload["sample_k"] = sample_k
    res_json = _make_request("POST", f"{API_BASE_URL}/mutations/validate-all", json=payload)
    if wait and res_json.get("task_id"):
        return wait_for_task(res_json["task_id"], timeout=timeout, interval=5)
    return res_json

def recompile_program(program_id, wait=False, timeout=1800):
    """[US-HARNESS] 원본+뮤턴트 바이너리 제자리 재컴파일 (stdin-shim 등 현행 로직 적용)."""
    res_json = _make_request("POST", f"{API_BASE_URL}/target/{program_id}/recompile")
    if wait and res_json.get("task_id"):
        return wait_for_task(res_json["task_id"], timeout=timeout, interval=5)
    return res_json

def get_reachability(program_id):
    """[US-RCT/B] 도달 여부 분리 집계 (읽기 전용, Docker 실행 없음)."""
    return _make_request("GET", f"{API_BASE_URL}/mutations/reachability",
                         params={"program_id": program_id})

def get_hidden_gate(program_id):
    """[US-HIDE] blind+ASan gate 판정 조회 (읽기 전용, Docker 실행 없음)."""
    return _make_request("GET", f"{API_BASE_URL}/mutations/hidden-gate",
                         params={"program_id": program_id})

def get_rct_compare(program_id, frame_a="corner", frame_b="uncovered-function", min_total_execs=100, balanced=False, balance_seed=42, require_finder_source=False):
    """[US-HIDE] pid-통제 은닉성 RCT 비교 조회 (읽기 전용)."""
    return _make_request("GET", f"{API_BASE_URL}/mutations/rct-compare",
                         params={"program_id": program_id, "frame_a": frame_a,
                                 "frame_b": frame_b, "min_total_execs": min_total_execs,
                                 "balanced": balanced, "balance_seed": balance_seed,
                                 "require_finder_source": require_finder_source})

def get_rct_fill_plan(program_id, target_per_cell=8, min_total_execs=100):
    """[US-HIDE] 전향 균형주입 결손 플랜 조회 (읽기 전용)."""
    return _make_request("GET", f"{API_BASE_URL}/mutations/rct-fill-plan",
                         params={"program_id": program_id, "target_per_cell": target_per_cell,
                                 "min_total_execs": min_total_execs})

def seeker_kill_all_mutants(program_id, mutant_ids=None, tag="auto6", wait=False, timeout=1800):
    """[US-HIDE] seeker 스위트 직접 kill 벌크 측정 (H0 실측용)."""
    payload = {"program_id": program_id, "tag": tag}
    if mutant_ids is not None:
        payload["mutant_ids"] = mutant_ids
    res_json = _make_request("POST", f"{API_BASE_URL}/mutations/seeker-kill-all", json=payload)
    if wait and res_json.get("task_id"):
        return wait_for_task(res_json["task_id"], timeout=timeout, interval=10)
    return res_json

def asan_all_mutants(program_id, mutant_ids=None, only_unvalidated_asan=True, wait=False, timeout=3600):
    """[US-ANL] 벌크 ASan differential (oracle 강화용, 퍼징 없음)."""
    payload = {"program_id": program_id, "only_unvalidated_asan": only_unvalidated_asan}
    if mutant_ids is not None:
        payload["mutant_ids"] = mutant_ids
    res_json = _make_request("POST", f"{API_BASE_URL}/mutations/asan-all", json=payload)
    if wait and res_json.get("task_id"):
        return wait_for_task(res_json["task_id"], timeout=timeout, interval=10)
    return res_json

def build_seeker_suite(program_id):
    """[US-INTUIT] seeker_<id>/ 구체화 (repo 수확물 + 고정 스모크)."""
    return _make_request("POST", f"{API_BASE_URL}/target/{program_id}/seeker")

def get_seeker_suite(program_id):
    """[US-INTUIT] seeker 명세 + 최신 커버리지 요약."""
    return _make_request("GET", f"{API_BASE_URL}/target/{program_id}/seeker")

def build_seeker_coverage(program_id, tag="seeker", feed_mode="stdin", wait=False, timeout=1800):
    """[US-INTUIT] seeker 커버리지 수집 (Docker 빌드+실행)."""
    res_json = _make_request("POST", f"{API_BASE_URL}/target/{program_id}/seeker/coverage",
                             json={"tag": tag, "feed_mode": feed_mode})
    if wait and res_json.get("task_id"):
        return wait_for_task(res_json["task_id"], timeout=timeout, interval=10)
    return res_json

def blind_evaluate_mutant(mutant_id, fuzz_seconds=60, seed_count=100, seed_mode="random", wait=False):
    payload = {"fuzz_seconds": fuzz_seconds, "seed_count": seed_count, "seed_mode": seed_mode}
    # 수락 POST도 넉넉히: 서버 이벤트루프가 다른 동기 작업에 묶여 있으면 accept 응답이 늦어질 수 있음
    res_json = _make_request("POST", f"{API_BASE_URL}/mutations/{mutant_id}/blind-evaluate", json=payload, timeout=(10, 300))
    if wait and res_json.get("task_id"):
        return wait_for_task(res_json["task_id"], timeout=fuzz_seconds + 240)
    return res_json

def gemini_evaluate_mutant(mutant_id, api_key=None):
    return _make_request("POST", f"{API_BASE_URL}/mutations/{mutant_id}/gemini-evaluate", api_key=api_key)

def get_target_program(program_id):
    return _make_request("GET", f"{API_BASE_URL}/target/{program_id}")

def wait_for_github_import(program_id, timeout=600, interval=3):
    """깃허브 임포트 백그라운드 태스크가 끝날 때(file_path가 pending이 아닐 때)까지 폴링 대기"""
    start_time = time.time()
    while time.time() - start_time < timeout:
        prog = get_target_program(program_id)
        path = prog.get("file_path", "")
        if path == "pending":
            time.sleep(interval)
            continue
        elif path.startswith("error:"):
            # 에러가 발생한 상황
            err_reason = prog.get("original_code", "Unknown import pipeline error")
            raise Exception(f"Github Import Failed:\n{err_reason}")
        else:
            # 성공적으로 임포트 완료
            return prog
    raise Exception(f"Github Import timed out after {timeout} seconds")

def upload_github_target(repo_url, target_file):
    payload = {"repo_url": repo_url, "target_file": target_file}
    # 백그라운드 처리로 바뀌어 응답 속도가 빠르므로 DEFAULT_REQ_TIMEOUT 사용
    return _make_request("POST", f"{API_BASE_URL}/target/github", json=payload)

def _run_pipeline_tail(prog_id):
    # 2. Compile
    print(f"[{prog_id}] Compiling...")
    compile_target(prog_id, wait=True)
    
    # 3. Traces (fuzzing)
    print(f"[{prog_id}] Collecting traces (fuzzing)...")
    collect_traces(prog_id, fuzz_seconds=5, wait=True)
    
    # 4. Get Corner Cases
    print(f"[{prog_id}] Fetching corner cases...")
    res_cc = get_corner_cases(prog_id)
    cc_list = res_cc.get("corner_cases", [])
    
    if not cc_list:
        print(f"[{prog_id}] No corner cases found.")
        return {"status": "success", "data": {"mutations": []}, "program_id": prog_id}
    
    # 5. Inject Mutation (CWE-190 테스트로 pattern 1 지정)
    target_node = cc_list[0]["id"]
    print(f"[{prog_id}] Injecting mutation at node {target_node}...")
    res_mut = inject_mutation(target_node, 1, wait=True)
    
    # Run SMT solver for all corner cases to populate DB
    trigger_input = ""
    for cc_node in cc_list:
        try:
            res_smt = solve_smt(cc_node["id"])
            if cc_node["id"] == target_node:
                trigger_input = res_smt.get("trigger_input", "")
        except Exception:
            pass
        
    return {
        "status": "success",
        "program_id": prog_id,
        "data": {
            "mutations": [
                {
                    "pattern_name": res_mut.get("pattern_name"),
                    "original_code": res_mut.get("original_code"), 
                    "mutated_code": res_mut.get("mutated_code"),
                    "mutant_id": res_mut.get("mutant_id"),
                    "trigger_input": trigger_input
                }
            ],
            "corner_cases": cc_list
        }
    }

def run_full_pipeline(uploaded_files):
    files_list = [(f.name, f.getvalue()) for f in uploaded_files]
    res_upload = upload_targets(files_list)
    return _run_pipeline_tail(res_upload["program_id"])

def run_github_pipeline(repo_url, target_file):
    print(f"[Git] Importing {repo_url}...")
    res_upload = upload_github_target(repo_url, target_file)
    prog_id = res_upload["program_id"]
    print(f"[Git] Waiting for background clone and compiles for program {prog_id}...")
    wait_for_github_import(prog_id)
    return _run_pipeline_tail(prog_id)

def get_history():
    """[US-09] 백엔드에서 결함 주입 실측 이력 데이터를 조회"""
    return _make_request("GET", f"{API_BASE_URL}/mutations/history")
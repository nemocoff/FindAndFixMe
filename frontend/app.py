import os
import streamlit as st
import requests
import re
from fpdf import FPDF
import pandas as pd
from api_client import (
    upload_targets, compile_target, collect_traces, get_corner_cases, inject_mutation,
    inject_all_mutations, validate_all_mutants, recompile_program, get_reachability,
    build_seeker_suite, get_seeker_suite, build_seeker_coverage,
    upload_github_target, validate_mutant, blind_evaluate_mutant, get_trace_tree, wait_for_github_import,
    solve_smt, get_history, gemini_evaluate_mutant
)
from components.trace_tree import render_trace_tree_and_table
from components.diff_viewer import render_diff_viewer, render_rich_diff_viewer

API_BASE_URL = os.environ.get("FINDANDFIXME_API_URL", "http://localhost:8000/api/v1")

def _run_pipeline_ui(prog_id: int, status_container, pattern_options, selected_pattern_id, fuzz_seconds: int = 60):
    """File Upload와 Github Import에서 공통으로 사용하는 파이프라인 UI 로직"""
    st.write("Compiling target and extracting AST (with auto-flags)...")
    compile_target(prog_id, wait=True)

    st.write(f"Running AFL++ Fuzzer to collect traces ({fuzz_seconds}s)...")
    res_traces = collect_traces(prog_id, fuzz_seconds=fuzz_seconds, wait=True)
    
    st.write("Identifying Corner Cases from execution traces...")
    res_cc = get_corner_cases(prog_id)
    cc_list = res_cc.get("corner_cases", [])
    
    st.write("Generating Dynamic Execution Tree...")
    res_tree = get_trace_tree(prog_id)
    tree_data = res_tree.get("tree_data")
    
    if not cc_list:
        status_container.update(label="Pipeline finished. No corner cases found.", state="complete", expanded=False)
        st.session_state["analysis_result"] = {"status": "success", "data": {"mutations": [], "fuzz_seconds": fuzz_seconds}, "program_id": prog_id}
    else:
        st.write("Full Coverage: injecting all 20 patterns (each where matchable)...")
        res_all = inject_all_mutations(prog_id, wait=True)
        per_pattern = res_all.get("per_pattern", [])
        raw_mutants = res_all.get("mutants", [])
        st.write(f"Full Coverage done: {len(raw_mutants)}/{len(per_pattern)} patterns injected.")
        st.write("Solving path constraints with Z3 SMT Solver for injected nodes...")
        trigger_by_node = {}
        seen_nodes = []
        for m in raw_mutants:
            nid = m.get("node_id")
            if nid is not None and nid not in seen_nodes:
                seen_nodes.append(nid)
        for nid in seen_nodes:
            try:
                res_smt = solve_smt(nid)
                trigger_by_node[nid] = res_smt.get("trigger_input", "")
            except Exception as e:
                st.warning(f"SMT Solver failed for node {nid}: {e}")
        st.session_state.setdefault("injected_nodes", set()).update(seen_nodes)
        st.session_state["analysis_result"] = {
            "status": "success",
            "program_id": prog_id,
            "data": {
                "mutations": [{
                    "pattern_name": m.get("pattern_name"),
                    "original_code": m.get("original_code"),
                    "mutated_code": m.get("mutated_code"),
                    "mutant_id": m.get("mutant_id"),
                    "node_id": m.get("node_id"),
                    "pattern_id": m.get("pattern_id"),
                    "trigger_input": trigger_by_node.get(m.get("node_id"), "")
                } for m in raw_mutants],
                "per_pattern": per_pattern,
                "corner_cases": cc_list,
                "tree_data": tree_data,
                "total_traces": res_traces.get("trace_stats", {}).get("total", 0),
                "execs_done": res_traces.get("afl_stats", {}).get("execs_done", 0),
                "fuzz_seconds": fuzz_seconds
            }
        }
        status_container.update(label="Pipeline complete!", state="complete", expanded=False)

def create_pdf_report(record):
    pdf = FPDF()
    pdf.add_page()
    
    # 폰트 로드 (경로 주의)
    USE_D2 = True
    try:
        pdf.add_font("D2CodingBold", "", os.path.join(os.path.dirname(__file__), "..", "fonts", "D2CodingBold.ttf"))
        pdf.add_font("D2Coding", "", os.path.join(os.path.dirname(__file__), "..", "fonts", "D2Coding.ttf"))
    except FileNotFoundError:
        USE_D2 = False
    FONT_BOLD = "D2CodingBold" if USE_D2 else "helvetica"
    FONT_REG = "D2Coding" if USE_D2 else "helvetica"
    # --- [헤더: 리포트 제목] ---
    pdf.set_font(FONT_BOLD, size=18)
    pdf.cell(0, 15, "FindAndFixMe - 상세 분석 리포트", ln=True, align='C')
    pdf.ln(5)

    # --- [우측 상단 텍스트 로고 배지 (블랙 원형)] ---
    pdf.set_fill_color(0, 0, 0) # 시크한 블랙 배경 지정
    
    # x=180, y=10 위치에 너비 15, 높이 15의 원형(ellipse)을 그리고 채웁니다('F')
    pdf.ellipse(180, 10, 15, 15, 'F') 

    # 원형 박스 안에 들어갈 텍스트 설정
    pdf.set_font(FONT_BOLD, size=12) # 원형 안에 쏙 들어가도록 폰트 크기 미세 조정
    pdf.set_text_color(255, 255, 255) # 글자색: 하얀색
    
    # 텍스트 셀의 크기와 위치를 원형과 정확히 일치시켜 정중앙에 글자가 오도록 합니다
    pdf.set_xy(180, 10)
    pdf.cell(15, 15, "F&F", align='C')

    # 로고 출력 후 본문 작성을 위해 색상 및 위치 초기화
    pdf.set_text_color(0, 0, 0) 
    pdf.set_xy(10, 30)
    
    # --- [섹션 1: 메타데이터 요약 (회색 배경 박스)] ---
    pdf.set_fill_color(245, 245, 245) # 연한 회색 지정
    pdf.set_font(FONT_REG, size=11)

    ts = record.get('timestamp', '기록 없음')
    file_name = record.get('file', 'Unknown')
    loc = record.get('location', '위치 미상')
    pat = record.get('pattern', 'N/A')
    retry = record.get('retry_count', 0)
    surv = record.get('survival_rate', 0.0)
    execs = record.get('total_execs', 0)
    llm_score = record.get('llm_score', 'N/A')
    llm_reasoning = record.get('llm_reasoning', '평가 사유가 데이터베이스에 없습니다.')
    z3_cond = record.get('z3_condition', '조건 정보 없음')
    diff = record.get('diff', 'Diff 정보 없음')
    
    pat_list = [p.strip() for p in pat.split('+')] if isinstance(pat, str) else [str(pat)]
    
    # 높이 8짜리 셀들에 fill=True를 주어 배경색을 입힙니다.
    pdf.cell(0, 8, f" 주입 일시   : {ts}", ln=True, fill=True)
    pdf.cell(0, 8, f" 타겟 파일   : {file_name} ({loc})", ln=True, fill=True)
    pdf.cell(0, 8, f" 주입 패턴   : {pat_list[0]}", ln=True, fill=True)

    if len(pat_list) > 1:
            for p in pat_list[1:]:
                pdf.cell(0, 8, f"               {p}", ln=True, fill=True)

    pdf.cell(0, 8, f" 주입 재시도 : {retry}회", ln=True, fill=True)
    pdf.cell(0, 8, f" 퍼저 생존율 : {surv}% (총 {execs}회 실행)", ln=True, fill=True)
    pdf.ln(8)
    
    # --- [구분선] ---
    pdf.set_line_width(0.3)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(5)
    
    # --- [섹션 2: Gemini 정성 평가] ---
    pdf.set_font(FONT_REG, size=13)
    pdf.cell(0, 10, f"AI 정성 평가 결과 (Score: {llm_score})", ln=True)
    
    pdf.set_font(FONT_REG, size=11)
    # multi_cell로 긴 평가 사유를 줄바꿈하여 출력합니다.
    pdf.multi_cell(0, 8, f"평가 사유: {llm_reasoning}")
    pdf.ln(5)
    
    # --- [구분선] ---
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(5)

    # --- [섹션 3: 기술 상세 정보 (Z3 & Diff)] ---
    pdf.set_font(FONT_REG, size=13)
    pdf.cell(0, 10, "Z3 SMT Solver Trigger Conditions & Inputs", ln=True)
    
    constraints_list = record.get('constraints', [])
    if constraints_list:
        for c_item in constraints_list:
            loc_str = c_item.get('code_location', 'Unknown')
            expr_str = c_item.get('constraint_expr', 'N/A')
            inp_str = c_item.get('trigger_input', 'N/A')
            
            pdf.set_font(FONT_BOLD, size=10)
            pdf.cell(0, 6, f" Location: {loc_str}", ln=True)
            pdf.set_font(FONT_REG, size=9)
            pdf.multi_cell(0, 5, f"Constraint: {expr_str}")
            pdf.ln(2)
            pdf.multi_cell(0, 5, f"Trigger Input: {inp_str}")
            pdf.ln(4)
    else:
        pdf.set_font(FONT_REG, size=10)
        pdf.multi_cell(0, 6, f"Constraint: {z3_cond}")
        pdf.ln(2)
        pdf.multi_cell(0, 6, f"Trigger Input: {record.get('trigger_input', 'N/A')}")
        pdf.ln(4)
    
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(5)

    # --- [섹션 4: Code Diff (Hunk 배너 가공 버전)] ---
    pdf.set_font(FONT_REG, size=13)
    pdf.set_x(10)
    pdf.cell(pdf.epw, 10, "Code Diff (Unified)")
    pdf.ln(8)
    
    # 소스코드용 폰트 크기 설정
    pdf.set_font(FONT_REG, size=8.5)
    
    hunk_patterns = {}
    current_hunk_line = None
    
    # 1. Gather code lines per hunk
    hunk_lines = {}
    for line in diff.splitlines():
        hunk_match = re.search(r'@@ -(\d+)', line)
        if hunk_match:
            current_hunk_line = hunk_match.group(1)
            hunk_lines[current_hunk_line] = []
        elif current_hunk_line:
            hunk_lines[current_hunk_line].append(line)
            
    # 2. Analyze hunk lines dynamically to resolve specific CWEs
    db_pattern = record.get('pattern', 'Unknown Pattern')
    cwe_candidates = re.findall(r'(CWE-\d+)', db_pattern)
    
    for h_line, lines in hunk_lines.items():
        hunk_patterns[h_line] = set()
        detected = set()
        
        added_lines = [l[1:] for l in lines if l.startswith('+')]
        deleted_lines = [l[1:] for l in lines if l.startswith('-')]
        added_text = "\n".join(added_lines)
        deleted_text = "\n".join(deleted_lines)
        
        # CWE-193 Boundary Condition Error
        if ('<' in deleted_text and '<=' in added_text) or ('<=' in deleted_text and '<' in added_text):
            detected.add('CWE-193')
            
        # CWE-190 Integer Overflow
        if any(('+ 1' in add_line or ' + 1' in add_line) for add_line in added_lines):
            detected.add('CWE-190')
            
        # CWE-476 NULL Pointer Dereference
        if 'nullptr' in added_text:
            detected.add('CWE-476')
            
        # CWE-390 Detection of Error Condition Without Action
        if any(add_line.strip() == '{}' for add_line in added_lines) or '{}' in added_text:
            if len(deleted_lines) > 0 and not any(del_line.strip() == '{}' for del_line in deleted_lines):
                detected.add('CWE-390')
                
        # CWE-401 Memory Leak
        if any(add_line.strip() == ';' for add_line in added_lines) or ';' in added_text:
            if any(('delete' in del_line or 'free' in del_line) for del_line in deleted_lines):
                detected.add('CWE-401')
                
        # CWE-682 Incorrect Calculation
        operators = ['&&', '||', '&', '|', '%', '/', '*']
        for op1 in operators:
            for op2 in operators:
                if op1 != op2:
                    if any(op1 in del_line for del_line in deleted_lines) and any(op2 in add_line for add_line in added_lines):
                        detected.add('CWE-682')

        # CWE-416 Use After Free
        if '/* Forgot to nullify pointer */' in added_text or '/* CWE-416' in added_text:
            detected.add('CWE-416')

        # CWE-125 / CWE-787 Out-of-bounds Access
        if '- 1' in added_text and ('new ' in added_text or 'new ' in deleted_text):
            detected.add('CWE-125')
            detected.add('CWE-787')

        # CWE-457 Uninitialized Variable
        if any(re.search(r'\b(int|short|long|unsigned)\s+\w+\s*;', add_l) for add_l in added_lines):
            detected.add('CWE-457')

        # CWE-369 Divide By Zero
        if '>=' in added_text and '==' in deleted_text:
            detected.add('CWE-369')

        # CWE-835 Infinite Loop (Hang)
        if '+= 2' in added_text or '/* loop increment removed */' in added_text:
            detected.add('CWE-835')

        # CWE-131 Missing sizeof in memcpy
        if 'sizeof' in deleted_text and 'sizeof' not in added_text:
            detected.add('CWE-131')

        # CWE-134 Uncontrolled Format String
        if '"%s"' in deleted_text and '"%s"' not in added_text:
            detected.add('CWE-134')

        # CWE-415 Double Free (Copy-Paste Error)
        if '/* CWE-415' in added_text or '/* missing ptr = nullptr;' in added_text:
            detected.add('CWE-415')
                        
        valid_detected = {c for c in detected if c in cwe_candidates}
        if valid_detected:
            hunk_patterns[h_line] = valid_detected
        else:
            if cwe_candidates:
                hunk_patterns[h_line].add(cwe_candidates[0])
            else:
                hunk_patterns[h_line].add(db_pattern)

    for line in diff.splitlines():
        clean_line = line.replace('\xa0', ' ').replace('\t', '    ')
        
        if clean_line.startswith('+'):
            pdf.set_text_color(40, 167, 69)     # 진한 초록색 (추가)
            display_line = f"  {clean_line}"
            pdf.set_x(10)
            pdf.multi_cell(pdf.epw, 4.5, display_line)
            
        elif clean_line.startswith('-'):
            pdf.set_text_color(220, 53, 69)    # 진한 빨간색 (삭제)
            display_line = f"  {clean_line}"
            pdf.set_x(10)
            pdf.multi_cell(pdf.epw, 4.5, display_line)
            
        elif clean_line.startswith('@@'):
            pdf.ln(3)                          
            
            match = re.search(r'@@ -(\d+)', clean_line)
            if match:
                line_num = match.group(1)
                hunk_banner = f"[ 코드 변경 구간 : Line {line_num} 부근 ]"
                pdf.set_x(10)
                pdf.set_fill_color(243, 235, 250)
                pdf.set_text_color(111, 66, 193)
                pdf.set_font(FONT_BOLD, size=9)
                pdf.cell(pdf.epw, 6, hunk_banner, ln=True, fill=True, align='C')
                pdf.ln(3)
            else:
                hunk_banner = f"[ {clean_line} ]"
                pdf.set_x(10)
                pdf.set_fill_color(243, 235, 250)
                pdf.set_text_color(111, 66, 193)
                pdf.set_font(FONT_BOLD, size=9)
                pdf.cell(pdf.epw, 6, hunk_banner, ln=True, fill=True, align='C')
                pdf.ln(3)
                
            pdf.set_font(FONT_REG, size=8.5)
            
        elif clean_line.startswith('---') or clean_line.startswith('+++'):
            # original, mutated 파일 헤더 텍스트는 리포트 가독성을 위해 과감히 생략합니다.
            continue
            
        else:
            pdf.set_text_color(120, 120, 120)  # 회색 (변화 없는 본문)
            display_line = f"  {clean_line}"
            pdf.set_x(10)
            pdf.multi_cell(pdf.epw, 4.5, display_line)
            
    pdf.set_text_color(0, 0, 0)
    return pdf.output()



def main() -> None:
    """
    FindAndFixMe C++ Migration Dashboard
    """
    st.set_page_config(page_title="FindAndFixMe Dashboard", layout="wide")
    st.title("FindAndFixMe Dashboard")

    tab_pipeline, tab_history = st.tabs(["Run Pipeline", "History Dashboard"])
    
    with tab_pipeline:
        st.markdown("### Automated Mutation Pipeline")
        st.caption("타겟 소스코드를 업로드하거나 Github 레포지토리를 연동하여 퍼징(Fuzzing) 및 결함 주입을 실행합니다.")

        import_type = st.radio("Choose Input Method", ["File Upload", "Import from Github"])
        
        pattern_options = {
            21: "Full Coverage (all 20)",
        }
        st.info("Full Coverage (all 20): corner별로 매칭되는 전 패턴을 자동 주입합니다.")
        selected_pattern_id = 21
        fuzz_seconds = st.number_input(
            "Fuzzing time (seconds)",
            min_value=5, max_value=3600, value=60, step=5,
            help="AFL++ 퍼징 실행 시간. 길수록 희귀 경로 발견율이 올라가지만 파이프라인이 길어집니다."
        )
        
        # 상태 초기화
        if "analysis_result" not in st.session_state:
            st.session_state["analysis_result"] = None
        if "validation_results" not in st.session_state:
            st.session_state["validation_results"] = {} # mutant_id를 키로 가지는 검증 결과 딕셔너리
            
        if import_type == "File Upload":
            target_files = st.file_uploader("Upload Target Sources (`.cpp`, `.h`, `.hpp`, `compile_flags.txt`)", type=["cpp", "h", "hpp", "c", "txt"], accept_multiple_files=True)
            if target_files:
                st.info(f"{len(target_files)} file(s) uploaded.")
                if st.button("Run Full Pipeline", type="primary"):
                    st.session_state["analysis_result"] = None # 이전 결과 초기화
                    st.session_state["validation_results"] = {}
                    st.session_state["injected_nodes"] = set()
                    try:
                        with st.status("Running FindAndFixMe Pipeline...", expanded=True) as status:
                            st.write("Uploading files to server...")
                            files_list = [(f.name, f.getvalue()) for f in target_files]
                            res_upload = upload_targets(files_list)
                            prog_id = res_upload["program_id"]
                            
                            _run_pipeline_ui(prog_id, status, pattern_options, selected_pattern_id, int(fuzz_seconds))
                    except requests.exceptions.HTTPError as e:
                        err_msg = e.response.json().get("detail", str(e)) if e.response else str(e)
                        status.update(label="Pipeline Failed", state="error", expanded=True)
                        st.error(f"Pipeline Error: {err_msg}")
                    except Exception as e:
                        status.update(label="Pipeline Failed", state="error", expanded=True)
                        st.error(f"Pipeline Error: {e}")
                        
        else:
            repo_url = st.text_input("Github Repository URL", placeholder="https://github.com/quantlib/QuantLib.git")
            target_file = st.text_input("Target C++ File Path (Relative)", placeholder="fuzz-test-suite/quantlibtestsuite.cpp")
            
            if repo_url and target_file:
                if st.button("Import and Run Pipeline", type="primary"):
                    st.session_state["analysis_result"] = None # 이전 결과 초기화
                    st.session_state["validation_results"] = {}
                    st.session_state["injected_nodes"] = set()
                    try:
                        with st.status("Running FindAndFixMe Github Pipeline...", expanded=True) as status:
                            st.write("Cloning repo and compiling dependencies in background...")
                            res_upload = upload_github_target(repo_url, target_file)
                            prog_id = res_upload["program_id"]
                            
                            # Wait for the background compilation to finish successfully
                            wait_for_github_import(prog_id)
                            
                            _run_pipeline_ui(prog_id, status, pattern_options, selected_pattern_id, int(fuzz_seconds))
                    except requests.exceptions.HTTPError as e:
                        err_msg = e.response.json().get("detail", str(e)) if e.response else str(e)
                        status.update(label="Github Pipeline Failed", state="error", expanded=True)
                        st.error(f"Github Pipeline Error: {err_msg}")
                    except Exception as e:
                        status.update(label="Github Pipeline Failed", state="error", expanded=True)
                        st.error(f"Github Pipeline Error: {e}")

        # 결과 표시 영역
        if st.session_state["analysis_result"] and st.session_state["analysis_result"].get("status") == "success":
            st.markdown("---")
            
            cc_data = st.session_state["analysis_result"].get("data", {}).get("corner_cases", [])
            tree_data = st.session_state["analysis_result"].get("data", {}).get("tree_data")
            total_traces = st.session_state["analysis_result"].get("data", {}).get("total_traces", 0)
            execs_done = st.session_state["analysis_result"].get("data", {}).get("execs_done", 0)
            
            if tree_data:
                _fz = st.session_state["analysis_result"].get("data", {}).get("fuzz_seconds", int(fuzz_seconds))
                render_trace_tree_and_table(tree_data, cc_data, total_traces, execs_done, fuzz_seconds=_fz)
            
            st.markdown("---")
            st.markdown("### 2. Mutation Analysis & Diff Viewer")
            
            mutations = st.session_state["analysis_result"].get("data", {}).get("mutations", [])
            
            if not mutations:
                st.warning("No mutations were applied.")
            else:
                for idx, mut in enumerate(mutations):
                    if "pattern_id" in mut or "node_id" in mut:
                        st.markdown(f"#### Mutation {idx+1}: {mut.get('pattern_name', 'Unknown Pattern')} (mutant {mut.get('mutant_id')}, node {mut.get('node_id')})")
                        render_diff_viewer(mut.get('original_code', ''), mut.get('mutated_code', ''), mut.get('trigger_input', '') or "")
                    else:
                        st.markdown(f"#### Mutation {idx+1}: {mut.get('pattern_name', 'Unknown Pattern')}")
                        render_diff_viewer(mut.get('original_code', ''), mut.get('mutated_code', ''))

            per_pattern = st.session_state["analysis_result"].get("data", {}).get("per_pattern")
            if per_pattern:
                st.markdown("#### Full Coverage Table (per-pattern)")
                st.dataframe(
                    [{
                        "pattern": f"p{row.get('pattern_id')}: {row.get('pattern_name', '')}",
                        "status": row.get("status", ""),
                        "node": row.get("node_id", ""),
                        "mutant_id": row.get("mutant_id", ""),
                        "reason": row.get("reason", ""),
                    } for row in per_pattern],
                    use_container_width=True,
                    hide_index=True,
                )
            
            st.markdown("---")
            st.markdown("### 2b. Random Control Group (무작위 대조군)")
            st.caption("코너 선택과 무관하게 (node, pattern) 쌍을 균일 무작위로 주입합니다. "
                       "seed가 결과·task JSON에 기록되어 동일 조건 재현이 가능합니다.")
            rc_k = st.number_input("시도 쌍 수 (random_k)", min_value=1, value=20, step=1, key="rc_k")
            rc_seed = st.number_input("random_seed (0 = 자동 생성 후 결과에 기록)", min_value=0, value=0, step=1, key="rc_seed")
            if st.button("Inject Random Control Group", help="무작위 대조군 주입 (is_control=1로 표시)"):
                _pid2 = (st.session_state.get("analysis_result") or {}).get("program_id")
                if not _pid2:
                    st.warning("프로그램 ID를 찾을 수 없습니다. 파이프라인을 먼저 실행하십시오.")
                else:
                    with st.spinner("무작위 대조군 주입 중 (Docker 샌드박스)..."):
                        try:
                            _rs = int(rc_seed) if int(rc_seed) != 0 else None
                            res_rc = inject_all_mutations(_pid2, mode="random", random_k=int(rc_k), random_seed=_rs, wait=True)
                            st.success(f"대조군 주입 완료: frame={res_rc.get('sampling_frame', 'random-function')}, seed={res_rc.get('random_seed')}, "
                                       f"성공 {len(res_rc.get('mutants', []))}/{len(res_rc.get('per_pattern', []))}. History 탭에서 🎲 표시를 확인하세요.")
                        except Exception as e:
                            st.error(f"대조군 주입 실패: {e}")

            st.markdown("---")
            st.markdown("### 3. Verification Tools")
            gemini_api_key = st.text_input(
                "Gemini API Key (manual evaluation only)",
                type="password",
                key="gemini_api_key_input",
                help="우선순위: 입력값(Header) → GEMINI_API_KEY env → 서버 기본값. 비워두면 서버 설정값을 사용합니다.",
            )
            gemini_api_key = (gemini_api_key or "").strip() or None
            col_afl, col_gemini = st.columns(2)
            
            # Blind-only track: replay-validate 제거됨. 검증은 fresh-seed 블라인드 평가만 사용.
            with col_afl:
                if st.button("Trigger Blind Evaluation (Fresh Seeds)", help="Run contamination-free blind differential + rediscovery on fresh CSPRNG seeds"):
                    if not mutations:
                        st.warning("검증할 뮤턴트가 없습니다. 파이프라인을 먼저 실행하십시오.")
                    else:
                        with st.spinner("Docker에서 블라인드 평가 실행 중 (differential + rediscovery)..."):
                            success_count = 0
                            for mut_item in mutations:
                                current_m_id = mut_item.get('mutant_id')
                                if current_m_id:
                                    try:
                                        val_res = blind_evaluate_mutant(current_m_id, fuzz_seconds=int(fuzz_seconds), wait=True)
                                        if current_m_id not in st.session_state["validation_results"]:
                                            st.session_state["validation_results"][current_m_id] = {}
                                        # 딕셔너리 업데이트 (기존 Gemini 데이터 유지)
                                        st.session_state["validation_results"][current_m_id].update(val_res)
                                        success_count += 1
                                    except Exception as e:
                                        st.error(f"Mutant {current_m_id} 블라인드 평가 중 오류 발생: {e}")
                            
                            if success_count > 0:
                                st.success(f"{success_count}개 뮤턴트에 대한 블라인드 평가를 완료했습니다!")
                                st.rerun()

                # [US-RCT] 벌크 검증: 미검증 뮤턴트 전수(또는 seed 고정 표본) 일괄 검증.
                # 개별 검증과 동일 판정식을 재사용하므로 선정 편향을 줄인다.
                bulk_k = st.number_input("Bulk sample size (0 = all unvalidated)", min_value=0, value=0, step=1, key="bulk_k")
                bulk_seed = st.number_input("Bulk sample seed", min_value=0, value=42, step=1, key="bulk_seed")
                if st.button("Validate All Unvalidated (Bulk)", help="미검증 뮤턴트를 일괄 검증합니다. 표본 지정 시 seed가 결과에 기록됩니다."):
                    _pid3 = (st.session_state.get("analysis_result") or {}).get("program_id")
                    if not _pid3:
                        st.warning("프로그램 ID를 찾을 수 없습니다. 파이프라인을 먼저 실행하십시오.")
                    else:
                        with st.spinner("Docker에서 벌크 검증 실행 중... (뮤턴트 수에 따라 수십 분 소요 가능)"):
                            try:
                                _sk = int(bulk_k) if int(bulk_k) > 0 else None
                                bulk_res = validate_all_mutants(_pid3, sample_k=_sk, sample_seed=int(bulk_seed), wait=True, timeout=3600)
                                st.success(f"벌크 검증 완료: {bulk_res.get('n_ok', 0)}/{bulk_res.get('n_total', 0)} "
                                           f"(평균 생존율 {bulk_res.get('mean_survival_rate')}, gate 유효 {bulk_res.get('n_gate_95_valid')}건)")
                                st.rerun()
                            except Exception as e:
                                st.error(f"벌크 검증 실패: {e}")
                if st.button("Rebuild Binaries (harness-aware recompile)", help="원본+뮤턴트 바이너리를 현행 컴파일 로직으로 제자리 재빌드합니다 (libFuzzer 하네스는 stdin-shim 링크). 재빌드된 뮤턴트의 기존 검증값은 무효화됩니다."):
                    _pid4 = (st.session_state.get("analysis_result") or {}).get("program_id")
                    if not _pid4:
                        st.warning("프로그램 ID를 찾을 수 없습니다. 파이프라인을 먼저 실행하십시오.")
                    else:
                        with st.spinner("Docker에서 바이너리 재빌드 중..."):
                            try:
                                rc_res = recompile_program(_pid4, wait=True, timeout=1800)
                                st.success(f"재빌드 완료: {rc_res.get('n_ok', 0)}/{rc_res.get('n_total', 0)} 성공")
                                st.rerun()
                            except Exception as e:
                                st.error(f"재빌드 실패: {e}")

            # 수정 포인트 2: Gemini API 로직 유지 및 데이터 병합 처리
            with col_gemini:
                if st.button("Trigger Gemini API Verification (Manual)", help="Run LLM analysis on mutants"):
                    if not mutations:
                        st.warning("평가할 뮤턴트가 없습니다. 파이프라인을 먼저 실행하십시오.")
                    else:
                        with st.spinner("Gemini 정성 평가 수행 중... (API Key를 확인하세요)"):
                            success_count = 0
                            for mut_item in mutations:
                                current_m_id = mut_item.get('mutant_id')
                                if current_m_id:
                                    try:
                                        res = gemini_evaluate_mutant(current_m_id, api_key=gemini_api_key)
                                        if current_m_id not in st.session_state["validation_results"]:
                                            st.session_state["validation_results"][current_m_id] = {}

                                        score = res.get("llm_score")
                                        # dict.update 병합으로 AFL 지표(survival_rate 등) 보존
                                        st.session_state["validation_results"][current_m_id].update({
                                            "llm_score": f"{int(score)}/10" if score is not None else "N/A",
                                            "llm_rationale": res.get("llm_rationale"),
                                        })
                                        success_count += 1
                                    except Exception as e:
                                        st.error(f"Mutant {current_m_id} Gemini 평가 중 오류 발생: {e}")
                            
                            if success_count > 0:
                                st.success(f"{success_count}개 뮤턴트에 대한 Gemini 정성 평가를 완료했습니다!")
                                st.rerun()

            # 수정 포인트 3: 검증 결과(AFL++ 및 Gemini)를 통합하여 하단에 깔끔하게 표시
            if st.session_state["validation_results"]:
                st.markdown("#### Verification Results")
                for mut_item in mutations:
                    m_id = mut_item.get('mutant_id')
                    res = st.session_state["validation_results"].get(m_id)
                    
                    if res:
                        with st.container(border=True):
                            st.markdown(f"**Mutant {m_id} ({mut_item.get('pattern_name', 'Unknown')})**")
                            
                            if 'survival_rate' in res:
                                st.warning(f"**AFL++ Survival Rate:** {res['survival_rate']:.1f}%")
                                if res.get('output_divergence_rate') is not None:
                                    st.caption(f"Output-only divergence: {res['output_divergence_rate']:.1f}% (same exit code, different stdout)")
                                if res.get('total_runs') is not None:
                                    _src = res.get('input_source', 'afl')
                                    _nr = res.get('total_runs', 0)
                                    _np = res.get('n_pinned', 0)
                                    _nq = res.get('n_queue', 0)
                                    _nk = res.get('killed', 0)
                                    st.caption(f"N={_nr} ({_src}: pinned={_np}, queue={_nq}, killed={_nk})")
                                if res.get('input_source') == 'synthetic':
                                    st.warning("Synthetic inputs (N=5) — not a real AFL corpus. 95% claim NOT valid.")
                                elif res.get('total_runs') is not None and res.get('total_runs', 0) < 100:
                                    st.info("N<100 real AFL inputs — 95% gate NOT valid yet (need N≥100).")
                                if res.get('validated') is False and res.get('detail'):
                                    st.error(f"Not validated: {res.get('detail')}")
                                elif res.get('detail'):
                                    st.caption(f"{res.get('detail')}")
                                
                            if res.get('mode') == 'blind':
                                _diff = res.get('differential', {}) or {}
                                _redis = res.get('rediscovery', {}) or {}
                                _seeds = res.get('seeds', {}) or {}
                                _contam = res.get('contamination_check', {}) or {}
                                st.warning(f"**Blind Survival (fresh):** {_diff.get('survival', 0.0):.1f}% "
                                           f"(diverged {_diff.get('diverged', 0)}/{_diff.get('total', 0)})")
                                _dh = _seeds.get('dir_hash', '') or ''
                                st.caption(f"Fresh seeds: mode={_seeds.get('mode', '?')} "
                                           f"count={_seeds.get('count', 0)} hash={_dh[:12]}…")
                                if _redis.get('found'):
                                    _ttfc = _redis.get('time_to_first_crash_s')
                                    _ttfc_str = f"{_ttfc:.1f}s" if _ttfc is not None else "n/a"
                                    st.error(f"**Blind rediscovery:** crash found "
                                              f"(ttfc={_ttfc:.1f}s, crashes={_redis.get('crashes', 0)})")
                                else:
                                    st.caption("Blind rediscovery: no crash on fresh seeds.")
                                st.caption(f"Contamination check: overlap_bytes={_contam.get('overlap_bytes', 0)}")
                                if 'asan' in res:
                                    _asan = res.get('asan', {}) or {}
                                    if _asan.get('supported') is False:
                                        st.caption(f"ASan lens unsupported: {(_asan.get('note') or '')[:120]}")
                                    else:
                                        st.caption(f"ASan lens: diverged {_asan.get('diverged', 0)}/{_asan.get('total', 0)} "
                                                   f"finding={_asan.get('finding', 'none')}")

                            if 'llm_score' in res:
                                st.success(f"**Gemini AI Score:** {res['llm_score']}")
                                if res.get('llm_rationale'):
                                    st.info(f"**Rationale:** {res['llm_rationale']}")

    with tab_history:
        st.markdown("### Injection History Dashboard")
        st.caption("데이터베이스에 저장된 이전 결함 주입 및 검증 이력을 확인합니다.")

        # [US-RCT/B] 도달 여부 분리 집계 (추가 실행 없이 분석만).
        # reached&survived=진짜 은닉(군 비교 지표), unreached=도달 불가 당연 생존.
        with st.expander("Reached vs Survived (도달 여부 분리 집계)", expanded=False):
            st.caption("검증 입력 집합과 동일한 AFL corpus 선택으로 재계산합니다 (Docker 실행 없음). "
                       "task JSON의 input_hashes와 동등한 결과이며, 구버전 실행분도 재분석됩니다.")
            _def_pid = (st.session_state.get("analysis_result") or {}).get("program_id") or 0
            _rch_pid = st.number_input("program_id", min_value=1, value=int(_def_pid) if _def_pid else 1,
                                       step=1, key="reach_pid")
            if st.button("Compute Reachability Split", key="reach_btn"):
                try:
                    _rch = get_reachability(int(_rch_pid))
                    _val = _rch.get("validation", {}) or {}
                    st.caption(f"검증 입력: source={_val.get('input_source')} "
                               f"N={_val.get('n_inputs')} (DB 매칭 {_val.get('n_known_inputs')}), "
                               f"합집합 함수 { _val.get('n_union_funcs')}개, "
                               f"검증된 뮤턴트 {_rch.get('n_validated')}개")
                    _bkt = _rch.get("buckets", {}) or {}
                    st.table(pd.DataFrame([{"reached_killed": _bkt.get("reached_killed", 0),
                                            "reached_survived(진짜 은닉)": _bkt.get("reached_survived", 0),
                                            "unreached(도달 불가)": _bkt.get("unreached", 0),
                                            "unknown": _bkt.get("unknown", 0)}]))
                    _bf = _rch.get("by_frame", {}) or {}
                    if _bf:
                        st.table(pd.DataFrame(
                            [{"frame": _f,
                              "reached_killed": _v.get("reached_killed", 0),
                              "reached_survived": _v.get("reached_survived", 0),
                              "unreached": _v.get("unreached", 0),
                              "unknown": _v.get("unknown", 0)}
                             for _f, _v in sorted(_bf.items())]))
                    _pm = _rch.get("per_mutant", []) or []
                    if _pm:
                        st.dataframe(pd.DataFrame(_pm), use_container_width=True, hide_index=True)
                    st.caption(_rch.get("note", ""))
                except Exception as e:
                    st.error(f"도달 집계 실패: {e}")

        # [US-INTUIT] Seeker 스위트 (찾는 쪽 입력 분포 명세 + 커버리지 요약).
        # 코너 정의의 일부이므로 History에 함께 기록/표시한다.
        with st.expander("Seeker Suite (찾는 쪽 입력 분포)", expanded=False):
            st.caption("seeker_<id>/ = repo 수확물 + 고정 스모크. "
                       "이 스위트가 안 밟는 줄이 직관 코너의 정의다.")
            _def_pid = (st.session_state.get("analysis_result") or {}).get("program_id") or 0
            _sk_pid = st.number_input("program_id", min_value=1, value=int(_def_pid) if _def_pid else 1,
                                      step=1, key="seeker_pid")
            _sk_col1, _sk_col2 = st.columns(2)
            with _sk_col1:
                if st.button("Materialize Seeker", key="seeker_build_btn"):
                    try:
                        _sk = build_seeker_suite(int(_sk_pid))
                        st.success(f"seeker 구체화: repo={_sk.get('manifest', {}).get('sources', {}).get('repo', '?')}, "
                                   f"smoke={_sk.get('manifest', {}).get('sources', {}).get('smoke', '?')}, "
                                   f"feeding={_sk.get('manifest', {}).get('feeding', '?')}")
                        st.rerun()
                    except Exception as e:
                        st.error(f"seeker 구체화 실패: {e}")
            with _sk_col2:
                if st.button("Coverage Map", key="seeker_cov_btn"):
                    try:
                        _cov = build_seeker_coverage(int(_sk_pid), wait=True, timeout=1800)
                        st.success(f"커버리지: 입력 {_cov.get('n_inputs', '?')}개, "
                                   f"합집합 {_cov.get('union_lines', '?')}줄")
                        st.rerun()
                    except Exception as e:
                        st.error(f"커버리지 수집 실패: {e}")
            try:
                _skr = get_seeker_suite(int(_sk_pid))
                _man = _skr.get("manifest", {}) or {}
                st.caption(f"seeker dir: `{_man.get('dir', '')}` | feeding={_man.get('feeding', '?')} | "
                           f"repo={(_man.get('sources', {}) or {}).get('repo', 0)}, "
                           f"smoke={(_man.get('sources', {}) or {}).get('smoke', 0)}")
                _covs = _skr.get("coverage")
                if _covs:
                    _top = _covs.get("top_uncovered", []) or []
                    st.caption(f"합집합 {_covs.get('union_lines', '?')}/{_covs.get('exec_lines', '?')}줄 "
                               f"(feed={_covs.get('feed_mode', '?')})")
                    if _top:
                        st.table(pd.DataFrame(_top))
                else:
                    st.info("커버리지 없음 — Coverage Map을 실행하세요.")
            except Exception as e:
                st.info(f"seeker 없음: {e} — Materialize Seeker를 먼저 실행하세요.")

        try:
            db_records = get_history()
        except Exception as e:
            st.error(f"Failed to fetch history from database: {e}")
            db_records = []

        if not db_records:
            st.info("데이터베이스에 결함 주입 이력이 없습니다. 파이프라인을 먼저 실행해 주세요.")
        else:
            df = pd.DataFrame(db_records)

            def format_pattern_list(x):
                if not isinstance(x, str):
                    return []
                
                # 원본 패턴 리스트
                p_list = [p.strip() for p in x.split('+')]
                
                # 패턴이 2개를 초과하면, 앞의 2개만 남기고 요약 배지를 추가합니다.
                if len(p_list) > 2:
                    return p_list[:2] + [f"... (+{len(p_list)-2} more)"]
                return p_list
        
            # 데이터프레임에 적용
            if "pattern" in df.columns:
                df["pattern_list"] = df["pattern"].apply(format_pattern_list)

            desired_columns = ["timestamp", "file", "pattern_list", "survival_rate", "llm_score", "retry_count"]
            display_columns = [col for col in desired_columns if col in df.columns]
            
            # 2. Master View (상단 요약 표)
            st.markdown("##### Execution Records")
            event = st.dataframe(
                df[display_columns],
                use_container_width=True,
                on_select="rerun",
                selection_mode="single-row",
                hide_index=True,
                key="history_master_table",
                column_config={
                    "pattern_list": st.column_config.ListColumn("Injected Patterns", width="large"),
                }
            )

            # 3. Detail View (하단 상세 정보 렌더링)
            selected_rows = event.selection.rows
            if selected_rows:
                selected_idx = selected_rows[0]
                selected_record = db_records[selected_idx]

                st.markdown(f"#### 세부 분석 결과: `{selected_record.get('file', 'Unknown')}`")
                if selected_record.get("is_control"):
                    _frame = selected_record.get("sampling_frame") or "random-corner"
                    st.caption(f"🎲 CONTROL (무작위 대조군, frame={_frame} — 코너 선택과 무관하게 주입)")
                if selected_record.get("injected_func"):
                    st.caption(f"주입 함수: `{selected_record.get('injected_func')}`")

                col1, col2, col3 = st.columns(3)
                with col1:
                    st.caption("**Injected Patterns**")
                    raw_pattern = selected_record.get('pattern', 'N/A')
                    
                    if raw_pattern != 'N/A':
                        pattern_list = [p.strip() for p in raw_pattern.split('+')]
                        
                        # 핵심: st.expander를 사용해 드롭다운 토글을 만듭니다.
                        # expanded=False 로 두면 기본적으로 접혀 있어서 세 단의 높이가 예쁘게 맞습니다.
                        with st.expander(f"{len(pattern_list)} Injected Patterns", expanded=False):
                            for p in pattern_list:
                                st.code(p, language="plaintext")
                    else:
                        st.info("N/A")
                with col2:
                    st.caption("**Survival Rate**")
                    st.warning(f"**Survival Rate:** {selected_record.get('survival_rate', 0.0):.1f}%")
                with col3:
                    st.caption("**Gemini AI Score**")
                    llm_score_val = selected_record.get('llm_score', 'N/A')
                    st.success(f"**Gemini AI Score:** {llm_score_val}")
                    
                    if st.button("Trigger Gemini API", key=f"gemini_eval_hist_{selected_record.get('id')}"):
                        with st.spinner("Gemini 정성 평가 수행 중..."):
                            try:
                                hist_key = (st.session_state.get("gemini_api_key_input") or "").strip() or None
                                res = gemini_evaluate_mutant(selected_record.get('id'), api_key=hist_key)
                                st.success(f"평가 완료! 점수: {res.get('llm_score')}/10")
                                st.rerun()
                            except Exception as e:
                                st.error(f"Gemini 평가 실패: {e}")

                _bs = selected_record.get('blind_survival')
                if _bs is not None:
                    _bd = selected_record.get('blind_diverged')
                    _bf = selected_record.get('blind_found')
                    _bt = selected_record.get('blind_ttfc')
                    _bh = selected_record.get('blind_seed_hash') or ''
                    _bt_str = f"{_bt:.1f}s" if _bt is not None else "n/a"
                    st.caption(f"Blind: survival_fresh={_bs:.1f}% diverged={_bd} "
                               f"rediscovery_found={_bf} ttfc={_bt_str} seed_hash={_bh[:12]}…")
                if selected_record.get('asan_diverged') is not None or selected_record.get('asan_finding'):
                    _ad = selected_record.get('asan_diverged')
                    _af = selected_record.get('asan_finding') or 'none'
                    st.caption(f"ASan lens: diverged={_ad} finding={_af}")

                llm_reasoning_val = selected_record.get('llm_reasoning', '평가 대기 중 또는 점수 없음')
                if llm_reasoning_val and llm_reasoning_val != '평가 대기 중 또는 점수 없음':
                    st.info(f"**Gemini AI Rationale:** {llm_reasoning_val}")

                st.markdown("##### Z3 SMT Solver Trigger Conditions & Inputs")
                constraints = selected_record.get('constraints', [])
                if constraints:
                    for idx, c_item in enumerate(constraints):
                        with st.expander(f"Location: `{c_item.get('code_location', 'Unknown')}`", expanded=True):
                            st.caption("**Z3 Path Condition**")
                            st.code(c_item.get('constraint_expr', 'N/A'), language="lisp")
                            st.caption("**Trigger Input (PoC)**")
                            st.code(c_item.get('trigger_input', 'N/A'), language="plaintext")
                else:
                    st.code(selected_record.get('z3_condition', '조건 정보 없음'), language="lisp")
                    st.code(selected_record.get('trigger_input', 'N/A'), language="plaintext")

                st.markdown("##### Code Diff (Side-by-Side)")
                
                raw_diff = selected_record.get('diff', '')
                if raw_diff:
                    render_rich_diff_viewer(raw_diff)
                else:
                    st.info("표시할 Diff 데이터가 없습니다.")
                
                pdf_bytes = create_pdf_report(selected_record)
            
                st.download_button(
                    label="Export to PDF (다운로드)",
                    data=bytes(pdf_bytes),
                    file_name=f"FindAndFixMe_Report_{selected_record.get('id', 'Unknown')}.pdf",
                    mime="application/pdf",
                    type="primary"
                )
                
            else:
                st.info("위 표에서 행을 클릭하면 상세한 트리거 조건과 Code Diff를 확인할 수 있습니다.")

if __name__ == "__main__":
    main()
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <map>
#include <future>
#include <chrono>
#include <cstdio>

#include "clang/AST/ASTConsumer.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendAction.h"
#include "clang/Rewrite/Core/Rewriter.h"
#include "clang/Tooling/Tooling.h"
#include "clang/Tooling/CommonOptionsParser.h"
#include "clang/ASTMatchers/ASTMatchFinder.h"
#include "clang/ASTMatchers/ASTMatchers.h"
#include "llvm/Support/raw_ostream.h"

using namespace clang;
using namespace clang::tooling;
using namespace clang::ast_matchers;

static llvm::cl::OptionCategory FindAndFixMeCategory("FindAndFixMe Options");

// [T10] 주입할 패턴 ID (CLI --pattern-id 옵션으로 지정)
static llvm::cl::opt<int> PatternId(
    "pattern-id",
    llvm::cl::desc("결함 주입 패턴 ID (0=all, 1~20)"),
    llvm::cl::init(0),  // 0 = 모든 패턴 적용
    llvm::cl::cat(FindAndFixMeCategory)
);

// Target function for localized injection
static llvm::cl::opt<std::string> TargetFunc(
    "target-func",
    llvm::cl::desc("Target function for injection (empty = everywhere)"),
    llvm::cl::init(""),
    llvm::cl::cat(FindAndFixMeCategory)
);

// [T8] ClangTool 실행 타임아웃 (초)
static llvm::cl::opt<int> AstTimeout(
    "ast-timeout",
    llvm::cl::desc("AST 파싱 타임아웃 (초, 기본 30)"),
    llvm::cl::init(30),
    llvm::cl::cat(FindAndFixMeCategory)
);

// ─────────────────────────────────────────────────────────────────────────────
// [T10] 패턴 레지스트리: ID → 이름 매핑
// ─────────────────────────────────────────────────────────────────────────────
static const std::map<int, std::string> PATTERN_REGISTRY = {
    {1, "CWE-190 Integer Overflow"},
    {2, "CWE-193 Boundary Condition Error"},
    {3, "CWE-390 Detection of Error Condition Without Action"},
    {4, "CWE-401 Memory Leak"},
    {5, "CWE-476 NULL Pointer Dereference"},
    {6, "CWE-682 Incorrect Calculation"},
    {7, "CWE-416 Use After Free (UAF)"},
    {8, "CWE-125/787 Out-of-bounds Access"},
    {9, "CWE-457 Uninitialized Variable"},
    {10, "CWE-369 Divide By Zero"},
    {11, "CWE-835 Infinite Loop (Hang)"},
    {12, "CWE-131 Missing sizeof in memcpy"},
    {13, "CWE-134 Uncontrolled Format String"},
    {14, "CWE-415 Double Free (Copy-Paste Error)"},
    {15, "CWE-484 Omitted Break Statement in Switch"},
    {16, "CWE-676 Use of Potentially Dangerous Function (strncpy -> strcpy)"},
    {17, "CWE-482 Comparing instead of Assigning"},
    {18, "CWE-481 Assigning instead of Comparing (in Condition)"},
    {19, "CWE-772 Missing Release of Resource (File Descriptor Leak)"},
    {20, "CWE-170 Improper Null Termination"},
};

// JSON 이스케이프 헬퍼
std::string escapeJSON(const std::string& input) {
    std::string output;
    for (char c : input) {
        if      (c == '"')  output += "\\\"";
        else if (c == '\\') output += "\\\\";
        else if (c == '\b') output += "\\b";
        else if (c == '\f') output += "\\f";
        else if (c == '\n') output += "\\n";
        else if (c == '\r') output += "\\r";
        else if (c == '\t') output += "\\t";
        else if (static_cast<unsigned char>(c) < 0x20) {
            char buf[7];
            std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned char>(c));
            output += buf;
        }
        else                output += c;
    }
    return output;
}

struct MutationResult {
    int    pattern_id;
    std::string pattern_name;
    std::string status;
};

class FaultInjectionCallback : public MatchFinder::MatchCallback {
public:
    FaultInjectionCallback(Rewriter& R, std::vector<MutationResult>& log, int targetPatternId)
        : Rewrite(R), mutations_log(log), targetPatternId(targetPatternId) {}

    void setContext(ASTContext* C) { Context = C; }

    std::string getExprString(const Expr* E) {
        if (!E || !Context) return "";
        SourceRange sr = E->getSourceRange();
        return Lexer::getSourceText(CharSourceRange::getTokenRange(sr), Context->getSourceManager(), Context->getLangOpts()).str();
    }

    void run(const MatchFinder::MatchResult& Result) override {
        // [New] Check TargetFunc filter
        if (!TargetFunc.empty()) {
            if (const FunctionDecl* FD = Result.Nodes.getNodeAs<FunctionDecl>("parent_func")) {
                if (FD->getNameAsString() != TargetFunc) {
                    return; // Skip if not inside the target function
                }
            } else {
                return; // Skip if no parent_func bound
            }
        }

        // ── [T10] CWE-190: 정수 오버플로우 (타입 캐스팅 축소) 주입 ──────────────────────
        if (targetPatternId == 0 || targetPatternId == 1) {
            // 위 Step 1에서 수정한 바인딩 이름("cwe190_mul")으로 노드를 가져옵니다.
            if (const BinaryOperator* BinOp =
                    Result.Nodes.getNodeAs<clang::BinaryOperator>("cwe190")) {
                
                // 연산자가 곱셈(BO_Mul) 또는 복합곱셈대입(BO_MulAssign)인지 확인
                if (BinOp->getOpcode() == BO_Mul || BinOp->getOpcode() == BO_MulAssign) {
                    std::string lhs = getExprString(BinOp->getLHS());
                    std::string rhs = getExprString(BinOp->getRHS());

                    if (!lhs.empty() && !rhs.empty()) {
                        // 기존의 "A * B" 연산 전체를 "(short)(A * B)" 형태로 강제 캐스팅
                        // 메모리 할당 크기 등을 계산할 때 값이 잘려나가 음수가 되거나 작아지게 만듦
                        // "*=" 복합대입은 저장 의미 보존을 위해 "x = (short)(x * y)" 형태로 전개
                        std::string mutatedExpr = (BinOp->getOpcode() == BO_MulAssign)
                            ? (lhs + " = (short)(" + lhs + " * " + rhs + ")")
                            : ("(short)(" + lhs + " * " + rhs + ")");
                        
                        Rewrite.ReplaceText(
                            BinOp->getSourceRange(),
                            mutatedExpr
                        );
                        
                        mutations_log.push_back({1, "CWE-190 Integer Overflow (Truncation)", "injected"});
                    }
                }
            }
        }

        // ── [T10] CWE-193: 루프 언더-이터레이션 (마지막 원소 처리 누락) ─────────────
        // RHS만 '(RHS) - 1'로 교체하여 좌항 및 루프 구문 손상 방지
        if (targetPatternId == 0 || targetPatternId == 2) {
            if (const BinaryOperator* BinOp =
                    Result.Nodes.getNodeAs<clang::BinaryOperator>("cwe193")) {
                if (BinOp->getOpcode() == BO_LT || BinOp->getOpcode() == BO_LE ||
                    BinOp->getOpcode() == BO_NE) {
                    if (const Expr* RHS = BinOp->getRHS()) {
                        std::string rhs = getExprString(RHS);
                        if (!rhs.empty()) {
                            Rewrite.ReplaceText(RHS->getSourceRange(), "(" + rhs + ") - 1");
                            mutations_log.push_back({2, "CWE-193 Boundary Condition Error (Under-iteration)", "injected"});
                        }
                    }
                }
            }
        }

        // ── [교묘한 버전] CWE-390: 예외 처리 누락 (throw 무력화) ───────────
        if (targetPatternId == 0 || targetPatternId == 3) {
            if (const CXXThrowExpr* ThrowExpr = Result.Nodes.getNodeAs<CXXThrowExpr>("cwe390_throw")) {
                Rewrite.ReplaceText(ThrowExpr->getSourceRange(), "/* throw ignored for debugging */");
                mutations_log.push_back({3, "CWE-390 Detection of Error Condition Without Action (Throw Ignored)", "injected"});
            }
        }
        
        // ── CWE-401: 메모리 누수 ───────────────────────────
        if (targetPatternId == 0 || targetPatternId == 4) {
            if (const CXXDeleteExpr* DelExpr = Result.Nodes.getNodeAs<CXXDeleteExpr>("cwe401_delete")) {
                std::string ptrName = getExprString(DelExpr->getArgument());
                corrupted_pointers.insert(ptrName);
                Rewrite.ReplaceText(DelExpr->getSourceRange(), "/* CWE-401: delete skipped */");
                mutations_log.push_back({4, "CWE-401 Memory Leak", "injected"});
            }
            else if (const CallExpr* FreeCall = Result.Nodes.getNodeAs<CallExpr>("cwe401_free")) {
                std::string ptrName = getExprString(FreeCall->getArg(0));
                corrupted_pointers.insert(ptrName);
                Rewrite.ReplaceText(FreeCall->getSourceRange(), "/* CWE-401: free skipped */");
                mutations_log.push_back({4, "CWE-401 Memory Leak", "injected"});
            }
        }

        // ── [교묘한 버전] CWE-476: NULL 포인터 역참조 (방어 로직 반전) ───────────
        if (targetPatternId == 0 || targetPatternId == 5) {
            if (const BinaryOperator* BinOp = Result.Nodes.getNodeAs<BinaryOperator>("cwe476_cond")) {
                if (BinOp->getOpcode() == BO_EQ) {
                    Rewrite.ReplaceText(BinOp->getOperatorLoc(), 2, "!=");
                } else if (BinOp->getOpcode() == BO_NE) {
                    Rewrite.ReplaceText(BinOp->getOperatorLoc(), 2, "==");
                }
                mutations_log.push_back({5, "CWE-476 NULL Pointer Dereference (Inverted Logic)", "injected"});
            }
            // 'if (!ptr)' (포인터-typed 피연산자의 논리부정) → '!' 제거로 반전
            if (const UnaryOperator* NotOp = Result.Nodes.getNodeAs<UnaryOperator>("cwe476_not")) {
                Rewrite.ReplaceText(SourceRange(NotOp->getOperatorLoc(),
                                                NotOp->getOperatorLoc()),
                                    "");
                mutations_log.push_back({5, "CWE-476 NULL Pointer Dereference (Inverted Logic)", "injected"});
            }
        }

        // ── CWE-682: 논리/비트 연산자 혼동 (크래시 없는 시맨틱 오류만) ──────────────
        if (targetPatternId == 0 || targetPatternId == 6) {
            if (const BinaryOperator* BinOp = Result.Nodes.getNodeAs<BinaryOperator>("cwe682")) {
                std::string rep = "";
                unsigned opLen = BinOp->getOpcodeStr().size();
                if      (BinOp->getOpcode() == BO_LAnd) { rep = "&";  }  // && → &
                else if (BinOp->getOpcode() == BO_LOr)  { rep = "|";  }  // || → |
                else if (BinOp->getOpcode() == BO_And)  { rep = "&&"; }  // & → &&
                else if (BinOp->getOpcode() == BO_Or)   { rep = "||"; }  // | → ||

                if (!rep.empty()) {
                    Rewrite.ReplaceText(BinOp->getOperatorLoc(), opLen, rep);
                    mutations_log.push_back({6, "CWE-682 Incorrect Calculation (Logic/Bitwise Swap)", "injected"});
                }
            }
        }

        // ── [자연스러운 버전] CWE-416: Use After Free (Dangling Pointer 유발) ──────────
        if (targetPatternId == 0 || targetPatternId == 7) {
            if (const BinaryOperator* NullAssign = Result.Nodes.getNodeAs<BinaryOperator>("cwe416_null_assign")) {
                std::string ptrName = getExprString(NullAssign->getLHS());
                if (corrupted_pointers.find(ptrName) != corrupted_pointers.end()) {
                    return; // 이미 오염된 포인터면 주입 생략
                }

                Rewrite.ReplaceText(NullAssign->getSourceRange(), "/* Forgot to nullify pointer */");
                mutations_log.push_back({7, "CWE-416 Use After Free (Missing Null Assignment)", "injected"});
            }
            if (const VarDecl* NullInit = Result.Nodes.getNodeAs<VarDecl>("cwe416_null_assign")) {
                std::string varName = NullInit->getNameAsString();
                if (corrupted_pointers.find(varName) != corrupted_pointers.end()) {
                    return; // 이미 오염된 포인터면 주입 생략
                }
                if (const Expr* Init = NullInit->getInit()) {
                    Rewrite.ReplaceText(Init->getSourceRange(),
                        "/* Forgot to nullify pointer */ (decltype(" + varName + "))0xDEADBEEF");
                    mutations_log.push_back({7, "CWE-416 Use After Free (Missing Null Assignment)", "injected"});
                }
            }
        }

        // ── [수정] CWE-125/787: OOB (할당 크기 축소) 주입 ───────────────────
        if (targetPatternId == 0 || targetPatternId == 8) {
            if (const CXXNewExpr* NewExpr = Result.Nodes.getNodeAs<CXXNewExpr>("cwe_oob_alloc")) {
                if (const Expr* ArraySizeExpr = NewExpr->getArraySize().value_or(nullptr)) {
                    std::string sizeStr = getExprString(ArraySizeExpr);
                    if (!sizeStr.empty()) {
                        std::string mutatedSize = "(" + sizeStr + ") - 1";
                        Rewrite.ReplaceText(ArraySizeExpr->getSourceRange(), mutatedSize);
                        mutations_log.push_back({8, "CWE-125/787 OOB (Buffer Under-allocation)", "injected"});
                    }
                }
            }
            // malloc(size) → malloc((size) - 1): new[] 와 동일한 축소 결함
            if (const CallExpr* MallocCall = Result.Nodes.getNodeAs<CallExpr>("cwe_oob_malloc")) {
                if (MallocCall->getNumArgs() >= 1) {
                    std::string sizeStr = getExprString(MallocCall->getArg(0));
                    if (!sizeStr.empty()) {
                        std::string mutatedSize = "(" + sizeStr + ") - 1";
                        Rewrite.ReplaceText(MallocCall->getArg(0)->getSourceRange(), mutatedSize);
                        mutations_log.push_back({8, "CWE-125/787 OOB (Buffer Under-allocation)", "injected"});
                    }
                }
            }
        }

        // ── [교묘한 버전] CWE-457: 초기화 누락 주입 (쓰레기값 시뮬레이션) ───
        if (targetPatternId == 0 || targetPatternId == 9) {
            if (const VarDecl* VD = Result.Nodes.getNodeAs<VarDecl>("cwe457_decl")) {
                if (const Expr* Init = VD->getInit()) {
                    // 초기화 표현식 '0'을 쓰레기값(Garbage value)으로 치환
                    Rewrite.ReplaceText(Init->getSourceRange(), "(int)0xCCCCCCCC");
                    mutations_log.push_back({9, "CWE-457 Uninitialized Variable (Garbage Value)", "injected"});
                }
            }
        }

        // ── [수정] CWE-369: 0으로 나누기 (방어 조건 확장) 주입 ──────────
        if (targetPatternId == 0 || targetPatternId == 10) {
            if (const BinaryOperator* CondOp = Result.Nodes.getNodeAs<BinaryOperator>("cwe369_cond")) {
                Rewrite.ReplaceText(CondOp->getOperatorLoc(), 2, ">=");
                mutations_log.push_back({10, "CWE-369 Divide By Zero (Guard Over-broadening)", "injected"});
            }
        }

        // ── [수정] CWE-835: 루프 스킵 주입 (증감식 2배속) ──────────
        if (targetPatternId == 0 || targetPatternId == 11) {
            if (const Expr* IncExpr = Result.Nodes.getNodeAs<Expr>("cwe835_inc")) {
                std::string incStr = getExprString(IncExpr);
                if (!incStr.empty()) {
                    std::string varName = incStr;
                    if (varName.size() >= 2 && varName.substr(varName.size()-2) == "++")
                        varName = varName.substr(0, varName.size()-2);
                    else if (varName.size() >= 2 && varName.substr(0, 2) == "++")
                        varName = varName.substr(2);
                    while (!varName.empty() && varName[0] == ' ') varName = varName.substr(1);
                    while (!varName.empty() && varName.back() == ' ') varName.pop_back();

                    std::string replacement = varName.empty() ? incStr + ", " + incStr : varName + " += 2";
                    Rewrite.ReplaceText(IncExpr->getSourceRange(), replacement);
                    mutations_log.push_back({11, "CWE-835 Loop Skip (Step-2 Increment)", "injected"});
                }
            }
        }

        // ── [검증 완료] CWE-131: 메모리 복사 크기 오류 주입 ───────────────────────
        if (targetPatternId == 0 || targetPatternId == 12) {
            if (const BinaryOperator* BinOp = Result.Nodes.getNodeAs<BinaryOperator>("cwe131_binop")) {
                std::string lhsStr = getExprString(BinOp->getLHS());
                std::string rhsStr = getExprString(BinOp->getRHS());
                if (rhsStr.find("sizeof") != std::string::npos) {
                    Rewrite.ReplaceText(BinOp->getSourceRange(), lhsStr);
                    mutations_log.push_back({12, "CWE-131 Missing sizeof in memcpy", "injected"});
                } else if (lhsStr.find("sizeof") != std::string::npos) {
                    Rewrite.ReplaceText(BinOp->getSourceRange(), rhsStr);
                    mutations_log.push_back({12, "CWE-131 Missing sizeof in memcpy", "injected"});
                }
            }
        }

        // ── [검증 완료] CWE-134: 통제되지 않은 포맷 스트링 주입 ──────────
        if (targetPatternId == 0 || targetPatternId == 13) {
            if (const CallExpr* Call = Result.Nodes.getNodeAs<CallExpr>("cwe134_call")) {
                const FunctionDecl* FD = Call->getDirectCallee();
                if (!FD)
                    return;
                std::string fname = FD->getNameAsString();
                unsigned fmtIdx = 0;
                if (fname == "fprintf" || fname == "sprintf")
                    fmtIdx = 1;
                else if (fname == "snprintf")
                    fmtIdx = 2;
                if (Call->getNumArgs() <= fmtIdx + 1)
                    return;
                const Expr* FmtArg = Call->getArg(fmtIdx)->IgnoreParenImpCasts();
                if (!isa<StringLiteral>(FmtArg))
                    return;
                const Expr* NextArg = Call->getArg(fmtIdx + 1);
                if (!NextArg->getType()->isPointerType())
                    return;
                SourceLocation Start = Call->getArg(fmtIdx)->getSourceRange().getBegin();
                SourceLocation End = NextArg->getSourceRange().getBegin();
                Rewrite.ReplaceText(CharSourceRange::getCharRange(Start, End), "");
                mutations_log.push_back({13, "CWE-134 Uncontrolled Format String", "injected"});
            }
        }

        // ── [수정] CWE-415: Null-After-Free 누락 주입 ──────────
        if (targetPatternId == 0 || targetPatternId == 14) {
            if (const CXXDeleteExpr* DelExpr = Result.Nodes.getNodeAs<CXXDeleteExpr>("cwe415_delete")) {
                std::string ptrName = getExprString(DelExpr->getArgument());
                if (corrupted_pointers.find(ptrName) == corrupted_pointers.end()) {
                    corrupted_pointers.insert(ptrName);
                    std::string delStr = getExprString(DelExpr);
                    if (!delStr.empty()) {
                        Rewrite.ReplaceText(DelExpr->getSourceRange(),
                                            delStr + " /* CWE-415: dangling */");
                        mutations_log.push_back({14, "CWE-415 Double Free (Missing nullptr Reset)", "injected"});
                    }
                }
            }
        }

        // ── [추가] CWE-484: Switch break 누락 (Fallthrough) 주입 ──────────
        if (targetPatternId == 0 || targetPatternId == 15) {
            if (const BreakStmt* Break = Result.Nodes.getNodeAs<BreakStmt>("cwe484_break")) {
                Rewrite.ReplaceText(Break->getSourceRange(), "/* break omitted (fallthrough) */");
                mutations_log.push_back({15, "CWE-484 Omitted Break in Switch", "injected"});
            }
        }

        // ── [추가] CWE-676: strncpy/strncat → strcpy/strcat (위험 함수) 주입 ──────────
        if (targetPatternId == 0 || targetPatternId == 16) {
            if (const CallExpr* Call = Result.Nodes.getNodeAs<CallExpr>("cwe676_call")) {
                if (Call->getNumArgs() >= 2) {
                    std::string destStr = getExprString(Call->getArg(0));
                    std::string srcStr = getExprString(Call->getArg(1));
                    if (!destStr.empty() && !srcStr.empty()) {
                        const FunctionDecl* FD = Call->getDirectCallee();
                        std::string cname = FD ? FD->getNameAsString() : "strncpy";
                        std::string safe = (cname == "strncat") ? "strcat" : "strcpy";
                        std::string mutatedCall = safe + "(" + destStr + ", " + srcStr + ")";
                        Rewrite.ReplaceText(Call->getSourceRange(), mutatedCall);
                        mutations_log.push_back({16, "CWE-676 Dangerous Function (strncpy -> strcpy)", "injected"});
                    }
                }
            }
        }

        // ── [추가] CWE-482: 할당(=) → 비교(==) 오타 주입 ──────────
        if (targetPatternId == 0 || targetPatternId == 17) {
            if (const BinaryOperator* BinOp = Result.Nodes.getNodeAs<BinaryOperator>("cwe482_assign")) {
                Rewrite.ReplaceText(BinOp->getOperatorLoc(), 1, "==");
                mutations_log.push_back({17, "CWE-482 Comparing instead of Assigning", "injected"});
            }
        }

        // ── [추가] CWE-481: 조건식 비교(==) → 할당(=) 주입 ──────────
        if (targetPatternId == 0 || targetPatternId == 18) {
            if (const BinaryOperator* CondOp = Result.Nodes.getNodeAs<BinaryOperator>("cwe481_cond")) {
                Rewrite.ReplaceText(CondOp->getOperatorLoc(), 2, "=");
                mutations_log.push_back({18, "CWE-481 Assigning instead of Comparing", "injected"});
            }
        }

        // ── [추가] CWE-772: 자원 해제(fclose/close) 누락 주입 ──────────
        if (targetPatternId == 0 || targetPatternId == 19) {
            if (const CallExpr* Call = Result.Nodes.getNodeAs<CallExpr>("cwe772_call")) {
                Rewrite.ReplaceText(Call->getSourceRange(), "/* fclose omitted */");
                mutations_log.push_back({19, "CWE-772 Missing Release of Resource", "injected"});
            }
        }

        // ── [추가] CWE-170: 널 종료(buf[i] = '\0') 누락 주입 ──────────
        if (targetPatternId == 0 || targetPatternId == 20) {
            if (const BinaryOperator* NullTerm = Result.Nodes.getNodeAs<BinaryOperator>("cwe170_nullterm")) {
                Rewrite.ReplaceText(NullTerm->getSourceRange(), "/* null termination omitted */");
                mutations_log.push_back({20, "CWE-170 Improper Null Termination", "injected"});
            }
        }

    }

private:
    Rewriter& Rewrite;
    std::vector<MutationResult>& mutations_log;
    ASTContext* Context = nullptr;
    int targetPatternId;

    // 마스킹 방지를 위한 블랙리스트 추가
    std::set<std::string> corrupted_pointers;
};

// ─────────────────────────────────────────────────────────────────────────────
// ASTConsumer — 매처 등록
// ─────────────────────────────────────────────────────────────────────────────
class MyASTConsumer : public ASTConsumer {
public:
    MyASTConsumer(Rewriter& R, std::vector<MutationResult>& log, int patternId)
        : Callback(R, log, patternId) {

        bool all = (patternId == 0);

        if (all || patternId == 1) {
            Finder.addMatcher(
                binaryOperator(isExpansionInMainFile(),
                               hasAnyOperatorName("*", "*="),
                               hasAncestor(declStmt()), // 선언문 내부의 곱셈만 타겟팅 (추가)
                               hasAncestor(functionDecl().bind("parent_func"))).bind("cwe190"), // 바인딩 이름 수정 반영
                &Callback);
        }

        if (all || patternId == 2) {
            Finder.addMatcher(
                binaryOperator(isExpansionInMainFile(),
                               anyOf(hasOperatorName("<"), hasOperatorName("<=")),
                               hasParent(forStmt(hasAncestor(functionDecl().bind("parent_func"))))).bind("cwe193"),
                &Callback);
            Finder.addMatcher(
                binaryOperator(isExpansionInMainFile(),
                               anyOf(hasOperatorName("<"), hasOperatorName("<=")),
                               hasParent(whileStmt(hasAncestor(functionDecl().bind("parent_func"))))).bind("cwe193"),
                &Callback);
            Finder.addMatcher(
                binaryOperator(isExpansionInMainFile(),
                               hasOperatorName("!="),
                               hasParent(forStmt(hasAncestor(functionDecl().bind("parent_func"))))).bind("cwe193"),
                &Callback);
        }

        // ── [교묘한 버전] CWE-390: 예외 처리 누락 (throw 문 찾기) ───────────
        if (all || patternId == 3) {
            Finder.addMatcher(
                cxxThrowExpr(isExpansionInMainFile(),
                             hasAncestor(functionDecl().bind("parent_func"))).bind("cwe390_throw"),
                &Callback);
        }

        if (all || patternId == 4) {
            Finder.addMatcher(
                cxxDeleteExpr(isExpansionInMainFile(),
                              hasAncestor(functionDecl().bind("parent_func"))).bind("cwe401_delete"),
                &Callback);
            Finder.addMatcher(
                callExpr(isExpansionInMainFile(),
                         callee(functionDecl(hasName("free"))),
                         hasAncestor(functionDecl().bind("parent_func"))).bind("cwe401_free"),
                &Callback);
        }

        // ── [교묘한 버전] CWE-476: NULL 포인터 방어 로직 탐색 ───────────
        if (all || patternId == 5) {
            Finder.addMatcher(
                // if문 안에서 nullptr/NULL과 == 또는 != 로 비교하는 로직 찾기
                binaryOperator(isExpansionInMainFile(),
                               anyOf(hasOperatorName("=="), hasOperatorName("!=")),
                               hasEitherOperand(ignoringParenImpCasts(
                                   anyOf(cxxNullPtrLiteralExpr(), gnuNullExpr()))),
                               hasAncestor(ifStmt()),
                               hasAncestor(functionDecl().bind("parent_func"))).bind("cwe476_cond"),
                &Callback);
            Finder.addMatcher(
                // if (!ptr) — 포인터-typed 피연산자의 논리부정 (동일한 null-검사 철자)
                unaryOperator(isExpansionInMainFile(),
                              hasOperatorName("!"),
                              hasUnaryOperand(ignoringParenImpCasts(
                                  declRefExpr(to(valueDecl(hasType(pointerType())))))),
                              hasAncestor(ifStmt()),
                              hasAncestor(functionDecl().bind("parent_func"))).bind("cwe476_not"),
                &Callback);
        }

        if (all || patternId == 6) {
            Finder.addMatcher(
                binaryOperator(isExpansionInMainFile(),
                               // 크래시 없는 논리↔비트 교체만 허용 (%, / 제거 — SIGFPE 위험)
                               anyOf(hasOperatorName("&&"), hasOperatorName("||"),
                                     hasOperatorName("&"),  hasOperatorName("|")),
                               hasAncestor(ifStmt()),
                               hasAncestor(functionDecl().bind("parent_func"))).bind("cwe682"),
                &Callback);
            Finder.addMatcher(
                binaryOperator(isExpansionInMainFile(),
                               anyOf(hasOperatorName("&&"), hasOperatorName("||"),
                                     hasOperatorName("&"),  hasOperatorName("|")),
                               hasAncestor(whileStmt()),
                               hasAncestor(functionDecl().bind("parent_func"))).bind("cwe682"),
                &Callback);
        }

        // ── [추가] CWE-416: Use After Free 탐색 (nullptr/NULL 할당문 찾기) ────────────────────────
        if (all || patternId == 7) {
            Finder.addMatcher(
                binaryOperator(isExpansionInMainFile(),
                               hasOperatorName("="),
                               hasRHS(ignoringParenImpCasts(
                                   anyOf(cxxNullPtrLiteralExpr(), gnuNullExpr()))),
                               hasAncestor(functionDecl().bind("parent_func"))).bind("cwe416_null_assign"),
                &Callback);
            // VarDecl nullptr 초기화 커버 (int* p = nullptr; + implicit-cast 래핑 대응)
            Finder.addMatcher(
                varDecl(isExpansionInMainFile(),
                        hasInitializer(ignoringParenImpCasts(
                            anyOf(cxxNullPtrLiteralExpr(), gnuNullExpr()))),
                        hasAncestor(functionDecl().bind("parent_func"))).bind("cwe416_null_assign"),
                &Callback);
        }

        // ── [수정] CWE-125/787: OOB (할당 크기 축소) 탐색 ──────────────────
        if (all || patternId == 8) {
            // C++의 'new Type[size]' 형태의 배열 동적 할당 구문을 찾음
            Finder.addMatcher(
                cxxNewExpr(isExpansionInMainFile(),
                           isArray(), // 단일 객체가 아닌 배열 할당인지 확인
                           hasAncestor(functionDecl().bind("parent_func"))).bind("cwe_oob_alloc"),
                &Callback);
            // C의 'malloc(size)' 형태 (new[] 와 동일한 축소 결함)
            Finder.addMatcher(
                callExpr(isExpansionInMainFile(),
                         callee(functionDecl(hasName("malloc"))),
                         hasAncestor(functionDecl().bind("parent_func"))).bind("cwe_oob_malloc"),
                &Callback);
        }

        // ── [CWE-457 매처 핵심 수정] = 0 상수 초기화 변수만 타겟 ──────────
        // 문제: hasInitializer(expr())는 'int size = (val%7)+1' 같은 표현식도 매칭
        //   → 쓰레기 size → fill_array(쓰레기) → OOB → SIGSEGV → 생존률 ~6%
        // 수정: integerLiteral(equals(0)) → 'int result = 0;', 'int count = 0;' 등
        //       상수 0 초기화만 타겟. 'int size = expr;' 절대 불변
        if (all || patternId == 9) {
            Finder.addMatcher(
                varDecl(isExpansionInMainFile(),
                        hasType(isInteger()),
                        hasInitializer(ignoringParenImpCasts(integerLiteral(equals(0)))),
                        unless(hasAncestor(forStmt())), // for 루프 변수(int i = 0)는 제외
                        hasAncestor(functionDecl().bind("parent_func"))).bind("cwe457_decl"),
                &Callback);
        }

        // ── [수정] CWE-369: 0으로 나누기 (방어문 ==/!= 오타 유발) 탐색 ──────────
        if (all || patternId == 10) {
            Finder.addMatcher(
                ifStmt(isExpansionInMainFile(),
                       hasCondition(
                           ignoringParenImpCasts(
                               binaryOperator(hasAnyOperatorName("==", "!="),
                                              hasEitherOperand(ignoringParenImpCasts(
                                                  integerLiteral(equals(0))))).bind("cwe369_cond")
                           )
                       ),
                       hasAncestor(functionDecl().bind("parent_func"))).bind("cwe369_if"),
                &Callback);
        }

        // ── [추가] CWE-835: 무한 루프 탐색 (for문의 증감식 부분) ──────────
        if (all || patternId == 11) {
            Finder.addMatcher(
                forStmt(isExpansionInMainFile(),
                        hasIncrement(expr().bind("cwe835_inc")), // for(int i=0; i<10; i++) 에서 i++ 부분
                        hasAncestor(functionDecl().bind("parent_func"))).bind("cwe835_loop"),
                &Callback);
        }

        // ── [추가] CWE-131: memcpy/memset의 3번째 인자에서 곱셈 연산 찾기 ──────────
        if (all || patternId == 12) {
            Finder.addMatcher(
                callExpr(isExpansionInMainFile(),
                         callee(functionDecl(hasAnyName("memcpy", "memset", "memmove"))),
                         hasArgument(2, ignoringParenImpCasts(
                             binaryOperator(hasOperatorName("*")).bind("cwe131_binop"))),
                         hasAncestor(functionDecl().bind("parent_func"))).bind("cwe131_call"),
                &Callback);
        }

        // ── [추가] CWE-134: 포맷 스트링 출력 함수 찾기 ──────────
        if (all || patternId == 13) {
            Finder.addMatcher(
                callExpr(isExpansionInMainFile(),
                         callee(functionDecl(hasAnyName("printf", "fprintf", "sprintf", "snprintf"))),
                         hasAncestor(functionDecl().bind("parent_func"))).bind("cwe134_call"),
                &Callback);
        }

        // ── [추가] CWE-415: 이중 해제를 위한 정상적인 delete 구문 찾기 ──────────
        if (all || patternId == 14) {
            Finder.addMatcher(
                cxxDeleteExpr(isExpansionInMainFile(),
                              hasAncestor(functionDecl().bind("parent_func"))).bind("cwe415_delete"),
                &Callback);
        }

        // ── [추가] CWE-484: switch 내부 break문 찾기 (생략 → fallthrough) ──────────
        if (all || patternId == 15) {
            Finder.addMatcher(
                breakStmt(isExpansionInMainFile(),
                          hasAncestor(switchStmt()),
                          hasAncestor(functionDecl().bind("parent_func"))).bind("cwe484_break"),
                &Callback);
        }

        // ── [추가] CWE-676: strncpy/strncat 호출 찾기 (→ strcpy/strcat 치환) ──────────
        if (all || patternId == 16) {
            Finder.addMatcher(
                callExpr(isExpansionInMainFile(),
                         callee(functionDecl(hasAnyName("strncpy", "strncat"))),
                         hasAncestor(functionDecl().bind("parent_func"))).bind("cwe676_call"),
                &Callback);
        }

        // ── [추가] CWE-482: nullptr 대입 제외 일반 할당문 찾기 (→ == 치환) ──────────
        // CWE-416(UAF)과 겹치지 않도록 우항이 nullptr/NULL인 경우는 제외
        // CWE-170(null-termination idiom: arr[k]='\0'/0)과 겹치지 않도록
        // LHS가 array-subscript이고 RHS가 null 문자/0 리터럴인 경우는 제외 (p20 사이트 보호)
        if (all || patternId == 17) {
            Finder.addMatcher(
                binaryOperator(isExpansionInMainFile(),
                               hasOperatorName("="),
                               hasRHS(unless(ignoringParenCasts(
                                   anyOf(cxxNullPtrLiteralExpr(), gnuNullExpr())))),
                               unless(allOf(hasLHS(arraySubscriptExpr()),
                                            hasRHS(ignoringParenCasts(
                                                anyOf(characterLiteral(equals(0)),
                                                      integerLiteral(equals(0))))))),
                               hasAncestor(compoundStmt()),
                               hasAncestor(functionDecl().bind("parent_func"))).bind("cwe482_assign"),
                &Callback);
        }

        // ── [추가] CWE-481: if 조건식의 == 비교 찾기 (→ = 치환, 0-비교 제외) ──────────
        // CWE-369(0과의 == 비교)와 겹치지 않도록 0 리터럴 피연산자는 제외
        // CWE-476(null과의 == 비교)과 겹치지 않도록 nullptr/NULL 피연산자도 제외
        if (all || patternId == 18) {
            Finder.addMatcher(
                ifStmt(isExpansionInMainFile(),
                       hasCondition(
                           ignoringParenImpCasts(
                               binaryOperator(hasOperatorName("=="),
                                              unless(hasEitherOperand(ignoringParenImpCasts(
                                                  integerLiteral(equals(0))))),
                                              unless(hasEitherOperand(ignoringParenImpCasts(
                                                  anyOf(cxxNullPtrLiteralExpr(),
                                                        gnuNullExpr()))))
                                             ).bind("cwe481_cond")
                           )
                       ),
                       hasAncestor(functionDecl().bind("parent_func"))).bind("cwe481_if"),
                &Callback);
        }

        // ── [추가] CWE-772: 자원 해제(fclose/close/pclose/closedir) 호출 찾기 (생략 주입) ──────────
        if (all || patternId == 19) {
            Finder.addMatcher(
                callExpr(isExpansionInMainFile(),
                         callee(functionDecl(hasAnyName("fclose", "close", "pclose", "closedir"))),
                         hasAncestor(functionDecl().bind("parent_func"))).bind("cwe772_call"),
                &Callback);
        }

        // ── [추가] CWE-170: 배열 원소 널 종료(buf[i] = '\0'/0) 찾기 (생략 주입) ──────────
        if (all || patternId == 20) {
            Finder.addMatcher(
                binaryOperator(isExpansionInMainFile(),
                               hasOperatorName("="),
                               hasLHS(arraySubscriptExpr()),
                               hasRHS(ignoringParenCasts(
                                   anyOf(characterLiteral(equals(0)), integerLiteral(equals(0)))
                               )),
                               hasAncestor(functionDecl().bind("parent_func"))).bind("cwe170_nullterm"),
                &Callback);
        }
    
        
    }

    void HandleTranslationUnit(ASTContext& Context) override {
        Callback.setContext(&Context);
        Finder.matchAST(Context);
    }

private:
    MatchFinder Finder;
    FaultInjectionCallback Callback;
};

// ─────────────────────────────────────────────────────────────────────────────
// FrontendAction
// ─────────────────────────────────────────────────────────────────────────────
class RewriteAction : public ASTFrontendAction {
public:
    RewriteAction(std::vector<MutationResult>& log, std::string& outCode, int patternId)
        : mutations_log(log), mutated_code(outCode), patternId(patternId) {}

    void EndSourceFileAction() override {
        SourceManager& SM = TheRewriter.getSourceMgr();
        llvm::StringRef mainBuf = SM.getBufferData(SM.getMainFileID());
        const RewriteBuffer* RB = TheRewriter.getRewriteBufferFor(SM.getMainFileID());
        mutated_code = RB ? std::string(RB->begin(), RB->end()) : mainBuf.str();
    }

    std::unique_ptr<ASTConsumer>
    CreateASTConsumer(CompilerInstance& CI, StringRef) override {
        TheRewriter.setSourceMgr(CI.getSourceManager(), CI.getLangOpts());
        return std::make_unique<MyASTConsumer>(TheRewriter, mutations_log, patternId);
    }

private:
    Rewriter TheRewriter;
    std::vector<MutationResult>& mutations_log;
    std::string& mutated_code;
    int patternId;
};

class MyFactory : public FrontendActionFactory {
public:
    MyFactory(std::vector<MutationResult>& log, std::string& outCode, int patternId)
        : mutations_log(log), mutated_code(outCode), patternId(patternId) {}

    std::unique_ptr<FrontendAction> create() override {
        return std::make_unique<RewriteAction>(mutations_log, mutated_code, patternId);
    }

private:
    std::vector<MutationResult>& mutations_log;
    std::string& mutated_code;
    int patternId;
};

// ─────────────────────────────────────────────────────────────────────────────
// MutationEngine 메인 클래스
// ─────────────────────────────────────────────────────────────────────────────
class MutationEngine {
public:
    int runTool(int argc, const char** argv) {
        auto ExpectedParser = CommonOptionsParser::create(argc, argv, FindAndFixMeCategory);
        if (!ExpectedParser) {
            llvm::errs() << ExpectedParser.takeError();
            return 1;
        }
        CommonOptionsParser& OP = ExpectedParser.get();
        ClangTool Tool(OP.getCompilations(), OP.getSourcePathList());

        int patternId = PatternId.getValue();
        int timeoutSec = AstTimeout.getValue();

        // [T10] 패턴 ID 유효성 검사
        if (patternId != 0 && PATTERN_REGISTRY.find(patternId) == PATTERN_REGISTRY.end()) {
            outputError("Invalid pattern-id: " + std::to_string(patternId) +
                        ". Must be 0 (all) or 1~20.");
            return 1;
        }

        std::vector<MutationResult> mutations_log;
        std::string mutated_code;

        // [T8] std::future + std::async 으로 ClangTool 타임아웃 적용
        MyFactory Factory(mutations_log, mutated_code, patternId);

        auto future = std::async(std::launch::async, [&]() -> int {
            return Tool.run(&Factory);
        });

        auto status = future.wait_for(std::chrono::seconds(timeoutSec));
        if (status == std::future_status::timeout) {
            outputError("AST parsing timed out after " + std::to_string(timeoutSec) + "s.");
            return 1;
        }
        int toolResult = future.get();
        if (toolResult != 0) {
            outputError("ClangTool failed with code " + std::to_string(toolResult));
            return 1;
        }

        // [US-04] Real path-constraint wiring point (backend SMT solver owns constraints; engine stays AST-only).

        // JSON 출력 (재컴파일은 백엔드 _compile_regular이 담당하므로 여기서 수행하지 않음)
        std::cout << "{";
        std::cout << "\"status\": \"success\", ";
        std::cout << "\"pattern_id\": " << patternId << ", ";

        if (patternId != 0 && PATTERN_REGISTRY.count(patternId))
            std::cout << "\"pattern_name\": \"" << PATTERN_REGISTRY.at(patternId) << "\", ";

        std::cout << "\"mutations\": [";
        for (size_t i = 0; i < mutations_log.size(); ++i) {
            std::cout << "{"
                      << "\"pattern_id\": " << mutations_log[i].pattern_id << ", "
                      << "\"pattern_name\": \"" << mutations_log[i].pattern_name << "\", "
                      << "\"status\": \"" << mutations_log[i].status << "\""
                      << "}";
            if (i + 1 < mutations_log.size()) std::cout << ", ";
        }
        std::cout << "], ";

        std::cout << "\"mutated_code\": \"" << escapeJSON(mutated_code) << "\"";
        std::cout << "}" << std::endl;

        return 0;
    }

private:
    void outputError(const std::string& msg) {
        std::cout << "{\"status\": \"error\", \"message\": \""
                  << escapeJSON(msg) << "\"}" << std::endl;
    }
};

int main(int argc, const char** argv) {
    MutationEngine engine;
    return engine.runTool(argc, argv);
}

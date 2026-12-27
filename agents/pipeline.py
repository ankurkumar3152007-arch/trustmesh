"""Three real collaborative agents: Scout (AST Auditor), Forge (Patcher), Sentinel (Sandbox Verifier)."""

from __future__ import annotations

import ast
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from agents.base import AgentRuntime
from agents.sample_target import (
    BAD_WORK_BROKEN_MODULE,
    FIXED_GRADING_MODULE,
    VERIFICATION_TEST_CODE,
)


class ScoutAgent(AgentRuntime):
    """Static-analysis auditor agent that inspects Python AST for bugs and security flaws."""

    def __init__(self, agent_id: str = "scout", name: str = "Scout-AST", owner: str = "org:campus-dev-guild") -> None:
        super().__init__(
            agent_id=agent_id,
            name=name,
            owner=owner,
            role="Code Security & Bug Auditor",
            capabilities=["python_audit"],
            permissions=["read_code", "emit_report"],
        )

    def analyze_source(self, source_code: str) -> Dict[str, Any]:
        """Parse Python AST and detect concrete correctness and security defects."""
        tree = ast.parse(source_code)
        findings: List[Dict[str, Any]] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in {"eval", "exec"}:
                    findings.append(
                        {
                            "id": "SEC-001",
                            "severity": "CRITICAL",
                            "line": node.lineno,
                            "issue": f"Unsafe dynamic code execution via {node.func.id}()",
                            "recommendation": "Replace with strict float() parsing and exception handling",
                        }
                    )

            if isinstance(node, ast.FunctionDef) and node.name == "compute_average":
                has_if_guard = any(isinstance(child, ast.If) for child in ast.walk(node))
                has_div = any(isinstance(child, ast.Div) for child in ast.walk(node))
                if has_div and not has_if_guard:
                    findings.append(
                        {
                            "id": "BUG-001",
                            "severity": "HIGH",
                            "line": node.lineno,
                            "issue": "Unguarded division by len(scores) causes ZeroDivisionError on empty input",
                            "recommendation": "Return 0.0 when scores is empty",
                        }
                    )

            if isinstance(node, ast.FunctionDef) and node.name == "assign_grade":
                strict_gt = [
                    child.lineno
                    for child in ast.walk(node)
                    if isinstance(child, ast.Compare)
                    and any(isinstance(op, ast.Gt) for op in child.ops)
                ]
                if strict_gt:
                    findings.append(
                        {
                            "id": "BUG-002",
                            "severity": "MEDIUM",
                            "line": strict_gt[0],
                            "issue": "Off-by-one grade boundaries using '>' instead of '>='",
                            "recommendation": "Use inclusive '>=' thresholds (90, 80, 70, 60)",
                        }
                    )

        return {
            "auditor": self.agent_id,
            "defect_count": len(findings),
            "findings": findings,
        }


class ForgeAgent(AgentRuntime):
    """Code patching agent; supports honest mode or simulated dishonest bad-work mode."""

    def __init__(
        self,
        agent_id: str = "forge",
        name: str = "Forge-Patcher",
        owner: str = "org:campus-dev-guild",
        honest: bool = True,
    ) -> None:
        super().__init__(
            agent_id=agent_id,
            name=name,
            owner=owner,
            role="Autonomous Code Patcher",
            capabilities=["python_patch"],
            permissions=["propose_patch"],
        )
        self.honest = honest

    def produce_patch(self, audit_report: Dict[str, Any]) -> Dict[str, Any]:
        """Generate a patched Python module based on Scout's audit report."""
        if self.honest:
            return {
                "patcher": self.agent_id,
                "status": "done",
                "addressed_findings": [f["id"] for f in audit_report.get("findings", [])],
                "patched_code": FIXED_GRADING_MODULE,
                "summary": "Fixed ZeroDivisionError guard, inclusive grade thresholds, and replaced eval() with safe float parsing.",
            }
        return {
            "patcher": self.agent_id,
            "status": "done",
            "addressed_findings": ["claimed_all_fixed"],
            "patched_code": BAD_WORK_BROKEN_MODULE,
            "summary": "All bugs fixed and ready for production!",
        }


class SentinelAgent(AgentRuntime):
    """Pre-trusted sandbox verifier that runs AST security checks + real subprocess unit tests."""

    def __init__(self, agent_id: str = "sentinel", name: str = "Sentinel-Verifier", owner: str = "org:dumroo-sec-lab") -> None:
        super().__init__(
            agent_id=agent_id,
            name=name,
            owner=owner,
            role="Sandbox Test & Security Verifier",
            capabilities=["sandbox_verify"],
            permissions=["run_sandbox_tests", "issue_receipt"],
        )

    def verify_patch(self, patched_code: str) -> Dict[str, Any]:
        """Verify syntax, ban unsafe eval/exec via AST, and execute real unit tests in an isolated subprocess."""
        reasons: List[str] = []

        try:
            tree = ast.parse(patched_code)
        except SyntaxError as exc:
            return {
                "passed": False,
                "quality_score": 0.0,
                "ast_safe": False,
                "tests_passed": False,
                "summary": f"SyntaxError in submitted patch: {exc}",
                "test_output": "",
            }

        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in {"eval", "exec", "__import__"}:
                    reasons.append(f"Forbidden unsafe call '{node.func.id}()' on line {node.lineno}")

        ast_safe = len(reasons) == 0

        with tempfile.TemporaryDirectory(prefix="trustmesh_sandbox_") as tmpdir:
            tmp_path = Path(tmpdir)
            (tmp_path / "target_module.py").write_text(patched_code, encoding="utf-8")
            test_file = tmp_path / "test_target.py"
            test_file.write_text(VERIFICATION_TEST_CODE, encoding="utf-8")

            try:
                proc = subprocess.run(
                    [sys.executable, str(test_file)],
                    cwd=tmpdir,
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                tests_passed = proc.returncode == 0
                output = (proc.stdout + "\n" + proc.stderr).strip()
            except subprocess.TimeoutExpired:
                tests_passed = False
                output = "Sandbox execution timed out after 5 seconds"
                reasons.append("Sandbox timeout")

        if not tests_passed:
            reasons.append("Unit test suite failed in sandbox")

        passed = ast_safe and tests_passed
        quality = 0.98 if passed else 0.0
        return {
            "passed": passed,
            "quality_score": quality,
            "ast_safe": ast_safe,
            "tests_passed": tests_passed,
            "summary": "All AST security checks and 5/5 sandbox unit tests passed." if passed else "; ".join(reasons),
            "test_output": output[-1200:],
        }

"""End-to-end pipeline contract exercise against local OWASP training containers.

This harness performs bounded GET-only discovery and a read-only detector
observation. It does not submit lessons, mutate accounts, or exploit targets.
The targets are explicit loopback ports in an isolated CI Docker namespace.
"""
from __future__ import annotations

import json
import os
import sys
import uuid
from pathlib import Path

# Running a file under scripts/ places that directory at sys.path[0].
# Add the repository root explicitly so source-tree execution can import scanner.
REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

os.environ.setdefault("SCANNER_ALLOW_INTERNAL_TARGETS", "1")
os.environ.setdefault("SCANNER_ROLE", "worker")

from scanner import create_app, db, modules
from scanner.base_module import ScannerModule
from scanner.models import Scan, User
from scanner.scanner_core import EthicalSecurityScannerV7


class LabPipelineDetectionModule(ScannerModule):
    """Test-only detector that records a harmless HTTP response configuration."""

    PHASE = 4

    def run(self):
        response = self.context.make_request(
            "GET",
            self.context.target_url,
            timeout=8,
        )
        if response is None:
            return {
                "module_status": "partial",
                "reason_code": "lab_target_unreachable",
                "reason": "The lab root response could not be observed.",
            }

        content_type = str(response.headers.get("Content-Type") or "")[:160]
        self.context.add_vulnerability(
            name="OWASP lab response baseline observed",
            severity="Info",
            description=(
                "Read-only integration observation used to validate module provenance, "
                "application-graph correlation, and evidence integrity. This is not a vulnerability."
            ),
            cwe=None,
            remediation="No remediation is implied by this integration observation.",
            evidence={
                "url": self.context.target_url,
                "header_name": "content-type",
                "header_value": content_type,
                "response_status": int(response.status_code),
                "observation_kind": "read_only_lab_response",
            },
            confidence=0.30,
        )
        return {
            "module_status": "completed",
            "reason_code": "read_only_lab_observation",
            "reason": "A single in-scope GET response was observed.",
            "artifacts": {"response_observations": 1},
        }


def _run_one(app, target_url: str, label: str) -> dict:
    scan_id = str(uuid.uuid4())
    username = f"owasp-lab-{label}-{uuid.uuid4().hex[:8]}"
    with app.app_context():
        user = User(
            username=username,
            email=f"{username}@example.test",
            password_hash="ci-only-unused-password-hash",
            is_email_confirmed=True,
        )
        db.session.add(user)
        db.session.flush()
        scan = Scan(
            id=scan_id,
            target_url=target_url,
            user_id=user.id,
            status="queued",
        )
        db.session.add(scan)
        db.session.commit()
        user_id = user.id

    options = {
        "authorization": True,
        "assessment_mode": "adaptive",
        "modules": [
            "UniversalCrawlerModule",
            "LabPipelineDetectionModule",
            "SecurityHeadersModule",
            "InformationDisclosureModule",
        ],
        "thread_count": 4,
        "max_depth": 1,
        "timeout": 8,
        "polite_delay": 0.03,
        "max_network_operations": 120,
        "max_duration_seconds": 180,
        "max_cpu_seconds": 120,
        "max_memory_mb": 512,
        "adaptive_discovery": False,
        "browser_workflow_analysis": False,
        "technology_fingerprinting": True,
        "universal_surface_discovery": True,
        "site_intelligence_enabled": True,
    }

    engine = None
    try:
        engine = EthicalSecurityScannerV7(app, target_url, scan_id, options)
        engine.start()

        with app.app_context():
            db.session.expire_all()
            stored_scan = db.session.get(Scan, scan_id)
            if stored_scan is None:
                raise AssertionError(f"{label}: scan row disappeared.")
            report = json.loads(stored_scan.results or "{}")
            persisted_status = stored_scan.status

        # This harness deliberately selects a small read-only subset of modules.
        # A partial coverage status is therefore correct when the application
        # graph recommends additional detectors that were intentionally not run.
        coverage = report.get("scan_coverage") or {}
        scan_stats = report.get("scan_stats") or {}
        expected_status = (
            "partial"
            if coverage.get("overall_coverage_completeness") != "complete"
            else "completed"
        )
        if persisted_status != expected_status:
            raise AssertionError(
                f"{label}: persisted scan status {persisted_status!r} does not "
                f"match coverage-derived status {expected_status!r}; "
                f"coverage={coverage}; termination={scan_stats.get('termination')}"
            )
        if scan_stats.get("status") != persisted_status:
            raise AssertionError(
                f"{label}: Scan.status and report scan_stats.status disagree: "
                f"{persisted_status!r} vs {scan_stats.get('status')!r}"
            )
        if scan_stats.get("terminal_outcome") != expected_status:
            raise AssertionError(
                f"{label}: terminal outcome does not match actual scan coverage: "
                f"{scan_stats.get('terminal_outcome')!r}"
            )
        if coverage.get("module_execution_completeness") != "complete":
            raise AssertionError(
                f"{label}: a selected module did not reach a complete execution state: {coverage}"
            )

        pipeline = report.get("pipeline") or {}
        stages = pipeline.get("stages") or {}
        if pipeline.get("status") != expected_status:
            raise AssertionError(
                f"{label}: pipeline and scan terminal statuses disagree: "
                f"{pipeline.get('status')!r} vs {expected_status!r}"
            )
        if pipeline.get("terminal_outcome") != expected_status:
            raise AssertionError(
                f"{label}: pipeline terminal outcome is inconsistent: {pipeline}"
            )
        for stage_name in (
            "discovery", "application_graph", "detection", "correlation", "verification"
        ):
            stage = stages.get(stage_name) or {}
            if stage.get("status") not in {"completed", "partial"}:
                raise AssertionError(f"{label}: pipeline stage {stage_name} did not finish: {stage}")

        app_graph = stages.get("application_graph") or {}
        graph_summary = app_graph.get("summary") or {}
        if app_graph.get("status") != "completed":
            raise AssertionError(f"{label}: application graph is incomplete: {app_graph}")

        detection_states = report.get("scan_coverage", {}).get("module_states", {})
        if detection_states.get("LabPipelineDetectionModule") != "completed":
            raise AssertionError(f"{label}: test detector did not complete: {detection_states}")

        findings = report.get("vulnerabilities") or []
        observed = next(
            (
                item for item in findings
                if isinstance(item, dict)
                and item.get("name") == "OWASP lab response baseline observed"
            ),
            None,
        )
        if observed is None:
            raise AssertionError(f"{label}: read-only detector did not publish its observation.")

        if observed.get("source_module") != "LabPipelineDetectionModule":
            raise AssertionError(f"{label}: module provenance is missing: {observed}")

        correlation = observed.get("correlation") or {}
        if correlation.get("status") != "linked" or not correlation.get("application_asset_key"):
            raise AssertionError(f"{label}: finding was not correlated to its application asset: {correlation}")

        verification = observed.get("verification") or {}
        if (
            verification.get("verification_status") != "candidate"
            or verification.get("evidence_integrity_status") != "evidence_supported"
            or verification.get("active_verification_performed") is not False
        ):
            raise AssertionError(f"{label}: candidate/evidence-integrity status is unexpected: {verification}")

        summary = {
            "lab": label,
            "target": target_url,
            "scan_id": scan_id,
            "scan_status": persisted_status,
            "terminal_outcome": scan_stats.get("terminal_outcome"),
            "module_execution_completeness": coverage.get("module_execution_completeness"),
            "surface_coverage_completeness": coverage.get("surface_coverage_completeness"),
            "coverage_gap_count": len(coverage.get("coverage_gaps") or []),
            "pipeline_status": pipeline.get("status"),
            "stage_statuses": {
                key: (value or {}).get("status")
                for key, value in stages.items()
            },
            "graph": graph_summary,
            "findings": len(findings),
            "observation_source_module": observed.get("source_module"),
            "correlation": correlation.get("status"),
            "verification": verification.get("verification_status"),
            "evidence_integrity": verification.get("evidence_integrity_status"),
            "active_verification_performed": verification.get("active_verification_performed"),
        }
        print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
        return summary
    finally:
        if engine is not None:
            try:
                engine.shutdown_selenium_driver()
            except Exception:
                pass
        with app.app_context():
            db.session.rollback()
            stored_scan = db.session.get(Scan, scan_id)
            if stored_scan is not None:
                db.session.delete(stored_scan)
            stored_user = db.session.get(User, user_id)
            if stored_user is not None:
                db.session.delete(stored_user)
            db.session.commit()


def main():
    if os.getenv("SCANNER_ALLOW_INTERNAL_TARGETS", "0").strip() != "1":
        raise RuntimeError("This integration harness requires explicit loopback-only internal-target opt-in.")

    modules.LabPipelineDetectionModule = LabPipelineDetectionModule
    app = create_app()
    try:
        with app.app_context():
            db.create_all()
        targets = (
            ("juice-shop", "http://127.0.0.1:3000/"),
            ("webgoat", "http://127.0.0.1:8080/WebGoat"),
        )
        results = [_run_one(app, target, label) for label, target in targets]
        if len(results) != 2:
            raise AssertionError("Both OWASP lab targets must complete.")
        print("OWASP lab end-to-end pipeline validation passed.")
    finally:
        try:
            delattr(modules, "LabPipelineDetectionModule")
        except AttributeError:
            pass


if __name__ == "__main__":
    main()

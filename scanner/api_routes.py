# /scanner/api_routes.py
"""
واجهة REST API (v1) — تعتمد على الـ Blueprint الموحد `api_bp` من حزمة التطبيق
والـ Limiter المشترك. [فحص 2026-12 — نتيجة C1/M7] كانت هذه المسارات معرفة لكن
غير مسجلة أبداً (تعارض بادئة /api/1 مقابل /api/v1 + Limiter محلي غير مربوط).
"""

import uuid
import json
from datetime import datetime, timezone

from flask import request, jsonify, current_app, url_for

from . import db, redis_client, limiter, api_bp
from .models import Scan, User, SiteProfile
from .site_intelligence import get_site_profile_for_owner
from .queueing import enqueue_scan, reconcile_scan_state, cancel_queued_scan, ScanQueueError
from .utils import is_valid_url, validate_scan_options
from .decorators import api_auth_required

def _decode_status_json_field(info, key, expected_type, default):
    """Decode an optional Redis JSON field without breaking the status endpoint."""
    raw = info.get(key) if isinstance(info, dict) else None
    if raw is None or raw == "":
        return default
    if isinstance(raw, expected_type):
        return raw
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            return default
    if not isinstance(raw, str):
        return default
    try:
        value = json.loads(raw)
    except (TypeError, ValueError, json.JSONDecodeError):
        return default
    return value if isinstance(value, expected_type) else default


def _safe_module_name_list(items):
    """Normalize module-name arrays that may contain legacy metadata dictionaries."""
    if not isinstance(items, list):
        return []
    names = []
    seen = set()
    for item in items[:500]:
        name = item if isinstance(item, str) else item.get("name") if isinstance(item, dict) else None
        if not isinstance(name, str):
            continue
        name = name.strip()[:128]
        if name and name not in seen:
            seen.add(name)
            names.append(name)
    return names


def _safe_registry_import_failure_summary(items):
    """Return import-failure identifiers and error classes, never exception text."""
    if not isinstance(items, list):
        return []
    safe = []
    for item in items[:200]:
        if not isinstance(item, dict):
            continue
        name = item.get("module")
        if not isinstance(name, str) or not name.strip():
            continue
        error_type = item.get("error_type")
        reason = item.get("reason")
        safe.append({
            "module": name.strip()[:128],
            "reason": reason[:96] if isinstance(reason, str) else "import_failed",
            "error_type": error_type[:96] if isinstance(error_type, str) else "ImportError",
        })
    return safe


def _safe_rejected_module_summary(items):
    """Expose identifiers and reason codes only; keep free-form failure details private."""
    if not isinstance(items, list):
        return []
    safe = []
    for item in items[:200]:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name or len(name) > 128:
            continue
        reason = item.get("reason")
        phase = item.get("phase")
        safe.append({
            "name": name,
            "reason": reason[:96] if isinstance(reason, str) else "not_scheduled",
            "phase": phase[:24] if isinstance(phase, str) else "",
        })
    return safe


def _active_redis_client():
    """Use the live app-factory Redis client after reconnects."""
    import scanner as scanner_package
    return scanner_package.redis_client or redis_client


def _api_service_unavailable(code: str, message: str):
    """Return a retryable API 503 when queue infrastructure is temporarily unavailable."""
    response = jsonify({"code": code, "message": message})
    response.headers["Retry-After"] = "5"
    return response, 503





def _apply_private_api_headers(response):
    """Prevent intermediary and browser caching of authenticated assessment API data."""
    response.headers["Cache-Control"] = "private, no-store, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@api_bp.after_request
def _protect_authenticated_api_responses(response):
    return _apply_private_api_headers(response)


@api_bp.route('/scans', methods=['POST'])
@api_auth_required
@limiter.limit("5 per minute")
def create_scan(user):
    data = request.get_json() or {}
    target_url = data.get('target_url', '').strip()

    if not target_url:
        return jsonify({'code': 'BAD_REQUEST', 'message': '"target_url" is required.'}), 400
    if not is_valid_url(target_url):
        return jsonify({'code': 'INVALID_FORMAT', 'message': 'Invalid URL.'}), 400
    active_redis = _active_redis_client()
    if active_redis is None:
        return _api_service_unavailable("SERVICE_UNAVAILABLE", "Queue service unavailable.")

    # The API contract keeps target_url at the top level; authorization is an
    # explicit caller assertion, never inferred from API-key authentication.
    options_input = data.get('options') or {}
    if not isinstance(options_input, dict):
        return jsonify({'code': 'INVALID_OPTIONS', 'message': '"options" must be an object.'}), 400
    options_input = dict(options_input)
    options_input['target_url'] = target_url
    if 'authorization' not in options_input and 'authorization' in data:
        options_input['authorization'] = data.get('authorization')

    try:
        options = validate_scan_options(options_input)
    except ValueError as exc:
        return jsonify({'code': 'INVALID_OPTIONS', 'message': str(exc)}), 400

    scan_id = str(uuid.uuid4())
    try:
        new_scan = Scan(id=scan_id, target_url=target_url, user_id=user.id, status='queued')
        db.session.add(new_scan)
        db.session.commit()

        enqueue_scan(scan_id, target_url, str(user.id), options)

        return jsonify({
            'message': 'Scan accepted by the durable worker queue.',
            'scan_id': scan_id,
            'status': 'queued',
            'status_url': url_for('api_v1.get_scan_status', scan_id=scan_id, _external=True)
        }), 202

    except ScanQueueError as exc:
        db.session.rollback()
        scan = db.session.get(Scan, scan_id)
        if scan:
            scan.status = 'error'
            db.session.commit()
        current_app.logger.error("API scan queueing failed for %s: %s", scan_id, exc)
        return _api_service_unavailable(
            "QUEUE_UNAVAILABLE",
            "The scan could not be safely queued. Verify Redis and the scan payload encryption key.",
        )
    except Exception as exc:
        db.session.rollback()
        current_app.logger.error("API scan creation failed for user %s: %s", user.id, exc, exc_info=True)
        return jsonify({'code': 'INTERNAL_ERROR', 'message': 'Unexpected error occurred.'}), 500


@api_bp.route('/scans/<scan_id>', methods=['GET'])
@api_auth_required
def get_scan_status(user, scan_id):
    scan = Scan.query.filter_by(id=scan_id, user_id=user.id).first()
    if not scan:
        return jsonify({'code': 'NOT_FOUND', 'message': 'Scan not found or access denied.'}), 404

    reconcile_scan_state(scan)

    info = {}
    try:
        if redis_client:
            info = redis_client.hgetall(f"scan:{scan_id}") or {}
    except Exception as e:
        current_app.logger.error(f"Redis read failed for scan {scan_id}: {e}")

    database_status = str(scan.status or "queued").strip().lower()
    terminal_states = {"completed", "partial", "error", "aborted"}
    cached_status = str(info.get("status") or "").strip().lower()
    status = database_status if database_status in terminal_states else (cached_status or database_status)
    progress = 0
    try:
        progress = int(info.get('progress', 100 if status in terminal_states else 0))
    except ValueError:
        progress = 0

    response_data = {
        'scan_id': scan.id,
        'target_url': scan.target_url,
        'status': status,
        'progress': progress,
        'phase': info.get('phase', 'Finalized' if status in terminal_states else 'N/A'),
        'live_stats': {
            'requests_made': int(info.get('requests_made', 0) or 0),
            'requests_blocked': int(info.get('requests_blocked', 0) or 0),
            'vulnerabilities_found': int(info.get('vulnerabilities_found', 0) or 0),
            'errors_encountered': int(info.get('errors_encountered', 0) or 0),
            'modules_total': int(info.get('modules_total', 0) or 0),
            'modules_completed': int(info.get('modules_completed', 0) or 0),
            'modules_cached': int(info.get('modules_cached', 0) or 0),
            'modules_failed': int(info.get('modules_failed', 0) or 0),
            'modules_active': int(info.get('modules_active', 0) or 0),
            'network_operations': int(info.get('network_operations', 0) or 0),
            'max_network_operations': int(info.get('max_network_operations', 0) or 0),
            'max_duration_seconds': int(info.get('max_duration_seconds', 0) or 0),
            'network_rate_per_second': float(info.get('network_rate_per_second', 5) or 5),
            'network_rate_burst': int(info.get('network_rate_burst', 10) or 10),
            'rate_limit_waits': int(info.get('rate_limit_waits', 0) or 0),
            'resource_budget_exhausted': info.get('resource_budget_exhausted', ''),
            'job_cpu_seconds': float(info.get('job_cpu_seconds', 0) or 0),
            'job_memory_delta_mb': float(info.get('job_memory_delta_mb', 0) or 0),
            'job_memory_peak_delta_mb': float(info.get('job_memory_peak_delta_mb', 0) or 0),
            'max_job_cpu_seconds': int(info.get('max_job_cpu_seconds', 0) or 0),
            'max_job_memory_mb': int(info.get('max_job_memory_mb', 0) or 0),
            'job_resource_limit_exceeded': info.get('job_resource_limit_exceeded', ''),
            'retry_pending': info.get('retry_pending') == '1',
            'retry_reason': info.get('retry_reason', ''),
        },
        'available_modules': _safe_module_name_list(
            _decode_status_json_field(info, 'available_modules', list, [])
        ),
        'scheduled_modules': _safe_module_name_list(
            _decode_status_json_field(info, 'scheduled_modules', list, [])
        ),
        'selected_modules': _safe_module_name_list(
            _decode_status_json_field(info, 'selected_modules', list, [])
        ),
        'auto_enabled_modules': _safe_module_name_list(
            _decode_status_json_field(info, 'auto_enabled_modules', list, [])
        ),
        'passive_observers': _safe_module_name_list(
            _decode_status_json_field(info, 'passive_observers', list, [])
        ),
        'registry_healthy': info.get('registry_healthy') == '1',
        'registry_import_failures': _safe_registry_import_failure_summary(
            _decode_status_json_field(info, 'registry_import_failures', list, [])
        ),
        'rejected_modules': _safe_rejected_module_summary(
            _decode_status_json_field(info, 'rejected_modules', list, [])
        ),
        'module_states': _decode_status_json_field(info, 'module_states', dict, {}),
        'module_state_details': _decode_status_json_field(
            info, 'module_state_details', dict, {}
        ),
        'module_execution_records': _decode_status_json_field(
            info, 'module_execution_records', dict, {}
        ),
    }

    if status in ('completed', 'partial', 'error', 'aborted'):
        response_data['full_report_url'] = url_for(
            'api_v1.get_scan_report', scan_id=scan_id, _external=True
        )
        try:
            results = json.loads(scan.results or '{}')
            response_data['summary'] = {
                'risk_score': results.get('risk_score', 0),
                'vulnerability_count': len(results.get('vulnerabilities', [])),
                'duration': results.get('scan_stats', {}).get('duration'),
                'scan_status': status,
            }
        except (json.JSONDecodeError, TypeError):
            response_data['error'] = 'Failed to parse results.'

    return jsonify(response_data)


@api_bp.route('/sites', methods=['GET'])
@api_auth_required
def list_site_profiles(user):
    """List only the authenticated tenant's learned site profiles."""
    profiles = (
        SiteProfile.query
        .filter_by(owner_id=user.id)
        .order_by(SiteProfile.updated_at.desc())
        .limit(200)
        .all()
    )
    items = []
    for profile in profiles:
        try:
            graph = json.loads(profile.graph_json or "{}")
        except (TypeError, ValueError):
            graph = {}
        items.append({
            "profile_id": profile.id,
            "origin": profile.canonical_origin,
            "scan_count": profile.scan_count,
            "last_scan_at": profile.last_scan_at.isoformat() if profile.last_scan_at else None,
            "graph_fingerprint": profile.graph_fingerprint,
            "summary": graph.get("summary", {}) if isinstance(graph, dict) else {},
            "map_url": url_for("api_v1.get_site_map", profile_id=profile.id, _external=True),
        })
    return jsonify({"count": len(items), "sites": items})


@api_bp.route('/sites/<int:profile_id>/map', methods=['GET'])
@api_auth_required
def get_site_map(user, profile_id):
    """Return a sanitized graph and learning summary for an owner-scoped site."""
    profile = get_site_profile_for_owner(user.id, profile_id)
    if profile is None:
        return jsonify({"code": "NOT_FOUND", "message": "Site profile not found."}), 404
    return jsonify(profile)


@api_bp.route('/scans/<scan_id>/abort', methods=['POST'])
@api_auth_required
def abort_scan(user, scan_id):
    scan = Scan.query.filter_by(id=scan_id, user_id=user.id).first()
    if not scan:
        return jsonify({'code': 'NOT_FOUND', 'message': 'Scan not found or access denied.'}), 404
    if scan.status in ('completed', 'partial', 'error', 'aborted'):
        return jsonify({'code': 'ALREADY_FINISHED', 'status': scan.status}), 409
    active_redis = _active_redis_client()
    if active_redis is None:
        return _api_service_unavailable("SERVICE_UNAVAILABLE", "Queue service unavailable.")

    try:
        if cancel_queued_scan(scan_id):
            scan.status = 'aborted'
            scan.results = json.dumps({
                'scan_id': scan_id,
                'target': scan.target_url,
                'vulnerabilities': [],
                'risk_score': 0,
                'scan_stats': {
                    'status': 'aborted',
                    'terminal_outcome': 'cancelled',
                    'reason': 'Cancelled before execution',
                    'termination': {
                        'reason_code': 'cancelled_before_worker_start',
                        'reason': 'The scan was cancelled before a worker began execution.',
                        'recorded_at': datetime.now(timezone.utc).isoformat(),
                    },
                }
            })
            try:
                from .engine_contracts import finalize_pipeline
                aborted_results = json.loads(scan.results or '{}')
                finalize_pipeline(
                    aborted_results,
                    'cancelled',
                    reason_code='cancelled_before_worker_start',
                    reason='The scan was cancelled before a worker began execution.',
                )
                scan.results = json.dumps(aborted_results, ensure_ascii=False)
            except Exception:
                current_app.logger.exception("Unable to finalize pipeline metadata for queued cancellation.")
            db.session.commit()
            active_redis.hset(f"scan:{scan_id}", "status", "aborted")
            return jsonify({'scan_id': scan_id, 'status': 'aborted'})

        active_redis.hset(f"scan:{scan_id}", "status", "aborted")
        active_redis.rpush(
            f"scan_log:{scan_id}",
            "[API ACTION] Cooperative cancellation requested."
        )
        active_redis.ltrim(f"scan_log:{scan_id}", -200, -1)
        return jsonify({'scan_id': scan_id, 'status': 'aborting'})
    except Exception as exc:
        current_app.logger.exception("API abort request failed for %s: %s", scan_id, exc)
        return _api_service_unavailable("ABORT_FAILED", "Unable to request cancellation.")


@api_bp.route('/scans/<scan_id>/report', methods=['GET'])
@api_auth_required
def get_scan_report(user, scan_id):
    scan = Scan.query.filter_by(id=scan_id, user_id=user.id).first_or_404()
    reconcile_scan_state(scan)

    if scan.status not in ['completed', 'partial', 'error', 'aborted']:
        return jsonify({
            'code': 'NOT_READY',
            'message': f'Report is not ready. Current scan status is "{scan.status}".'
        }), 202

    try:
        results = json.loads(scan.results or '{}')
        report_data = {
            'scan_id': results.get('scan_id'),
            'target': results.get('target'),
            'scan_time': results.get('scan_time'),
            'scan_stats': results.get('scan_stats'),
            'scan_coverage': results.get('scan_coverage', {}),
            'pipeline': results.get('pipeline', {}),
            'site_intelligence': results.get('site_intelligence', {}),
            'api_security_summary': results.get('api_security_summary', {}),
            'protocol_security_summary': results.get('protocol_security_summary', {}),
            'websocket_frame_capture_summary': results.get('websocket_frame_capture_summary', {}),
            'browser_workflow_summary': results.get('browser_workflow_summary', {}),
            'vulnerabilities': results.get('vulnerabilities', [])
        }
        return jsonify(report_data)
    except (json.JSONDecodeError, TypeError):
        return jsonify({
            'code': 'INTERNAL_ERROR',
            'message': 'Failed to load or parse results.'
        }), 500

# /scanner/api_routes.py
"""
واجهة REST API (v1) — تعتمد على الـ Blueprint الموحد `api_bp` من حزمة التطبيق
والـ Limiter المشترك. [فحص 2026-12 — نتيجة C1/M7] كانت هذه المسارات معرفة لكن
غير مسجلة أبداً (تعارض بادئة /api/1 مقابل /api/v1 + Limiter محلي غير مربوط).
"""

import threading
import uuid
import json

from flask import request, jsonify, current_app, url_for

from . import db, redis_client, limiter, api_bp
from .models import Scan, User
from .scanner_core import EthicalSecurityScannerV7
from .utils import is_valid_url, validate_scan_options
from .decorators import api_auth_required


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
    if not redis_client:
        return jsonify({'code': 'SERVICE_UNAVAILABLE', 'message': 'Queue service unavailable.'}), 503

    # Validate scanner options (يشمل إلزامية تأكيد التفويض ومنع الأهداف الداخلية)
    options = data.get('options', {})
    try:
        options = validate_scan_options(options)
    except ValueError as e:
        return jsonify({'code': 'INVALID_OPTIONS', 'message': str(e)}), 400

    scan_id = str(uuid.uuid4())
    secure_token = uuid.uuid4().hex  # Optional extra token for Redis access

    try:
        new_scan = Scan(id=scan_id, target_url=target_url, user_id=user.id, status='queued')
        db.session.add(new_scan)
        db.session.commit()

        scanner = EthicalSecurityScannerV7(current_app._get_current_object(), target_url, scan_id, options)

        # Redis: Initialize scan data safely
        try:
            pipe = redis_client.pipeline()
            pipe.hset(f"scan:{scan_id}", mapping={
                "status": "queued",
                "progress": 0,
                "target_url": target_url,
                "owner": user.username,
                "token": secure_token,
                "phase": "Initialization"
            })
            pipe.expire(f"scan:{scan_id}", 60*60*24)  # 24h expiration
            pipe.execute()
        except Exception as e:
            current_app.logger.error(f"Redis write failed for scan {scan_id}: {e}")
            return jsonify({'code': 'QUEUE_ERROR', 'message': 'Failed to enqueue scan.'}), 500

        thread = threading.Thread(target=scanner.start, name=f"ScannerAPI-{scan_id[:6]}")
        thread.daemon = True
        thread.start()

        return jsonify({
            'message': 'Scan initiated successfully.',
            'scan_id': scan_id,
            'status_url': url_for('api_v1.get_scan_status', scan_id=scan_id, _external=True)
        }), 202

    except Exception as e:
        current_app.logger.error(f"API scan creation failed for user {user.id}: {e}", exc_info=True)
        return jsonify({'code': 'INTERNAL_ERROR', 'message': 'Unexpected error occurred.'}), 500


@api_bp.route('/scans/<scan_id>', methods=['GET'])
@api_auth_required
def get_scan_status(user, scan_id):
    scan = Scan.query.filter_by(id=scan_id, user_id=user.id).first()
    if not scan:
        return jsonify({'code': 'NOT_FOUND', 'message': 'Scan not found or access denied.'}), 404

    info = {}
    try:
        if redis_client:
            info = redis_client.hgetall(f"scan:{scan_id}") or {}
    except Exception as e:
        current_app.logger.error(f"Redis read failed for scan {scan_id}: {e}")

    status = info.get('status', scan.status)
    progress = 0
    try:
        progress = int(info.get('progress', 100 if status in ['completed', 'error'] else 0))
    except ValueError:
        progress = 0

    response_data = {
        'scan_id': scan.id,
        'target_url': scan.target_url,
        'status': status,
        'progress': progress,
        'phase': info.get('phase', 'Finalized' if status in ['completed', 'error'] else 'N/A'),
    }

    if status == 'completed':
        try:
            results = json.loads(scan.results or '{}')
            response_data['summary'] = {
                'risk_score': results.get('risk_score', 0),
                'vulnerability_count': len(results.get('vulnerabilities', [])),
                'duration': results.get('scan_stats', {}).get('duration')
            }
            response_data['full_report_url'] = url_for('api_v1.get_scan_report', scan_id=scan_id, _external=True)
        except (json.JSONDecodeError, TypeError):
            response_data['error'] = 'Failed to parse results.'

    return jsonify(response_data)


@api_bp.route('/scans/<scan_id>/report', methods=['GET'])
@api_auth_required
def get_scan_report(user, scan_id):
    scan = Scan.query.filter_by(id=scan_id, user_id=user.id).first_or_404()

    if scan.status not in ['completed', 'error']:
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
            'vulnerabilities': results.get('vulnerabilities', [])
        }
        return jsonify(report_data)
    except (json.JSONDecodeError, TypeError):
        return jsonify({
            'code': 'INTERNAL_ERROR',
            'message': 'Failed to load or parse results.'
        }), 500

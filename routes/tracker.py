from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_required, current_user
from extensions import db
from models import Vulnerability, AuditLog
import requests

tracker_bp = Blueprint('tracker', __name__)

@tracker_bp.route('/')
@login_required
def index():
    vulns = Vulnerability.query.filter_by(user_id=current_user.id).order_by(Vulnerability.created_at.desc()).all()
    stats = {s: Vulnerability.query.filter_by(user_id=current_user.id, severity=s).count() for s in ['critical','high','medium','low']}
    stats['open'] = Vulnerability.query.filter_by(user_id=current_user.id, status='open').count()
    stats['resolved'] = Vulnerability.query.filter_by(user_id=current_user.id, status='resolved').count()
    return render_template('tracker/index.html', vulns=vulns, stats=stats)

@tracker_bp.route('/add', methods=['GET', 'POST'])
@login_required
def add_vulnerability():
    if request.method == 'POST':
        vuln = Vulnerability(user_id=current_user.id, title=request.form.get('title'),
            severity=request.form.get('severity'), description=request.form.get('description'),
            cve_id=request.form.get('cve_id'), status='open')
        db.session.add(vuln)
        db.session.add(AuditLog(user_id=current_user.id, action='add_vulnerability', detail=f'Added: {vuln.title}', ip_address=request.remote_addr))
        db.session.commit()
        flash('Vulnerability berhasil ditambahkan!', 'success')
        return redirect(url_for('tracker.index'))
    return render_template('tracker/add.html')

@tracker_bp.route('/update/<int:vuln_id>', methods=['POST'])
@login_required
def update_vulnerability(vuln_id):
    vuln = Vulnerability.query.get_or_404(vuln_id)
    vuln.status = request.form.get('status')
    db.session.add(AuditLog(user_id=current_user.id, action='update_vulnerability', detail=f'Updated {vuln.title} to {vuln.status}', ip_address=request.remote_addr))
    db.session.commit()
    flash('Status berhasil diupdate!', 'success')
    return redirect(url_for('tracker.index'))

@tracker_bp.route('/cve-monitor')
@login_required
def cve_monitor():
    cves = []
    try:
        resp = requests.get('https://cve.circl.lu/api/last/10', timeout=10)
        if resp.status_code == 200: cves = resp.json()
    except: pass
    return render_template('tracker/cve_monitor.html', cves=cves)

@tracker_bp.route('/audit-report')
@login_required
def audit_report():
    logs = AuditLog.query.filter_by(user_id=current_user.id).order_by(AuditLog.created_at.desc()).all()
    return render_template('tracker/audit_report.html', logs=logs)

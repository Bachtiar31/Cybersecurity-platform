from flask import Blueprint, render_template
from flask_login import login_required, current_user
from models import ScanLog, PentestLog, Vulnerability, IDSAlert, AuditLog

dashboard_bp = Blueprint('dashboard', __name__)

@dashboard_bp.route('/')
@login_required
def index():
    stats = {
        'total_scans': ScanLog.query.filter_by(user_id=current_user.id).count(),
        'total_pentests': PentestLog.query.filter_by(user_id=current_user.id).count(),
        'open_vulns': Vulnerability.query.filter_by(user_id=current_user.id, status='open').count(),
        'ids_alerts': IDSAlert.query.filter_by(user_id=current_user.id).count(),
        'critical_vulns': Vulnerability.query.filter_by(user_id=current_user.id, severity='critical').count(),
    }
    recent_scans = ScanLog.query.filter_by(user_id=current_user.id).order_by(ScanLog.created_at.desc()).limit(5).all()
    recent_alerts = IDSAlert.query.filter_by(user_id=current_user.id).order_by(IDSAlert.created_at.desc()).limit(5).all()
    recent_vulns = Vulnerability.query.filter_by(user_id=current_user.id).order_by(Vulnerability.created_at.desc()).limit(5).all()
    audit_logs = AuditLog.query.filter_by(user_id=current_user.id).order_by(AuditLog.created_at.desc()).limit(10).all()
    return render_template('dashboard/index.html', stats=stats, recent_scans=recent_scans,
                           recent_alerts=recent_alerts, recent_vulns=recent_vulns, audit_logs=audit_logs)

from flask import Blueprint, render_template, request
from flask_login import login_required, current_user
from extensions import db
from models import IDSAlert, AuditLog
import re

defense_bp = Blueprint('defense', __name__)

@defense_bp.route('/')
@login_required
def index():
    alerts = IDSAlert.query.filter_by(user_id=current_user.id).order_by(IDSAlert.created_at.desc()).all()
    return render_template('defense/index.html', alerts=alerts)

@defense_bp.route('/ids', methods=['GET', 'POST'])
@login_required
def ids():
    result = None
    if request.method == 'POST':
        log_text = request.form.get('log_text', '')
        alerts = []
        patterns = [
            (r'(\d+\.\d+\.\d+\.\d+).*?(failed|invalid|error)', 'Failed Login', 'medium'),
            (r'(\d+\.\d+\.\d+\.\d+).*?(sql|union|select|drop)', 'SQL Injection', 'critical'),
            (r'(\d+\.\d+\.\d+\.\d+).*?(<script|javascript:|onerror)', 'XSS Attempt', 'high'),
            (r'(\d+\.\d+\.\d+\.\d+).*?(\.\./|etc/passwd)', 'Path Traversal', 'high'),
            (r'(\d+\.\d+\.\d+\.\d+).*?(nmap|nikto|sqlmap)', 'Scanner Detected', 'medium'),
        ]
        for line in log_text.split('\n'):
            for pattern, alert_type, severity in patterns:
                m = re.search(pattern, line, re.IGNORECASE)
                if m:
                    ip = m.group(1)
                    db.session.add(IDSAlert(user_id=current_user.id, alert_type=alert_type, source_ip=ip, description=line[:200], severity=severity))
                    alerts.append({'type': alert_type, 'ip': ip, 'severity': severity})
        db.session.commit()
        result = {'total': len(alerts), 'alerts': alerts}
    return render_template('defense/ids.html', result=result)

@defense_bp.route('/log-analyzer', methods=['GET', 'POST'])
@login_required
def log_analyzer():
    result = None
    if request.method == 'POST':
        lines = request.form.get('log_text', '').strip().split('\n')
        ip_count, status_codes, error_count = {}, {}, 0
        for line in lines:
            m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
            if m: ip_count[m.group(1)] = ip_count.get(m.group(1), 0) + 1
            s = re.search(r'HTTP/\d\.\d" (\d{3})', line)
            if s: status_codes[s.group(1)] = status_codes.get(s.group(1), 0) + 1
            if re.search(r'(error|fail|denied)', line, re.IGNORECASE): error_count += 1
        result = {'total_lines': len(lines), 'error_count': error_count,
                  'top_ips': sorted(ip_count.items(), key=lambda x: x[1], reverse=True)[:10], 'status_codes': status_codes}
    return render_template('defense/log_analyzer.html', result=result)

@defense_bp.route('/firewall-manager', methods=['GET', 'POST'])
@login_required
def firewall_manager():
    rules = [
        {'id':1,'action':'ALLOW','protocol':'TCP','source':'ANY','dest_port':'80','description':'Allow HTTP'},
        {'id':2,'action':'ALLOW','protocol':'TCP','source':'ANY','dest_port':'443','description':'Allow HTTPS'},
        {'id':3,'action':'ALLOW','protocol':'TCP','source':'192.168.1.0/24','dest_port':'22','description':'Allow SSH LAN'},
        {'id':4,'action':'DENY','protocol':'ANY','source':'ANY','dest_port':'ANY','description':'Default Deny'},
    ]
    message = None
    if request.method == 'POST':
        rules.append({'id': len(rules)+1, 'action': request.form.get('action'), 'protocol': request.form.get('protocol'),
                      'source': request.form.get('source'), 'dest_port': request.form.get('dest_port'), 'description': request.form.get('description')})
        db.session.add(AuditLog(user_id=current_user.id, action='add_firewall_rule', detail=str(rules[-1]), ip_address=request.remote_addr))
        db.session.commit()
        message = {'type': 'success', 'text': 'Rule berhasil ditambahkan!'}
    return render_template('defense/firewall_manager.html', rules=rules, message=message)

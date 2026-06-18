from flask import Blueprint, render_template, request
from flask_login import login_required, current_user
from extensions import db
from models import ScanLog
import socket, json
import dns.resolver
import requests

scanning_bp = Blueprint('scanning', __name__)

def log_scan(user_id, scan_type, target, result):
    db.session.add(ScanLog(user_id=user_id, scan_type=scan_type, target=target, result=json.dumps(result)))
    db.session.commit()

@scanning_bp.route('/')
@login_required
def index():
    scans = ScanLog.query.filter_by(user_id=current_user.id).order_by(ScanLog.created_at.desc()).all()
    return render_template('scanning/index.html', scans=scans)

@scanning_bp.route('/port-scanner', methods=['GET', 'POST'])
@login_required
def port_scanner():
    result = None
    if request.method == 'POST':
        target = request.form.get('target')
        port_range = request.form.get('port_range', '1-1024')
        open_ports = []
        try:
            start, end = map(int, port_range.split('-'))
            for port in range(start, min(end + 1, start + 200)):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                if sock.connect_ex((target, port)) == 0:
                    try: service = socket.getservbyport(port)
                    except: service = 'unknown'
                    open_ports.append({'port': port, 'service': service})
                sock.close()
            result = {'target': target, 'open_ports': open_ports, 'total': len(open_ports)}
            log_scan(current_user.id, 'port_scanner', target, result)
        except Exception as e:
            result = {'error': str(e)}
    return render_template('scanning/port_scanner.html', result=result)

@scanning_bp.route('/subdomain-enumerator', methods=['GET', 'POST'])
@login_required
def subdomain_enumerator():
    result = None
    if request.method == 'POST':
        domain = request.form.get('domain')
        wordlist = ['www','mail','ftp','admin','api','dev','staging','test','blog','shop','app','portal','vpn','cdn']
        found = []
        for sub in wordlist:
            try:
                answers = dns.resolver.resolve(f'{sub}.{domain}', 'A')
                found.append({'subdomain': f'{sub}.{domain}', 'ips': [str(r) for r in answers]})
            except: pass
        result = {'domain': domain, 'found': found, 'total': len(found)}
        log_scan(current_user.id, 'subdomain_enumerator', domain, result)
    return render_template('scanning/subdomain_enumerator.html', result=result)

@scanning_bp.route('/web-vulnerability-scanner', methods=['GET', 'POST'])
@login_required
def web_vulnerability_scanner():
    result = None
    if request.method == 'POST':
        url = request.form.get('url')
        findings = []
        try:
            resp = requests.get(url, timeout=10, verify=False)
            for h in ['X-Frame-Options','X-XSS-Protection','X-Content-Type-Options','Strict-Transport-Security','Content-Security-Policy']:
                if h not in resp.headers:
                    findings.append({'type': 'Missing Header', 'detail': f'Missing {h}', 'severity': 'medium'})
            if 'Server' in resp.headers:
                findings.append({'type': 'Info Disclosure', 'detail': f'Server: {resp.headers["Server"]}', 'severity': 'low'})
            if url.startswith('http://'):
                findings.append({'type': 'No HTTPS', 'detail': 'Site not using HTTPS', 'severity': 'high'})
            result = {'url': url, 'status_code': resp.status_code, 'findings': findings, 'total': len(findings)}
            log_scan(current_user.id, 'web_vulnerability_scanner', url, result)
        except Exception as e:
            result = {'error': str(e)}
    return render_template('scanning/web_vulnerability_scanner.html', result=result)

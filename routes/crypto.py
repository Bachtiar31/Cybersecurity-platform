from flask import Blueprint, render_template, request
from flask_login import login_required, current_user
from extensions import db
from models import CryptoLog
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64, re

crypto_bp = Blueprint('crypto', __name__)

def get_key(password):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b'cybersec_2024', iterations=100000)
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))

@crypto_bp.route('/')
@login_required
def index():
    logs = CryptoLog.query.filter_by(user_id=current_user.id).order_by(CryptoLog.created_at.desc()).all()
    return render_template('crypto/index.html', logs=logs)

@crypto_bp.route('/password-manager', methods=['GET', 'POST'])
@login_required
def password_manager():
    message = None
    if request.method == 'POST':
        action = request.form.get('action')
        site = request.form.get('site')
        master_key = request.form.get('master_key')
        f = Fernet(get_key(master_key))
        if action == 'store':
            encrypted = f.encrypt(request.form.get('password','').encode()).decode()
            db.session.add(CryptoLog(user_id=current_user.id, operation='store_password',
                detail=f'Site:{site}|User:{request.form.get("username","")}|Enc:{encrypted}'))
            db.session.commit()
            message = {'type': 'success', 'text': f'Password untuk {site} berhasil disimpan!'}
        elif action == 'retrieve':
            logs = CryptoLog.query.filter_by(user_id=current_user.id, operation='store_password').all()
            found = None
            for l in logs:
                if f'Site:{site}|' in l.detail:
                    try: found = f.decrypt(l.detail.split('|Enc:')[1].encode()).decode()
                    except: pass
            message = {'type': 'success', 'text': f'Password: {found}'} if found else {'type': 'danger', 'text': 'Tidak ditemukan atau master key salah.'}
    return render_template('crypto/password_manager.html', message=message)

@crypto_bp.route('/password-strength', methods=['GET', 'POST'])
@login_required
def password_strength():
    result = None
    if request.method == 'POST':
        pwd = request.form.get('password')
        score, feedback = 0, []
        for ok, msg in [(len(pwd)>=8,'Minimal 8 karakter'),(len(pwd)>=12,None),(bool(re.search(r'[A-Z]',pwd)),'Tambahkan huruf kapital'),(bool(re.search(r'[a-z]',pwd)),'Tambahkan huruf kecil'),(bool(re.search(r'\d',pwd)),'Tambahkan angka'),(bool(re.search(r'[!@#$%^&*]',pwd)),'Tambahkan karakter spesial')]:
            if ok: score += 1
            elif msg: feedback.append(msg)
        levels = ['Sangat Lemah','Sangat Lemah','Lemah','Sedang','Kuat','Sangat Kuat','Sangat Kuat']
        result = {'score': score, 'max': 6, 'level': levels[score], 'feedback': feedback}
        db.session.add(CryptoLog(user_id=current_user.id, operation='password_strength', detail=f'Score:{score}/6'))
        db.session.commit()
    return render_template('crypto/password_strength.html', result=result)

@crypto_bp.route('/file-encryption', methods=['GET', 'POST'])
@login_required
def file_encryption():
    result = None
    if request.method == 'POST':
        action = request.form.get('action')
        f = Fernet(get_key(request.form.get('password')))
        try:
            if action == 'encrypt':
                result = {'action': 'Enkripsi', 'output': f.encrypt(request.form.get('text').encode()).decode()}
            else:
                result = {'action': 'Dekripsi', 'output': f.decrypt(request.form.get('text').encode()).decode()}
            db.session.add(CryptoLog(user_id=current_user.id, operation=action, detail='Done'))
            db.session.commit()
        except Exception as e:
            result = {'error': str(e)}
    return render_template('crypto/file_encryption.html', result=result)

from flask import Flask
from extensions import db, login_manager
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.scanning import scanning_bp
from routes.crypto import crypto_bp
from routes.defense import defense_bp
from routes.pentest import pentest_bp
from routes.tracker import tracker_bp
import os

def create_app():
    app = Flask(__name__)
    app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'cybersec-secret-key-2024')
    app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///cybersec.db')
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = 'auth.login'

    app.register_blueprint(auth_bp, url_prefix='/auth')
    app.register_blueprint(dashboard_bp, url_prefix='/')
    app.register_blueprint(scanning_bp, url_prefix='/scanning')
    app.register_blueprint(crypto_bp, url_prefix='/crypto')
    app.register_blueprint(defense_bp, url_prefix='/defense')
    app.register_blueprint(pentest_bp, url_prefix='/pentest')
    app.register_blueprint(tracker_bp, url_prefix='/tracker')

    with app.app_context():
        db.create_all()

    return app

if __name__ == '__main__':
    app = create_app()
    app.run(debug=True, host='0.0.0.0', port=5000)

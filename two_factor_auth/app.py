from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
import pyotp
import qrcode
import io
import base64
import requests
import json
from datetime import datetime, timedelta
import secrets
import string
import bcrypt
from database import db
from config import Config

app = Flask(__name__)
app.config.from_object(Config)
app.secret_key = Config.SECRET_KEY

login_manager = LoginManager(app)
login_manager.login_view = 'login'

# Класс пользователя для Flask-Login
class User(UserMixin):
    def __init__(self, user_data):
        self.id = user_data['id']
        self.username = user_data['username']
        self.totp_secret = user_data['totp_secret']
        self.vk_user_id = user_data['vk_user_id']
        self.is_2fa_enabled = user_data['is_2fa_enabled']

@login_manager.user_loader
def load_user(user_id):
    user_data = db.get_user_by_id(int(user_id))
    if user_data:
        return User(user_data)
    return None

# Вспомогательные функции
def generate_session_token():
    return secrets.token_urlsafe(32)

def verify_password(stored_hash, password):
    return bcrypt.checkpw(password.encode('utf-8'), stored_hash.encode('utf-8'))

# Маршруты
@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        if not username or not password:
            flash('Please fill all fields', 'error')
            return render_template('register.html')
        
        existing_user = db.get_user_by_username(username)
        if existing_user:
            flash('Username already exists', 'error')
            return render_template('register.html')
        
        try:
            user_id = db.create_user(username, password)
            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('login'))
        except Exception as e:
            flash('Registration failed', 'error')
            print(f"Registration error: {e}")
    
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        user_data = db.get_user_by_username(username)
        if user_data and verify_password(user_data['password_hash'], password):
            # Логируем успешную попытку
            db.log_login_attempt(
                user_data['id'], 
                True, 
                request.remote_addr, 
                request.headers.get('User-Agent')
            )
            
            if user_data['is_2fa_enabled']:
                # Создаем сессию для 2FA
                session_token = generate_session_token()
                db.create_2fa_session(user_data['id'], session_token)
                session['2fa_session'] = session_token
                session['user_id'] = user_data['id']
                return redirect(url_for('verify_2fa'))
            else:
                user = User(user_data)
                login_user(user)
                return redirect(url_for('dashboard'))
        else:
            # Логируем неудачную попытку
            if user_data:
                db.log_login_attempt(
                    user_data['id'], 
                    False, 
                    request.remote_addr, 
                    request.headers.get('User-Agent')
                )
            flash('Invalid credentials', 'error')
    
    return render_template('login.html')

@app.route('/verify-2fa', methods=['GET', 'POST'])
def verify_2fa():
    session_token = session.get('2fa_session')
    user_id = session.get('user_id')
    
    if not session_token or not user_id:
        flash('Session expired', 'error')
        return redirect(url_for('login'))
    
    session_data = db.get_2fa_session(session_token)
    if not session_data:
        flash('Session expired', 'error')
        return redirect(url_for('login'))
    
    user_data = db.get_user_by_id(user_id)
    if not user_data:
        flash('User not found', 'error')
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        method = request.form.get('method', 'totp')
        
        if method == 'totp':
            totp_code = request.form.get('totp_code')
            if totp_code and user_data['totp_secret']:
                totp = pyotp.TOTP(user_data['totp_secret'])
                if totp.verify(totp_code):
                    user = User(user_data)
                    login_user(user)
                    db.delete_2fa_session(session_token)
                    session.pop('2fa_session', None)
                    session.pop('user_id', None)
                    return redirect(url_for('dashboard'))
                else:
                    flash('Invalid TOTP code', 'error')
        
        elif method == 'vk':
            # Перенаправляем на VK OAuth
            vk_auth_url = f"https://oauth.vk.com/authorize?client_id={Config.VK_APP_ID}&redirect_uri={Config.VK_REDIRECT_URI}&response_type=code&v=5.131&state={session_token}"
            return redirect(vk_auth_url)
    
    return render_template('verify_2fa.html', username=user_data['username'])

@app.route('/vk_callback')
def vk_callback():
    code = request.args.get('code')
    state = request.args.get('state')  # session_token
    
    if not code or not state:
        flash('VK authentication failed', 'error')
        return redirect(url_for('login'))
    
    # Проверяем сессию
    session_data = db.get_2fa_session(state)
    if not session_data:
        flash('Session expired', 'error')
        return redirect(url_for('login'))
    
    # Получаем access token от VK
    token_url = "https://oauth.vk.com/access_token"
    token_params = {
        'client_id': Config.VK_APP_ID,
        'client_secret': Config.VK_APP_SECRET,
        'redirect_uri': Config.VK_REDIRECT_URI,
        'code': code
    }
    
    try:
        response = requests.get(token_url, params=token_params)
        token_data = response.json()
        
        if 'access_token' in token_data and 'user_id' in token_data:
            vk_user_id = str(token_data['user_id'])
            
            # Проверяем, что VK user_id совпадает с сохраненным
            user_data = db.get_user_by_id(session_data['user_id'])
            if user_data and user_data['vk_user_id'] == vk_user_id:
                user = User(user_data)
                login_user(user)
                db.delete_2fa_session(state)
                session.pop('2fa_session', None)
                session.pop('user_id', None)
                return redirect(url_for('dashboard'))
            else:
                flash('VK account not linked to this user', 'error')
        else:
            flash('VK authentication failed', 'error')
    
    except Exception as e:
        print(f"VK auth error: {e}")
        flash('VK authentication failed', 'error')
    
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', user=current_user)

@app.route('/profile')
@login_required
def profile():
    user_data = db.get_user_by_id(current_user.id)
    return render_template('profile.html', user=user_data)

@app.route('/setup-2fa', methods=['POST'])
@login_required
def setup_2fa():
    method = request.form.get('method')
    
    if method == 'totp':
        # Генерируем новый TOTP секрет
        totp_secret = pyotp.random_base32()
        db.update_user_2fa(current_user.id, totp_secret=totp_secret, is_2fa_enabled=True)
        
        # Генерируем QR код
        totp = pyotp.TOTP(totp_secret)
        provisioning_url = totp.provisioning_uri(
            name=current_user.username,
            issuer_name=Config.TOTP_ISSUER
        )
        
        # Создаем QR код
        qr = qrcode.QRCode(version=1, box_size=10, border=5)
        qr.add_data(provisioning_url)
        qr.make(fit=True)
        
        img = qr.make_image(fill_color="black", back_color="white")
        img_buffer = io.BytesIO()
        img.save(img_buffer, format='PNG')
        img_str = base64.b64encode(img_buffer.getvalue()).decode()
        
        return jsonify({
            'success': True,
            'secret': totp_secret,
            'qr_code': f"data:image/png;base64,{img_str}"
        })
    
    elif method == 'vk':
        # Для VK просто включаем 2FA
        db.update_user_2fa(current_user.id, is_2fa_enabled=True)
        return jsonify({'success': True})
    
    return jsonify({'success': False, 'error': 'Invalid method'})

@app.route('/link-vk')
@login_required
def link_vk():
    # Перенаправляем на VK OAuth для привязки аккаунта
    vk_auth_url = f"https://oauth.vk.com/authorize?client_id={Config.VK_APP_ID}&redirect_uri={Config.VK_REDIRECT_URI}&response_type=code&v=5.131&state=link_{current_user.id}"
    return redirect(vk_auth_url)

@app.route('/vk_link_callback')
def vk_link_callback():
    code = request.args.get('code')
    state = request.args.get('state')  # format: link_userid
    
    if not code or not state or not state.startswith('link_'):
        flash('VK linking failed', 'error')
        return redirect(url_for('profile'))
    
    user_id = state.split('_')[1]
    
    # Получаем access token от VK
    token_url = "https://oauth.vk.com/access_token"
    token_params = {
        'client_id': Config.VK_APP_ID,
        'client_secret': Config.VK_APP_SECRET,
        'redirect_uri': Config.VK_REDIRECT_URI,
        'code': code
    }
    
    try:
        response = requests.get(token_url, params=token_params)
        token_data = response.json()
        
        if 'access_token' in token_data and 'user_id' in token_data:
            vk_user_id = str(token_data['user_id'])
            
            # Сохраняем VK user_id
            db.update_user_2fa(int(user_id), vk_user_id=vk_user_id)
            flash('VK account linked successfully!', 'success')
        else:
            flash('VK linking failed', 'error')
    
    except Exception as e:
        print(f"VK linking error: {e}")
        flash('VK linking failed', 'error')
    
    return redirect(url_for('profile'))

@app.route('/disable-2fa', methods=['POST'])
@login_required
def disable_2fa():
    db.update_user_2fa(current_user.id, totp_secret=None, vk_user_id=None, is_2fa_enabled=False)
    flash('2FA disabled successfully', 'success')
    return redirect(url_for('profile'))

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out', 'success')
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
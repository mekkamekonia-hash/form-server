import pyodbc
from contextlib import contextmanager
from config import Config
import bcrypt

class Database:
    def __init__(self):
        self.connection_string = self._get_connection_string()
        self._init_database()

    def _get_connection_string(self):
        return (
            f"DRIVER={{{Config.MSSQL_DRIVER}}};"
            f"SERVER={Config.MSSQL_SERVER};"
            f"DATABASE={Config.MSSQL_DATABASE};"
            f"UID={Config.MSSQL_USERNAME};"
            f"PWD={Config.MSSQL_PASSWORD};"
            "Trusted_Connection=no;"
        )

    @contextmanager
    def get_connection(self):
        conn = None
        try:
            conn = pyodbc.connect(self.connection_string)
            yield conn
        except Exception as e:
            print(f"Database connection error: {e}")
            raise
        finally:
            if conn:
                conn.close()

    def _init_database(self):
        # Создание базы данных если не существует
        master_conn_str = (
            f"DRIVER={{{Config.MSSQL_DRIVER}}};"
            f"SERVER={Config.MSSQL_SERVER};"
            f"UID={Config.MSSQL_USERNAME};"
            f"PWD={Config.MSSQL_PASSWORD};"
            "Trusted_Connection=no;"
        )
        
        try:
            with pyodbc.connect(master_conn_str, autocommit=True) as conn:
                cursor = conn.cursor()
                # Проверяем существование базы данных
                cursor.execute(f"SELECT name FROM master.dbo.sysdatabases WHERE name = '{Config.MSSQL_DATABASE}'")
                if not cursor.fetchone():
                    cursor.execute(f"CREATE DATABASE {Config.MSSQL_DATABASE}")
                    print(f"Database {Config.MSSQL_DATABASE} created successfully")
        except Exception as e:
            print(f"Error creating database: {e}")

        # Создание таблиц
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Таблица пользователей
            cursor.execute("""
                IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='users' AND xtype='U')
                CREATE TABLE users (
                    id INT IDENTITY(1,1) PRIMARY KEY,
                    username NVARCHAR(80) UNIQUE NOT NULL,
                    password_hash NVARCHAR(120) NOT NULL,
                    totp_secret NVARCHAR(32),
                    vk_user_id NVARCHAR(50),
                    is_2fa_enabled BIT DEFAULT 0,
                    created_at DATETIME DEFAULT GETDATE()
                )
            """)
            
            # Таблица попыток входа
            cursor.execute("""
                IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='login_attempts' AND xtype='U')
                CREATE TABLE login_attempts (
                    id INT IDENTITY(1,1) PRIMARY KEY,
                    user_id INT,
                    attempt_time DATETIME DEFAULT GETDATE(),
                    success BIT,
                    ip_address NVARCHAR(45),
                    user_agent NVARCHAR(255),
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
            """)
            
            # Таблица сессий 2FA
            cursor.execute("""
                IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='twofa_sessions' AND xtype='U')
                CREATE TABLE twofa_sessions (
                    id INT IDENTITY(1,1) PRIMARY KEY,
                    user_id INT,
                    session_token NVARCHAR(64) UNIQUE,
                    created_at DATETIME DEFAULT GETDATE(),
                    expires_at DATETIME,
                    FOREIGN KEY (user_id) REFERENCES users(id)
                )
            """)
            
            conn.commit()

    def create_user(self, username, password):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
            cursor.execute(
                "INSERT INTO users (username, password_hash) OUTPUT INSERTED.id VALUES (?, ?)",
                (username, password_hash)
            )
            user_id = cursor.fetchone()[0]
            conn.commit()
            return user_id

    def get_user_by_username(self, username):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, username, password_hash, totp_secret, vk_user_id, is_2fa_enabled FROM users WHERE username = ?",
                (username,)
            )
            row = cursor.fetchone()
            if row:
                return {
                    'id': row[0],
                    'username': row[1],
                    'password_hash': row[2],
                    'totp_secret': row[3],
                    'vk_user_id': row[4],
                    'is_2fa_enabled': row[5]
                }
            return None

    def get_user_by_id(self, user_id):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, username, password_hash, totp_secret, vk_user_id, is_2fa_enabled FROM users WHERE id = ?",
                (user_id,)
            )
            row = cursor.fetchone()
            if row:
                return {
                    'id': row[0],
                    'username': row[1],
                    'password_hash': row[2],
                    'totp_secret': row[3],
                    'vk_user_id': row[4],
                    'is_2fa_enabled': row[5]
                }
            return None

    def update_user_2fa(self, user_id, totp_secret=None, vk_user_id=None, is_2fa_enabled=None):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            updates = []
            params = []
            
            if totp_secret is not None:
                updates.append("totp_secret = ?")
                params.append(totp_secret)
            
            if vk_user_id is not None:
                updates.append("vk_user_id = ?")
                params.append(vk_user_id)
            
            if is_2fa_enabled is not None:
                updates.append("is_2fa_enabled = ?")
                params.append(is_2fa_enabled)
            
            if updates:
                query = f"UPDATE users SET {', '.join(updates)} WHERE id = ?"
                params.append(user_id)
                cursor.execute(query, params)
                conn.commit()

    def create_2fa_session(self, user_id, session_token, expires_minutes=10):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            expires_at = f"DATEADD(MINUTE, {expires_minutes}, GETDATE())"
            cursor.execute(
                f"INSERT INTO twofa_sessions (user_id, session_token, expires_at) VALUES (?, ?, {expires_at})",
                (user_id, session_token)
            )
            conn.commit()

    def get_2fa_session(self, session_token):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT user_id, created_at, expires_at FROM twofa_sessions WHERE session_token = ? AND expires_at > GETDATE()",
                (session_token,)
            )
            row = cursor.fetchone()
            if row:
                return {
                    'user_id': row[0],
                    'created_at': row[1],
                    'expires_at': row[2]
                }
            return None

    def delete_2fa_session(self, session_token):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "DELETE FROM twofa_sessions WHERE session_token = ?",
                (session_token,)
            )
            conn.commit()

    def log_login_attempt(self, user_id, success, ip_address, user_agent):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO login_attempts (user_id, success, ip_address, user_agent) VALUES (?, ?, ?, ?)",
                (user_id, success, ip_address, user_agent)
            )
            conn.commit()

# Глобальный экземпляр базы данных
db = Database()
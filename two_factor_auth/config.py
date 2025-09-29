import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'your-secret-key-here')
    
    # MSSQL настройки
    MSSQL_SERVER = os.getenv('MSSQL_SERVER', 'localhost')
    MSSQL_DATABASE = os.getenv('MSSQL_DATABASE', 'TwoFactorAuth')
    MSSQL_USERNAME = os.getenv('MSSQL_USERNAME', 'sa')
    MSSQL_PASSWORD = os.getenv('MSSQL_PASSWORD', 'your_password')
    MSSQL_DRIVER = os.getenv('MSSQL_DRIVER', 'ODBC Driver 17 for SQL Server')
    
    # VK API настройки
    VK_APP_ID = os.getenv('VK_APP_ID', '')
    VK_APP_SECRET = os.getenv('VK_APP_SECRET', '')
    VK_REDIRECT_URI = os.getenv('VK_REDIRECT_URI', 'http://localhost:5000/vk_callback')
    
    # Настройки 2FA
    TOTP_ISSUER = 'MySecureApp'
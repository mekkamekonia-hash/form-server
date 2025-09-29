try:
    from flask import Flask
    from flask_login import LoginManager
    import bcrypt
    import pyotp
    import pyodbc
    print("All imports successful!")
except ImportError as e:
    print(f"Import error: {e}")
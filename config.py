import os
import pymysql

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

class MySQLRow:
    def __init__(self, cursor, row_tuple):
        self._fields = [desc[0] for desc in cursor.description]
        self._data = row_tuple
        self._dict = dict(zip(self._fields, row_tuple))

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._data[key]
        return self._dict[key]

    def keys(self):
        return self._fields

    def values(self):
        return self._data

    def items(self):
        return self._dict.items()

    def __len__(self):
        return len(self._data)

    def __iter__(self):
        return iter(self._data)

    def __repr__(self):
        return repr(self._dict)

class MySQLCustomCursor(pymysql.cursors.Cursor):
    def execute(self, query, args=None):
        if query:
            query = query.replace('?', '%s')
        return super().execute(query, args)

    def executemany(self, query, args):
        if query:
            query = query.replace('?', '%s')
        return super().executemany(query, args)

    def fetchone(self):
        row = super().fetchone()
        if row is None:
            return None
        return MySQLRow(self, row)

    def fetchall(self):
        rows = super().fetchall()
        return [MySQLRow(self, row) for row in rows]

    def fetchmany(self, size=None):
        rows = super().fetchmany(size)
        return [MySQLRow(self, row) for row in rows]

class Config:
    # Flask Security
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'super-secret-key-for-sme-cybersecurity-dashboard'
    
    # Database
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    DATABASE_PATH = os.path.join(BASE_DIR, 'database.db')
    
    # MySQL Database Configuration
    MYSQL_HOST = os.environ.get('MYSQL_HOST') or 'localhost'
    MYSQL_PORT = int(os.environ.get('MYSQL_PORT') or 3306)
    MYSQL_USER = os.environ.get('MYSQL_USER') or 'root'
    MYSQL_PASSWORD = os.environ.get('MYSQL_PASSWORD') or ''
    MYSQL_DB = os.environ.get('MYSQL_DB') or 'cyber_dashboard'
    
    # URL encode the password to handle special characters (like '@')
    from urllib.parse import quote_plus
    SQLALCHEMY_DATABASE_URI = f"mysql+pymysql://{MYSQL_USER}:{quote_plus(MYSQL_PASSWORD)}@{MYSQL_HOST}:{MYSQL_PORT}/{MYSQL_DB}"
    
    # Upload Directories
    UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
    REPORTS_FOLDER = os.path.join(BASE_DIR, 'reports')
    ALLOWED_EXTENSIONS = {'csv', 'txt', 'json'}
    ALLOWED_FILE_EXTENSIONS = {'csv', 'txt', 'json', 'png', 'jpg', 'jpeg', 'zip', 'exe', 'pdf'} # broad uploads
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB limit
    
    # ML Models Directories
    DATASETS_DIR = os.path.join(BASE_DIR, 'datasets')
    MODELS_DIR = os.path.join(BASE_DIR, 'trained_models')
    
    # AI Ollama configuration
    OLLAMA_API_URL = 'http://localhost:11434/api/chat'
    OLLAMA_MODEL = 'llama3'
    
    # SMTP Email Configuration
    SMTP_SERVER = os.environ.get('SMTP_SERVER') or 'smtp.gmail.com'
    SMTP_PORT = int(os.environ.get('SMTP_PORT') or 587)
    SMTP_USER = os.environ.get('SMTP_USER') or ''
    SMTP_PASSWORD = os.environ.get('SMTP_PASSWORD') or ''
    SMTP_FROM = os.environ.get('SMTP_FROM') or ''
    SMTP_USE_TLS = os.environ.get('SMTP_USE_TLS') or 'True'
    
    # SOAR & Firewall Settings
    # SIMULATION_MODE = True uses simulated logs for network blocking and user lockouts.
    # If False, runs real OS command line calls (e.g. netsh firewall on Windows, iptables on Linux).
    SIMULATION_MODE = True
    
    # Automatic Response Settings
    AUTO_PREVENT_THRESHOLD = 75.0  # Threat score threshold to trigger SOAR automatic actions
    MAX_LOGIN_ATTEMPTS = 5         # Account lockout limit
    
    # Ensure necessary folders exist
    @classmethod
    def init_folders(cls):
        folders = [cls.UPLOAD_FOLDER, cls.REPORTS_FOLDER, cls.DATASETS_DIR, cls.MODELS_DIR]
        for folder in folders:
            if not os.path.exists(folder):
                os.makedirs(folder)

    @classmethod
    def get_db_connection(cls):
        import pymysql
        try:
            conn = pymysql.connect(
                host=cls.MYSQL_HOST,
                port=cls.MYSQL_PORT,
                user=cls.MYSQL_USER,
                password=cls.MYSQL_PASSWORD,
                database=cls.MYSQL_DB,
                charset='utf8mb4',
                cursorclass=MySQLCustomCursor
            )
        except pymysql.err.OperationalError as e:
            if e.args[0] == 1049:  # Unknown database
                temp_conn = pymysql.connect(
                    host=cls.MYSQL_HOST,
                    port=cls.MYSQL_PORT,
                    user=cls.MYSQL_USER,
                    password=cls.MYSQL_PASSWORD,
                    charset='utf8mb4'
                )
                with temp_conn.cursor() as cursor:
                    cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{cls.MYSQL_DB}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
                temp_conn.close()
                conn = pymysql.connect(
                    host=cls.MYSQL_HOST,
                    port=cls.MYSQL_PORT,
                    user=cls.MYSQL_USER,
                    password=cls.MYSQL_PASSWORD,
                    database=cls.MYSQL_DB,
                    charset='utf8mb4',
                    cursorclass=MySQLCustomCursor
                )
            else:
                raise e
        return conn

    @classmethod
    def load_smtp_config(cls):
        import json
        config_file = os.path.join(cls.BASE_DIR, 'smtp_config.json')
        if os.path.exists(config_file):
            try:
                with open(config_file, 'r') as f:
                    data = json.load(f)
                    cls.SMTP_SERVER = data.get('smtp_server', cls.SMTP_SERVER)
                    cls.SMTP_PORT = int(data.get('smtp_port', cls.SMTP_PORT))
                    cls.SMTP_USER = data.get('smtp_user', cls.SMTP_USER)
                    cls.SMTP_PASSWORD = data.get('smtp_password', cls.SMTP_PASSWORD)
                    cls.SMTP_FROM = data.get('smtp_from', cls.SMTP_FROM)
                    cls.SMTP_USE_TLS = data.get('smtp_use_tls', cls.SMTP_USE_TLS)
            except Exception as e:
                print(f"Error loading smtp_config.json: {e}", flush=True)

    @classmethod
    def save_smtp_config(cls, server, port, user, password, smtp_from, use_tls):
        import json
        config_file = os.path.join(cls.BASE_DIR, 'smtp_config.json')
        data = {
            'smtp_server': server,
            'smtp_port': int(port),
            'smtp_user': user,
            'smtp_password': password,
            'smtp_from': smtp_from,
            'smtp_use_tls': use_tls
        }
        try:
            with open(config_file, 'w') as f:
                json.dump(data, f, indent=4)
            # Reload configs immediately
            cls.load_smtp_config()
            return True, "SMTP configuration saved successfully."
        except Exception as e:
            return False, f"Failed to save SMTP config: {str(e)}"

Config.init_folders()
Config.load_smtp_config()

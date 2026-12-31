# Deliberately vulnerable Python fixture (SAFE — fake data only)
import hashlib
import subprocess
import tempfile
import yaml

# Safe placeholder suppressed / ignored:
api_key = "your_api_key_placeholder_value"

def run_query(cursor, user_id):
    return cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")

def run_cmd(cmd):
    return subprocess.run(cmd, shell=True)

def load_cfg(raw):
    return yaml.load(raw)

def weak_hash(data):
    return hashlib.md5(data).hexdigest()

def tmp_name():
    return tempfile.mktemp()

auth_enabled = false

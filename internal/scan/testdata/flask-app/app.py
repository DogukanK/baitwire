import os
from flask import Flask
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev')
DB = os.getenv("SQLALCHEMY_DATABASE_URI")
@app.route("/status")
def status():
    return "ok"

import os

from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from flask import Flask, make_response
from flask_cors import CORS

app = Flask(__name__)
api = FastAPI()

# ruleid: 8200.python.django-debug-true
DEBUG = True
# ruleid: 8200.python.django-debug-true
TEMPLATE_DEBUG = True
# ok: 8200.python.django-debug-true
ALLOWED_HOSTS = ["example.com"]
# ok: 8200.python.django-debug-true
DEBUG = os.environ.get("DJANGO_DEBUG") == "1"
# ok: 8200.python.django-debug-true
USE_TZ = True


def toggles():
    # ok: 8200.python.django-debug-true
    DEBUG = True
    return DEBUG


# ruleid: 8200.python.hardcoded-secret-key
SECRET_KEY = "fixture-django-insecure-not-a-real-key"
# ruleid: 8200.python.hardcoded-secret-key
app.secret_key = "fixture-flask-not-a-real-key"
# ruleid: 8200.python.hardcoded-secret-key
app.config["SECRET_KEY"] = "fixture-flask-not-a-real-key"
# ok: 8200.python.hardcoded-secret-key
app.secret_key = os.environ["FLASK_SECRET_KEY"]
# ok: 8200.python.hardcoded-secret-key
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY")
# ok: 8200.python.hardcoded-secret-key
SECRET_KEY_FILE = "/run/secrets/django"

# ruleid: 8200.python.csrf-protection-disabled
WTF_CSRF_ENABLED = False
# ruleid: 8200.python.csrf-protection-disabled
app.config["WTF_CSRF_ENABLED"] = False
# ok: 8200.python.csrf-protection-disabled
WTF_CSRF_TIME_LIMIT = 3600
# ok: 8200.python.csrf-protection-disabled
app.config["WTF_CSRF_ENABLED"] = True


# ruleid: 8200.python.csrf-protection-disabled
@csrf_exempt
def update_email(request):
    request.user.email = request.POST["email"]
    request.user.save()


# ruleid: 8200.python.csrf-protection-disabled
@method_decorator(csrf_exempt, name="dispatch")
class TransferView(View):
    def post(self, request):
        return None


# ok: 8200.python.csrf-protection-disabled
@login_required
def profile(request):
    return None


# ruleid: 8200.python.insecure-cookie-flags
SESSION_COOKIE_SECURE = False
# ruleid: 8200.python.insecure-cookie-flags
SESSION_COOKIE_HTTPONLY = False
# ok: 8200.python.insecure-cookie-flags
CSRF_COOKIE_SECURE = True
# ok: 8200.python.insecure-cookie-flags
SESSION_COOKIE_SAMESITE = "Lax"


@app.route("/login")
def login():
    resp = make_response("ok")
    # ruleid: 8200.python.insecure-cookie-flags
    resp.set_cookie("sid", "v", httponly=False, secure=True)
    # ok: 8200.python.insecure-cookie-flags
    resp.set_cookie("sid", "v", httponly=True, secure=True, samesite="Lax")
    return resp


# ruleid: 8200.python.cors-any-origin-with-credentials
api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"])
# ruleid: 8200.python.cors-any-origin-with-credentials
CORS(app, supports_credentials=True)
# ruleid: 8200.python.cors-any-origin-with-credentials
CORS(app, origins="*", supports_credentials=True)
# ok: 8200.python.cors-any-origin-with-credentials
api.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)
# ok: 8200.python.cors-any-origin-with-credentials
CORS(app, origins=["https://app.example.com"], supports_credentials=True)
# ok: 8200.python.cors-any-origin-with-credentials
CORS(app)

CORS_ALLOW_CREDENTIALS = True
# ruleid: 8200.python.cors-any-origin-with-credentials
CORS_ALLOW_ALL_ORIGINS = True
# ok: 8200.python.cors-any-origin-with-credentials
CORS_ALLOWED_ORIGINS = ["https://app.example.com"]

if __name__ == "__main__":
    # ruleid: 8200.python.flask-debug-enabled
    app.run(debug=True)
    # ruleid: 8200.python.flask-debug-enabled
    app.run(host="0.0.0.0", port=5000, debug=True)
    # ok: 8200.python.flask-debug-enabled
    app.run(host="127.0.0.1", port=5000)
    # ok: 8200.python.flask-debug-enabled
    app.run(debug=False)
    # ok: 8200.python.flask-debug-enabled
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")

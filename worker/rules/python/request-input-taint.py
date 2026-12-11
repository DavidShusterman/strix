import os
import pickle
import subprocess
import shlex
import html
import json

import ldap
import requests
import yaml
from django.http import HttpResponse, HttpResponseRedirect
from django.utils.safestring import mark_safe
from flask import Flask, request, redirect, render_template_string, send_file, url_for
from ldap.filter import escape_filter_chars
from lxml import etree
from markupsafe import Markup
from sqlalchemy import text
from werkzeug.utils import secure_filename

app = Flask(__name__)


# ---------- SQL injection ----------
@app.route("/users")
def users():
    name = request.args.get("name")
    # ruleid: 8200.python.sql-injection-request-input
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
    # ruleid: 8200.python.sql-injection-request-input
    cursor.execute(f"SELECT * FROM users WHERE id = {request.form['id']}")
    query = "SELECT * FROM users WHERE email = '%s'" % request.json["email"]
    # ruleid: 8200.python.sql-injection-request-input
    db.session.execute(text(query))
    # ok: 8200.python.sql-injection-request-input
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
    # ok: 8200.python.sql-injection-request-input
    cursor.execute("SELECT * FROM users WHERE id = %d" % int(request.args["id"]))
    # ok: 8200.python.sql-injection-request-input
    cursor.execute("SELECT * FROM users LIMIT 10")
    return "ok"


def django_users(request):
    order = request.GET.get("order")
    # ruleid: 8200.python.sql-injection-request-input
    rows = User.objects.raw("SELECT * FROM auth_user ORDER BY " + order)
    # ruleid: 8200.python.sql-injection-request-input
    qs = User.objects.extra(where=["name = '%s'" % request.POST["name"]])
    # ok: 8200.python.sql-injection-request-input
    rows2 = User.objects.raw("SELECT * FROM auth_user WHERE id = %s", [request.GET["id"]])
    # ok: 8200.python.sql-injection-request-input
    qs2 = User.objects.filter(name=request.GET.get("name"))
    return rows


# ---------- command injection ----------
@app.route("/ping")
def ping():
    host = request.args.get("host")
    # ruleid: 8200.python.command-injection-request-input
    os.system("ping -c 1 " + host)
    # ruleid: 8200.python.command-injection-request-input
    subprocess.run(f"nslookup {request.form['domain']}", shell=True)
    # ruleid: 8200.python.command-injection-request-input
    out = subprocess.check_output("convert %s out.png" % request.values["file"], shell=True)
    # ok: 8200.python.command-injection-request-input
    subprocess.run(["ping", "-c", "1", host])
    # ok: 8200.python.command-injection-request-input
    os.system("ping -c 1 " + shlex.quote(host))
    # ok: 8200.python.command-injection-request-input
    os.system("uptime")
    return out


# ---------- code injection ----------
@app.route("/calc")
def calc():
    # ruleid: 8200.python.code-injection-request-input
    result = eval(request.args["expr"])
    code = request.form.get("code")
    # ruleid: 8200.python.code-injection-request-input
    exec(code)
    # ok: 8200.python.code-injection-request-input
    data = json.loads(request.args["payload"])
    # ok: 8200.python.code-injection-request-input
    two = eval("1 + 1")
    return str(result)


# ---------- deserialization ----------
@app.route("/load", methods=["POST"])
def load():
    # ruleid: 8200.python.insecure-deserialization-request-input
    obj = pickle.loads(request.data)
    # ruleid: 8200.python.insecure-deserialization-request-input
    cfg = yaml.load(request.form["config"], Loader=yaml.Loader)
    # ruleid: 8200.python.insecure-deserialization-request-input
    prefs = pickle.loads(base64.b64decode(request.cookies.get("prefs")))
    # ok: 8200.python.insecure-deserialization-request-input
    cfg2 = yaml.safe_load(request.form["config"])
    # ok: 8200.python.insecure-deserialization-request-input
    cfg3 = yaml.load(request.form["config"], Loader=yaml.SafeLoader)
    # ok: 8200.python.insecure-deserialization-request-input
    obj2 = json.loads(request.data)
    return "ok"


# ---------- template injection ----------
@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    # ruleid: 8200.python.template-injection-request-input
    page = render_template_string("<h1>Hello " + name + "</h1>")
    # ruleid: 8200.python.template-injection-request-input
    page2 = render_template_string(f"<p>{request.form['bio']}</p>")
    # ruleid: 8200.python.template-injection-request-input
    page3 = jinja_env.from_string(request.json["template"]).render()
    # ok: 8200.python.template-injection-request-input
    page4 = render_template_string("<h1>Hello {{ name }}</h1>", name=name)
    # ok: 8200.python.template-injection-request-input
    page5 = render_template_string("<h1>Hello</h1>")
    return page


# ---------- XSS ----------
def django_search(request):
    q = request.GET.get("q", "")
    # ruleid: 8200.python.xss-request-input
    banner = mark_safe("<b>Results for " + q + "</b>")
    # ruleid: 8200.python.xss-request-input
    resp = HttpResponse("<h1>No results for %s</h1>" % q)
    # ruleid: 8200.python.xss-request-input
    badge = Markup(f"<span>{request.POST['label']}</span>")
    # ok: 8200.python.xss-request-input
    safe1 = mark_safe("<b>Results for " + html.escape(q) + "</b>")
    # ok: 8200.python.xss-request-input
    safe2 = HttpResponse(json.dumps({"q": q}), content_type="application/json")
    # ok: 8200.python.xss-request-input
    safe3 = mark_safe("<b>static</b>")
    return resp


# ---------- SSRF ----------
@app.route("/fetch")
def fetch():
    # ruleid: 8200.python.ssrf-request-input
    r = requests.get(request.args["url"])
    target = request.form.get("target")
    # ruleid: 8200.python.ssrf-request-input
    r2 = requests.post(target, json={})
    # ruleid: 8200.python.ssrf-request-input
    r3 = requests.get(f"http://{request.args['host']}/status")
    # ok: 8200.python.ssrf-request-input
    r4 = requests.get("https://api.example.com/users/" + request.args["id"])
    # ok: 8200.python.ssrf-request-input
    r5 = requests.get(f"https://api.example.com/items/{request.args['id']}")
    # ok: 8200.python.ssrf-request-input
    r6 = requests.post("https://api.example.com/items", json=request.json)
    # ok: 8200.python.ssrf-request-input
    r7 = requests.get("https://api.example.com/health")
    return r.text


# ---------- path traversal ----------
@app.route("/download")
def download():
    name = request.args.get("file")
    # ruleid: 8200.python.path-traversal-request-input
    f = open(os.path.join("/var/app/uploads", name))
    # ruleid: 8200.python.path-traversal-request-input
    resp = send_file("uploads/" + request.args["name"])
    # ruleid: 8200.python.path-traversal-request-input
    os.remove(f"/var/app/uploads/{request.form['name']}")
    # ok: 8200.python.path-traversal-request-input
    f2 = open(os.path.join("/var/app/uploads", secure_filename(name)))
    # ok: 8200.python.path-traversal-request-input
    f3 = open(os.path.join("/var/app/uploads", os.path.basename(name)))
    # ok: 8200.python.path-traversal-request-input
    f4 = open("/var/app/config.json")
    return resp


# ---------- open redirect ----------
@app.route("/go")
def go():
    # ruleid: 8200.python.open-redirect-request-input
    return redirect(request.args.get("next"))


def django_go(request):
    target = request.GET.get("return_to")
    if target:
        # ruleid: 8200.python.open-redirect-request-input
        return HttpResponseRedirect(target)
    if request.GET.get("id"):
        # ok: 8200.python.open-redirect-request-input
        return HttpResponseRedirect("/items/" + request.GET["id"])
    if request.GET.get("page"):
        # ok: 8200.python.open-redirect-request-input
        return redirect(url_for("page", name=request.GET["page"]))
    # ok: 8200.python.open-redirect-request-input
    return redirect("/dashboard")


# ---------- LDAP ----------
@app.route("/ldap-login", methods=["POST"])
def ldap_login():
    user = request.form["username"]
    conn = ldap.initialize("ldap://directory.example.com")
    # ruleid: 8200.python.ldap-injection-request-input
    res = conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, "(uid=" + user + ")")
    # ruleid: 8200.python.ldap-injection-request-input
    res2 = conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, f"(&(uid={request.form['u']})(active=1))")
    # ok: 8200.python.ldap-injection-request-input
    res3 = conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, "(uid=" + escape_filter_chars(user) + ")")
    # ok: 8200.python.ldap-injection-request-input
    res4 = conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, "(objectClass=person)")
    return "ok"


# ---------- XPath ----------
@app.route("/xml-user")
def xml_user():
    name = request.args.get("name")
    tree = etree.parse("users.xml")
    # ruleid: 8200.python.xpath-injection-request-input
    nodes = tree.xpath("//user[@name='" + name + "']")
    # ruleid: 8200.python.xpath-injection-request-input
    nodes2 = tree.xpath(f"//user[@id='{request.args['id']}']/email")
    # ok: 8200.python.xpath-injection-request-input
    nodes3 = tree.xpath("//user[@name=$name]", name=name)
    # ok: 8200.python.xpath-injection-request-input
    nodes4 = tree.xpath("//user")
    return str(len(nodes))

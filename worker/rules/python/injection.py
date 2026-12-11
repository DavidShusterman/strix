import os
import pickle
import subprocess
import json

import jinja2
import yaml
from flask import render_template_string
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import text


def sql_cases(cursor, conn, user_id, name, table):
    # ruleid: 8200.python.sql-injection-string-build
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    # ruleid: 8200.python.sql-injection-string-build
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)
    # ruleid: 8200.python.sql-injection-string-build
    cursor.execute("DELETE FROM {} WHERE id = 1".format(table))
    # ruleid: 8200.python.sql-injection-string-build
    conn.execute(text("SELECT * FROM users WHERE name = '" + name + "'"))
    query = f"UPDATE users SET name = '{name}' WHERE id = {user_id}"
    # ruleid: 8200.python.sql-injection-string-build
    cursor.execute(query)
    # ruleid: 8200.python.sql-injection-string-build
    rows = User.objects.raw("SELECT * FROM auth_user WHERE username = '%s'" % name)
    # ok: 8200.python.sql-injection-string-build
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    # ok: 8200.python.sql-injection-string-build
    cursor.execute("SELECT * FROM users WHERE name = ?", [name])
    # ok: 8200.python.sql-injection-string-build
    conn.execute(text("SELECT * FROM users WHERE id = :id"), {"id": user_id})
    # ok: 8200.python.sql-injection-string-build
    cursor.execute("SELECT id, name " + "FROM users")
    static_query = "SELECT count(*) FROM users"
    # ok: 8200.python.sql-injection-string-build
    cursor.execute(static_query)
    # ok: 8200.python.sql-injection-string-build
    rows2 = User.objects.raw("SELECT * FROM auth_user WHERE username = %s", [name])


def command_cases(filename, host):
    # ruleid: 8200.python.subprocess-shell-true-dynamic
    subprocess.run(f"convert {filename} out.png", shell=True)
    # ruleid: 8200.python.subprocess-shell-true-dynamic
    subprocess.check_output("ping -c 1 " + host, shell=True)
    cmd = "tar -czf backup.tgz %s" % filename
    # ruleid: 8200.python.subprocess-shell-true-dynamic
    subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE)
    # ok: 8200.python.subprocess-shell-true-dynamic
    subprocess.run("git rev-parse HEAD", shell=True)
    # ok: 8200.python.subprocess-shell-true-dynamic
    subprocess.run(["convert", filename, "out.png"])
    # ok: 8200.python.subprocess-shell-true-dynamic
    subprocess.check_output(["ping", "-c", "1", host], shell=False)

    # ruleid: 8200.python.os-system-dynamic
    os.system("rm -rf /tmp/work/" + filename)
    # ruleid: 8200.python.os-system-dynamic
    os.popen(f"nslookup {host}").read()
    # ok: 8200.python.os-system-dynamic
    os.system("clear")
    # ok: 8200.python.os-system-dynamic
    os.popen("uptime").read()
    # ok: 8200.python.os-system-dynamic
    os.remove(filename)


def eval_cases(expr, code, model, df):
    # ruleid: 8200.python.eval-exec-dynamic
    value = eval(expr)
    # ruleid: 8200.python.eval-exec-dynamic
    exec(code, {})
    # ruleid: 8200.python.eval-exec-dynamic
    handler = eval("handle_" + expr)
    # ok: 8200.python.eval-exec-dynamic
    two = eval("1 + 1")
    # ok: 8200.python.eval-exec-dynamic
    model.eval()
    # ok: 8200.python.eval-exec-dynamic
    filtered = df.eval("a + b")
    # ok: 8200.python.eval-exec-dynamic
    data = json.loads(expr)


def pickle_cases(blob, fh, redis_client):
    # ruleid: 8200.python.pickle-untrusted-deserialization
    obj = pickle.loads(blob)
    # ruleid: 8200.python.pickle-untrusted-deserialization
    obj2 = pickle.load(fh)
    # ruleid: 8200.python.pickle-untrusted-deserialization
    cached = pickle.loads(redis_client.get("session:1"))
    # ok: 8200.python.pickle-untrusted-deserialization
    out = pickle.dumps({"a": 1})
    # ok: 8200.python.pickle-untrusted-deserialization
    obj3 = json.loads(blob)
    # ok: 8200.python.pickle-untrusted-deserialization
    json.dump({"a": 1}, fh)


def yaml_cases(doc, fh):
    # ruleid: 8200.python.yaml-unsafe-load
    a = yaml.load(doc)
    # ruleid: 8200.python.yaml-unsafe-load
    b = yaml.load(fh, Loader=yaml.Loader)
    # ruleid: 8200.python.yaml-unsafe-load
    c = yaml.unsafe_load(doc)
    # ok: 8200.python.yaml-unsafe-load
    d = yaml.safe_load(doc)
    # ok: 8200.python.yaml-unsafe-load
    e = yaml.load(doc, Loader=yaml.SafeLoader)
    # ok: 8200.python.yaml-unsafe-load
    f = yaml.dump({"a": 1})


def template_cases(name, bio):
    # ruleid: 8200.python.render-template-string-dynamic
    a = render_template_string(f"<h1>Hello {name}</h1>")
    # ruleid: 8200.python.render-template-string-dynamic
    b = render_template_string("<p>%s</p>" % bio)
    # ruleid: 8200.python.render-template-string-dynamic
    c = jinja2.Template("<p>" + bio + "</p>").render()
    # ok: 8200.python.render-template-string-dynamic
    d = render_template_string("<h1>Hello {{ name }}</h1>", name=name)
    # ok: 8200.python.render-template-string-dynamic
    e = jinja2.Template("<p>{{ bio }}</p>").render(bio=bio)
    # ok: 8200.python.render-template-string-dynamic
    f = render_template_string("<p>" + "static" + "</p>")


# ruleid: 8200.python.jinja2-autoescape-disabled
env1 = Environment(loader=FileSystemLoader("templates"))
# ruleid: 8200.python.jinja2-autoescape-disabled
env2 = jinja2.Environment(loader=FileSystemLoader("templates"), autoescape=False)
# ok: 8200.python.jinja2-autoescape-disabled
env3 = Environment(loader=FileSystemLoader("templates"), autoescape=True)
# ok: 8200.python.jinja2-autoescape-disabled
env4 = jinja2.Environment(loader=FileSystemLoader("templates"), autoescape=select_autoescape(["html"]))
# ok: 8200.python.jinja2-autoescape-disabled
env5 = os.environ.get("ENVIRONMENT")

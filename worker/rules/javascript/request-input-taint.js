const express = require("express");
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const child_process = require("child_process");
const { exec, execFile, spawn } = require("child_process");
const axios = require("axios");
const app = express();

// ---------- SQL injection ----------
app.get("/users", async (req, res) => {
  const id = req.query.id;
  // ruleid: 8200.javascript.sql-injection-request-input
  db.query("SELECT * FROM users WHERE id = " + id);
  // ruleid: 8200.javascript.sql-injection-request-input
  await pool.query(`SELECT * FROM users WHERE name = '${req.body.name}'`);
  const sort = req.params.sort;
  // ruleid: 8200.javascript.sql-injection-request-input
  await knex.raw("SELECT * FROM t ORDER BY " + sort);
  // ruleid: 8200.javascript.sql-injection-request-input
  await prisma.$queryRawUnsafe(`SELECT * FROM t WHERE a = ${req.query.a}`);
  // ok: 8200.javascript.sql-injection-request-input
  db.query("SELECT * FROM users WHERE id = ?", [id]);
  // ok: 8200.javascript.sql-injection-request-input
  await pool.query("SELECT * FROM users WHERE id = $1", [req.params.id]);
  // ok: 8200.javascript.sql-injection-request-input
  db.query("SELECT * FROM users WHERE id = " + parseInt(id, 10));
  // ok: 8200.javascript.sql-injection-request-input
  db.query("SELECT * FROM users LIMIT 10");
});

export async function POST(request) {
  const { email } = await request.json();
  // ruleid: 8200.javascript.sql-injection-request-input
  await sql.query(`SELECT * FROM users WHERE email = '${email}'`);
  // ok: 8200.javascript.sql-injection-request-input
  await sql.query("SELECT * FROM users WHERE email = $1", [email]);
}

// ---------- command injection ----------
app.post("/ping", (req, res) => {
  const host = req.body.host;
  // ruleid: 8200.javascript.command-injection-request-input
  exec("ping -c 1 " + host, (err, out) => res.json({ out }));
  // ruleid: 8200.javascript.command-injection-request-input
  child_process.execSync(`nslookup ${req.query.domain}`);
  // ruleid: 8200.javascript.command-injection-request-input
  spawn("convert " + req.query.file, [], { shell: true });
  // ok: 8200.javascript.command-injection-request-input
  execFile("ping", ["-c", "1", host], (err, out) => res.json({ out }));
  // ok: 8200.javascript.command-injection-request-input
  exec("uptime", (err, out) => res.json({ out }));
  // ok: 8200.javascript.command-injection-request-input
  const m = /^[a-z]+$/.exec(req.query.name);
  // ok: 8200.javascript.command-injection-request-input
  spawn("ping", ["-c", "1", host]);
});

// ---------- code injection ----------
app.post("/calc", (req, res) => {
  // ruleid: 8200.javascript.code-injection-request-input
  const result = eval(req.body.expression);
  // ruleid: 8200.javascript.code-injection-request-input
  const fn = new Function("x", req.body.code);
  // ruleid: 8200.javascript.code-injection-request-input
  vm.runInNewContext(req.query.script, {});
  // ruleid: 8200.javascript.code-injection-request-input
  const plugin = require("./plugins/" + req.params.name);
  // ok: 8200.javascript.code-injection-request-input
  const data = JSON.parse(req.body.payload);
  // ok: 8200.javascript.code-injection-request-input
  const two = eval("1 + 1");
  // ok: 8200.javascript.code-injection-request-input
  const mod = require("./plugins/default");
  res.json({ result });
});

// ---------- NoSQL injection ----------
app.post("/login", async (req, res) => {
  // ruleid: 8200.javascript.nosql-injection-request-input
  const user = await User.findOne({ email: req.body.email, password: req.body.password });
  // ruleid: 8200.javascript.nosql-injection-request-input
  const list = await Order.find(req.query);
  const filter = req.body.filter;
  // ruleid: 8200.javascript.nosql-injection-request-input
  await db.collection("users").deleteMany(filter);
  // ok: 8200.javascript.nosql-injection-request-input
  const safe = await User.findOne({ email: String(req.body.email) });
  // ok: 8200.javascript.nosql-injection-request-input
  const one = await User.findOne({ _id: req.params.id });
  // ok: 8200.javascript.nosql-injection-request-input
  const all = await User.find({ active: true });
  // ok: 8200.javascript.nosql-injection-request-input
  const n = await User.countDocuments({ age: Number(req.query.age) });
  res.json(user);
});

// ---------- reflected XSS ----------
app.get("/hello", (req, res) => {
  // ruleid: 8200.javascript.reflected-xss-request-input
  res.send("<h1>Hello " + req.query.name + "</h1>");
  const q = req.query.q;
  // ruleid: 8200.javascript.reflected-xss-request-input
  res.status(404).send(`No results for ${q}`);
  // ruleid: 8200.javascript.reflected-xss-request-input
  res.write(req.body.comment);
  // ok: 8200.javascript.reflected-xss-request-input
  res.send("<h1>Hello " + escapeHtml(req.query.name) + "</h1>");
  // ok: 8200.javascript.reflected-xss-request-input
  res.json({ name: req.query.name });
  // ok: 8200.javascript.reflected-xss-request-input
  res.send({ name: req.query.name });
  // ok: 8200.javascript.reflected-xss-request-input
  res.send("<h1>Hello world</h1>");
});

// ---------- SSRF ----------
app.get("/proxy", async (req, res) => {
  // ruleid: 8200.javascript.ssrf-request-input
  const r = await fetch(req.query.url);
  // ruleid: 8200.javascript.ssrf-request-input
  const a = await axios.get(req.body.target);
  const host = req.query.host;
  // ruleid: 8200.javascript.ssrf-request-input
  const b = await axios({ method: "get", url: `http://${host}/status` });
  // ok: 8200.javascript.ssrf-request-input
  const c = await fetch("https://api.example.com/users/" + req.params.id);
  // ok: 8200.javascript.ssrf-request-input
  const d = await axios.get(`https://api.example.com/items/${req.query.id}`);
  // ok: 8200.javascript.ssrf-request-input
  const e = await fetch("https://api.example.com/health");
  // ok: 8200.javascript.ssrf-request-input
  const f = await axios.post("https://api.example.com/items", req.body);
  res.json({});
});

// ---------- path traversal ----------
app.get("/download", (req, res) => {
  // ruleid: 8200.javascript.path-traversal-request-input
  fs.readFile("./uploads/" + req.query.file, (err, data) => res.end(data));
  const p = path.join(__dirname, "public", req.params.name);
  // ruleid: 8200.javascript.path-traversal-request-input
  res.sendFile(p);
  // ruleid: 8200.javascript.path-traversal-request-input
  fs.unlinkSync(`/var/data/${req.body.name}`);
  // ruleid: 8200.javascript.path-traversal-request-input
  res.download(req.query.path);
  // ok: 8200.javascript.path-traversal-request-input
  fs.readFile("./uploads/" + path.basename(req.query.file), (err, data) => res.end(data));
  // ok: 8200.javascript.path-traversal-request-input
  res.sendFile(req.params.name, { root: path.join(__dirname, "public") });
  // ok: 8200.javascript.path-traversal-request-input
  fs.readFileSync("./config/default.json");
  // ok: 8200.javascript.path-traversal-request-input
  fs.writeFileSync("./out/report.txt", req.body.text);
});

// ---------- open redirect ----------
app.get("/go", (req, res) => {
  // ruleid: 8200.javascript.open-redirect-request-input
  res.redirect(req.query.next);
  const target = req.query.returnTo;
  // ruleid: 8200.javascript.open-redirect-request-input
  res.redirect(302, target);
  // ruleid: 8200.javascript.open-redirect-request-input
  res.redirect("/" + req.query.path);
  // ok: 8200.javascript.open-redirect-request-input
  res.redirect("/dashboard");
  // ok: 8200.javascript.open-redirect-request-input
  res.redirect("/users/" + req.params.id);
  // ok: 8200.javascript.open-redirect-request-input
  res.redirect(`https://example.com/items/${req.query.id}`);
});

export async function GET(request) {
  const next = request.nextUrl.searchParams.get("next");
  // ruleid: 8200.javascript.open-redirect-request-input
  return NextResponse.redirect(next);
}

export async function GET2(request) {
  // ok: 8200.javascript.open-redirect-request-input
  return NextResponse.redirect(new URL("/login", request.url));
}

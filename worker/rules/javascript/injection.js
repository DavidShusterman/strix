const serialize = require("node-serialize");
const child_process = require("child_process");
const { exec, execSync, execFile, spawn } = require("child_process");

async function sqlCases(db, pool, knex, userId, name, table) {
  // ruleid: 8200.javascript.sql-injection-string-build
  await db.query(`SELECT * FROM users WHERE id = ${userId}`);
  // ruleid: 8200.javascript.sql-injection-string-build
  await pool.query("SELECT * FROM users WHERE name = '" + name + "'");
  // ruleid: 8200.javascript.sql-injection-string-build
  await knex.raw(`UPDATE accounts SET owner = '${name}' WHERE id = 1`);
  // ruleid: 8200.javascript.sql-injection-string-build
  await sequelize.query("DELETE FROM " + table + " WHERE id = 3");
  // ruleid: 8200.javascript.sql-injection-string-build
  await prisma.$queryRawUnsafe(`SELECT * FROM "User" WHERE email = '${name}'`);
  // ok: 8200.javascript.sql-injection-string-build
  await db.query("SELECT * FROM users WHERE id = ?", [userId]);
  // ok: 8200.javascript.sql-injection-string-build
  await pool.query("SELECT * FROM users WHERE id = $1 AND name = $2", [userId, name]);
  // ok: 8200.javascript.sql-injection-string-build
  await db.query("SELECT id, name " + "FROM users");
  // ok: 8200.javascript.sql-injection-string-build
  await db.query("SELECT * FROM users WHERE id = " + parseInt(userId, 10));
  // ok: 8200.javascript.sql-injection-string-build
  await prisma.$queryRaw`SELECT * FROM "User" WHERE email = ${name}`;
  // ok: 8200.javascript.sql-injection-string-build
  const el = document.querySelector(`#row-${userId}`);
  // ok: 8200.javascript.sql-injection-string-build
  const hit = cache.get(`user:${userId}`);
  // ok: 8200.javascript.sql-injection-string-build
  const m = re.exec("select " + name);
}

function commandCases(file, dir) {
  // ruleid: 8200.javascript.child-process-exec-dynamic-command
  exec(`convert ${file} out.png`);
  // ruleid: 8200.javascript.child-process-exec-dynamic-command
  execSync("tar -czf backup.tgz " + dir);
  // ruleid: 8200.javascript.child-process-exec-dynamic-command
  child_process.exec("rm -rf " + dir, () => {});
  // ruleid: 8200.javascript.child-process-exec-dynamic-command
  spawn(`ls ${dir}`, { shell: true });
  // ok: 8200.javascript.child-process-exec-dynamic-command
  exec("git rev-parse HEAD");
  // ok: 8200.javascript.child-process-exec-dynamic-command
  execFile("convert", [file, "out.png"]);
  // ok: 8200.javascript.child-process-exec-dynamic-command
  spawn("ls", ["-la", dir]);
  // ok: 8200.javascript.child-process-exec-dynamic-command
  execSync("npm run " + "build");
  // ok: 8200.javascript.child-process-exec-dynamic-command
  const match = pattern.exec(`${file}`);
}

function evalCases(expr, body, name) {
  // ruleid: 8200.javascript.eval-dynamic-code
  const v = eval(expr);
  // ruleid: 8200.javascript.eval-dynamic-code
  const f = new Function("a", "b", body);
  // ruleid: 8200.javascript.eval-dynamic-code
  eval("handlers." + name + "()");
  // ruleid: 8200.javascript.eval-dynamic-code
  setTimeout("refresh('" + name + "')", 1000);
  // ok: 8200.javascript.eval-dynamic-code
  const w = eval("2 + 2");
  // ok: 8200.javascript.eval-dynamic-code
  setTimeout(() => refresh(name), 1000);
  // ok: 8200.javascript.eval-dynamic-code
  setTimeout(refresh, 1000 + name.length);
  // ok: 8200.javascript.eval-dynamic-code
  const data = JSON.parse(expr);
}

function serializeCases(cookie) {
  // ruleid: 8200.javascript.node-serialize-unserialize
  const profile = serialize.unserialize(cookie);
  // ruleid: 8200.javascript.node-serialize-unserialize
  const other = serialize.unserialize(Buffer.from(cookie, "base64").toString());
  // ok: 8200.javascript.node-serialize-unserialize
  const text = serialize.serialize({ a: 1 });
  // ok: 8200.javascript.node-serialize-unserialize
  const parsed = JSON.parse(cookie);
  // ok: 8200.javascript.node-serialize-unserialize
  const x = somethingElse.unserialize(cookie);
}

async function whereCases(User, name, age) {
  // ruleid: 8200.javascript.mongodb-where-dynamic
  await User.find({ $where: "this.name == '" + name + "'" });
  // ruleid: 8200.javascript.mongodb-where-dynamic
  await User.find({ active: true, $where: `this.age > ${age}` });
  // ruleid: 8200.javascript.mongodb-where-dynamic
  await User.find().$where(name);
  // ok: 8200.javascript.mongodb-where-dynamic
  await User.find({ $where: "this.credits == this.debits" });
  // ok: 8200.javascript.mongodb-where-dynamic
  await User.find({ name: name, age: { $gt: age } });
  // ok: 8200.javascript.mongodb-where-dynamic
  await knex("users").where({ name });
}

async function massAssignment(req, res, User, prisma) {
  // ruleid: 8200.javascript.mass-assignment-request-body
  const u = await User.create(req.body);
  // ruleid: 8200.javascript.mass-assignment-request-body
  const doc = new User(req.body);
  // ruleid: 8200.javascript.mass-assignment-request-body
  await User.findByIdAndUpdate(req.params.id, req.body, { new: true });
  // ruleid: 8200.javascript.mass-assignment-request-body
  await prisma.user.update({ where: { id: 1 }, data: req.body });
  // ruleid: 8200.javascript.mass-assignment-request-body
  Object.assign(req.user, req.body);
  // ok: 8200.javascript.mass-assignment-request-body
  await User.create({ name: req.body.name, email: req.body.email });
  // ok: 8200.javascript.mass-assignment-request-body
  await User.findByIdAndUpdate(req.params.id, { name: req.body.name });
  // ok: 8200.javascript.mass-assignment-request-body
  await prisma.user.update({ where: { id: 1 }, data: { name: req.body.name } });
  // ok: 8200.javascript.mass-assignment-request-body
  const parsed = schema.parse(req.body);
}

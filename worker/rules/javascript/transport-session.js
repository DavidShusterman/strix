const https = require("https");
const session = require("express-session");
const cors = require("cors");

// ruleid: 8200.javascript.tls-reject-unauthorized-false
const agent = new https.Agent({ rejectUnauthorized: false });
// ruleid: 8200.javascript.tls-reject-unauthorized-false
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
// ok: 8200.javascript.tls-reject-unauthorized-false
const agent2 = new https.Agent({ rejectUnauthorized: true });
// ok: 8200.javascript.tls-reject-unauthorized-false
const agent3 = new https.Agent({ keepAlive: true, ca: fs.readFileSync("ca.pem") });

// ruleid: 8200.javascript.node-tls-reject-unauthorized-env
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
// ruleid: 8200.javascript.node-tls-reject-unauthorized-env
process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = 0;
// ok: 8200.javascript.node-tls-reject-unauthorized-env
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "1";
// ok: 8200.javascript.node-tls-reject-unauthorized-env
process.env.NODE_ENV = "production";

app.post("/login", (req, res) => {
  // ruleid: 8200.javascript.cookie-httponly-disabled
  res.cookie("sid", token, { httpOnly: false, secure: true });
  // ruleid: 8200.javascript.cookie-secure-disabled
  res.cookie("sid", token, { httpOnly: true, secure: false });
  // ok: 8200.javascript.cookie-httponly-disabled
  // ok: 8200.javascript.cookie-secure-disabled
  res.cookie("sid", token, { httpOnly: true, secure: true, sameSite: "lax" });
  // ok: 8200.javascript.cookie-httponly-disabled
  // ok: 8200.javascript.cookie-secure-disabled
  res.cookie("theme", "dark");
});

// ruleid: 8200.javascript.cookie-httponly-disabled
cookieStore.set("session", value, { httpOnly: false });
// ruleid: 8200.javascript.cookie-secure-disabled
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { secure: false, maxAge: 60000 } }));
// ok: 8200.javascript.cookie-secure-disabled
const transport = nodemailer.createTransport({ host: "smtp.example.com", port: 587, secure: false });
// ok: 8200.javascript.cookie-secure-disabled
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { secure: true } }));

// ruleid: 8200.javascript.session-hardcoded-secret
app.use(session({ secret: "fixture-keyboard-cat", resave: false, saveUninitialized: false }));
// ruleid: 8200.javascript.session-hardcoded-secret
app.use(cookieSession({ name: "s", keys: ["fixture-key-one", "fixture-key-two"] }));
// ruleid: 8200.javascript.session-hardcoded-secret
app.use(cookieParser("fixture-cookie-secret"));
// ok: 8200.javascript.session-hardcoded-secret
app.use(session({ secret: process.env.SESSION_SECRET, resave: false }));
// ok: 8200.javascript.session-hardcoded-secret
app.use(cookieParser());
// ok: 8200.javascript.session-hardcoded-secret
app.use(cookieParser(process.env.COOKIE_SECRET));

// ruleid: 8200.javascript.cors-reflected-origin-with-credentials
app.use(cors({ origin: true, credentials: true }));
// ruleid: 8200.javascript.cors-reflected-origin-with-credentials
app.use(cors({ credentials: true, origin: "*" }));
app.use((req, res, next) => {
  // ruleid: 8200.javascript.cors-reflected-origin-with-credentials
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  res.setHeader("Access-Control-Allow-Credentials", "true");
  next();
});
// ok: 8200.javascript.cors-reflected-origin-with-credentials
app.use(cors({ origin: ["https://app.example.com"], credentials: true }));
// ok: 8200.javascript.cors-reflected-origin-with-credentials
app.use(cors({ origin: true }));
app.use((req, res, next) => {
  // ok: 8200.javascript.cors-reflected-origin-with-credentials
  res.setHeader("Access-Control-Allow-Origin", "https://app.example.com");
  next();
});

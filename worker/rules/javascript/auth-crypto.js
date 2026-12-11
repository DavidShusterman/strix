const jwt = require("jsonwebtoken");
const crypto = require("crypto");

function jwtCases(token, payload, user) {
  // ruleid: 8200.javascript.jwt-none-algorithm
  jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256", "none"] });
  // ruleid: 8200.javascript.jwt-none-algorithm
  jwt.sign(payload, "", { algorithm: "none" });
  // ok: 8200.javascript.jwt-none-algorithm
  jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });
  // ok: 8200.javascript.jwt-none-algorithm
  jwt.sign(payload, process.env.JWT_SECRET, { algorithm: "HS256", expiresIn: "1h" });

  // ruleid: 8200.javascript.jwt-decode-without-verify
  const claims = jwt.decode(token);
  // ruleid: 8200.javascript.jwt-decode-without-verify
  const full = jsonwebtoken.decode(token, { complete: true });
  // ok: 8200.javascript.jwt-decode-without-verify
  const verified = jwt.verify(token, process.env.JWT_SECRET);
  // ok: 8200.javascript.jwt-decode-without-verify
  const text = decoder.decode(buffer);
  // ok: 8200.javascript.jwt-decode-without-verify
  const s = Buffer.from(token, "base64").toString();

  // ruleid: 8200.javascript.jwt-hardcoded-secret
  const t1 = jwt.sign({ id: user.id }, "fixture-not-a-real-signing-key");
  // ruleid: 8200.javascript.jwt-hardcoded-secret
  const d1 = jwt.verify(token, "fixture-not-a-real-signing-key", { algorithms: ["HS256"] });
  // ok: 8200.javascript.jwt-hardcoded-secret
  const t2 = jwt.sign({ id: user.id }, process.env.JWT_SECRET);
  // ok: 8200.javascript.jwt-hardcoded-secret
  const d2 = jwt.verify(token, config.jwtSecret);
  // ok: 8200.javascript.jwt-hardcoded-secret
  const sig = signer.sign(payload, "sha256");
}

async function hashCases(password, user, fileBuffer) {
  // ruleid: 8200.javascript.weak-password-hash
  const h1 = crypto.createHash("md5").update(password).digest("hex");
  // ruleid: 8200.javascript.weak-password-hash
  const h2 = crypto.createHash("sha1").update(user.password + user.salt).digest("hex");
  // ruleid: 8200.javascript.weak-password-hash
  const h3 = md5(req.body.password);
  // ok: 8200.javascript.weak-password-hash
  const etag = crypto.createHash("md5").update(fileBuffer).digest("hex");
  // ok: 8200.javascript.weak-password-hash
  const h4 = crypto.createHash("sha256").update(password).digest("hex");
  // ok: 8200.javascript.weak-password-hash
  const h5 = await bcrypt.hash(password, 12);
}

function randomCases() {
  // ruleid: 8200.javascript.insecure-random-security-token
  const resetToken = Math.random().toString(36).slice(2);
  // ruleid: 8200.javascript.insecure-random-security-token
  user.otp = Math.floor(Math.random() * 1000000);
  // ok: 8200.javascript.insecure-random-security-token
  const jitter = Math.random() * 100;
  // ok: 8200.javascript.insecure-random-security-token
  const color = palette[Math.floor(Math.random() * palette.length)];
  // ok: 8200.javascript.insecure-random-security-token
  const sessionToken = crypto.randomBytes(32).toString("hex");
}

function generateApiKey() {
  let out = "";
  for (let i = 0; i < 32; i++) {
    // ruleid: 8200.javascript.insecure-random-security-token
    out += chars[Math.floor(Math.random() * chars.length)];
  }
  return out;
}

function shuffleCards(cards) {
  // ok: 8200.javascript.insecure-random-security-token
  return cards.sort(() => Math.random() - 0.5);
}

function cipherCases(key, data) {
  // ruleid: 8200.javascript.cipher-ecb-mode
  const c1 = crypto.createCipheriv("aes-128-ecb", key, null);
  // ruleid: 8200.javascript.cipher-ecb-mode
  const c2 = crypto.createDecipheriv("AES-256-ECB", key, "");
  // ok: 8200.javascript.cipher-ecb-mode
  const c3 = crypto.createCipheriv("aes-256-gcm", key, crypto.randomBytes(12));
  // ok: 8200.javascript.cipher-ecb-mode
  const c4 = crypto.createCipheriv("aes-256-cbc", key, iv);

  // ruleid: 8200.javascript.cipher-static-iv
  const s1 = crypto.createCipheriv("aes-256-cbc", key, "0000000000000000");
  // ruleid: 8200.javascript.cipher-static-iv
  const s2 = crypto.createCipheriv("aes-256-cbc", key, Buffer.alloc(16));
  // ruleid: 8200.javascript.cipher-static-iv
  const s3 = crypto.createCipheriv("aes-256-gcm", key, Buffer.from("abcdefabcdef", "utf8"));
  // ok: 8200.javascript.cipher-static-iv
  const s4 = crypto.createCipheriv("aes-256-gcm", key, crypto.randomBytes(12));
  const iv = crypto.randomBytes(16);
  // ok: 8200.javascript.cipher-static-iv
  const s5 = crypto.createCipheriv("aes-256-cbc", key, iv);

  // ruleid: 8200.javascript.crypto-createcipher-deprecated
  const d1 = crypto.createCipher("aes192", "fixture-passphrase");
  // ruleid: 8200.javascript.crypto-createcipher-deprecated
  const d2 = crypto.createDecipher("aes192", key);
  // ok: 8200.javascript.crypto-createcipher-deprecated
  const d3 = crypto.createCipheriv("aes-256-gcm", key, crypto.randomBytes(12));
  // ok: 8200.javascript.crypto-createcipher-deprecated
  const d4 = crypto.createHash("sha256");
}

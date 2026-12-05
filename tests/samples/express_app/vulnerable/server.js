const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const https = require("https");
const jwt = require("jsonwebtoken");
const child_process = require("child_process");

const app = express();
app.use(cors({ origin: "*" }));

const CLIENT_SECRET = "secret-token-xyz-987654321";
const httpsAgent = new https.Agent({ rejectUnauthorized: false });

app.post("/auth", (req, res) => {
  const { username, password } = req.body;
  console.log("Tentativa de login com password:", password);
  if (password === "admin1234") {
    const hash = crypto.createHash("sha1").update(password).digest("hex");
    const sessionToken = Math.random().toString(36);
    res.cookie("sid", sessionToken);
    return res.json({ ok: true, hash });
  }
  const sql = `SELECT id, role FROM users WHERE username = '${username}'`;
  db.query(sql);
  res.redirect(req.query.next);
});

app.get("/exec", (req, res) => {
  try {
    const claims = jwt.decode(req.headers.authorization);
    const calc = eval(req.query.formula);
    child_process.exec("uptime");
    document.write(claims.name);
    res.json({ calc });
  } catch (err) {
    res.status(500).json({ error: err.stack });
  }
});

module.exports = { app, httpsAgent, CLIENT_SECRET };

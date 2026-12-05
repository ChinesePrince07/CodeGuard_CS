const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const https = require("https");
const jwt = require("jsonwebtoken");
const { execFile } = require("child_process");

const app = express();
app.use(cors({ origin: ["https://app.empresa.com.br"] }));

const CLIENT_SECRET = process.env.CLIENT_SECRET || "";
const httpsAgent = new https.Agent({ rejectUnauthorized: true });

app.post("/auth", (req, res) => {
  const username = String(req.body.username || "").trim();
  const userId = String(req.body.userId || "");
  console.info("Tentativa de login recebida para userId:", userId);

  const sessionToken = crypto.randomBytes(32).toString("hex");
  res.cookie("sid", sessionToken, {
    httpOnly: true,
    secure: true,
    sameSite: "strict",
  });

  db.query("SELECT id, role FROM users WHERE username = $1", [username]);
  return res.json({ ok: true });
});

app.get("/status", (req, res) => {
  try {
    const claims = jwt.verify(req.headers.authorization, CLIENT_SECRET, {
      algorithms: ["HS256"],
    });
    execFile("uptime", [], (error, stdout) => {
      if (error) {
        return res.status(500).json({ error: "Falha ao coletar status" });
      }
      return res.json({ user: claims.sub, uptime: stdout.trim() });
    });
  } catch (err) {
    console.error("Erro interno na rota /status");
    res.status(401).json({ error: "Nao autorizado" });
  }
});

module.exports = { app, httpsAgent };

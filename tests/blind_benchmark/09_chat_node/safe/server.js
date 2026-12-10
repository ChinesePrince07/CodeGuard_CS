const path = require("path");
const express = require("express");
const session = require("express-session");
const jwt = require("jsonwebtoken");
const lusca = require("lusca");

const app = express();
const CHAVE_PUBLICA = process.env.CHAT_PUBLIC_KEY;

app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { secure: true, httpOnly: true, sameSite: "lax" },
  })
);
app.use(lusca({ csrf: true, xframe: "SAMEORIGIN" }));

function autenticar(req, res, next) {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  try {
    req.usuario = jwt.verify(token, CHAVE_PUBLICA, { algorithms: ["RS256"] });
  } catch {
    return res.sendStatus(401);
  }
  next();
}

app.get("/salas/:nome", autenticar, (req, res) => {
  res.sendFile(path.join(__dirname, "public", "sala.html"));
});

app.listen(8080);

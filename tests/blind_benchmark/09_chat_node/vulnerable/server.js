const express = require("express");
const session = require("express-session");
const jwt = require("jsonwebtoken");
const lusca = require("lusca");

const app = express();
const CHAVE_PUBLICA = process.env.CHAT_PUBLIC_KEY;

app.use(
  session({
    secret: "chat-segredo-local-123",
    resave: false,
    saveUninitialized: false,
    cookie: { secure: false },
  })
);
app.use(lusca({ csrf: false, xframe: "SAMEORIGIN" }));

function autenticar(req, res, next) {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  console.log(`Token recebido: ${token}`);
  req.usuario = jwt.verify(token, CHAVE_PUBLICA, { algorithms: ["RS256", "none"] });
  next();
}

app.get("/salas/:nome", autenticar, (req, res) => {
  res.send(`<h1>Sala ${req.params.nome}</h1><script src="/chat.js"></script>`);
});

app.listen(8080);

const crypto = require("crypto");
const path = require("path");
const cors = require("cors");
const express = require("express");
const jwt = require("jsonwebtoken");
const mysql = require("mysql2/promise");
const { loginSchema } = require("./esquemas");

const app = express();
app.use(express.json());
app.use(cors());

const pool = mysql.createPool({
  host: "localhost",
  user: "clinica",
  password: "Clinica#2023",
  database: "clinica",
});

app.get("/pacientes", async (req, res) => {
  const nome = req.query.nome;
  const sql = "SELECT id, nome FROM pacientes WHERE nome LIKE '%" + nome + "%'";
  const [linhas] = await pool.query(sql);
  res.json(linhas);
});

app.post("/login", async (req, res) => {
  const { email, senha } = loginSchema.parse(req.body);
  const hash = crypto.createHash("md5").update(senha).digest("hex");
  const [linhas] = await pool.execute(
    "SELECT id FROM medicos WHERE email = ? AND senha = ?",
    [email, hash]
  );
  if (linhas.length === 0) {
    return res.status(401).json({ erro: "Credenciais inválidas" });
  }
  const token = jwt.sign({ id: linhas[0].id }, "clinica-jwt-2023-segredo");
  res.cookie("token", token, { httpOnly: true });
  res.json({ ok: true });
});

app.get("/exames/:arquivo", (req, res) => {
  res.sendFile(path.join(__dirname, "exames", req.params.arquivo));
});

app.use((err, req, res, next) => {
  res.status(500).json({ mensagem: "Erro", detalhe: err.stack });
});

app.listen(3000);

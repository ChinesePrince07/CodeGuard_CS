const path = require("path");
const bcrypt = require("bcrypt");
const cors = require("cors");
const express = require("express");
const jwt = require("jsonwebtoken");
const mysql = require("mysql2/promise");
const { buscaSchema, exameSchema, loginSchema } = require("./esquemas");

const app = express();
app.use(express.json());
app.use(cors({ origin: "https://clinica.exemplo.com.br" }));

const pool = mysql.createPool({
  host: "localhost",
  user: "clinica",
  password: process.env.DB_PASSWORD,
  database: "clinica",
});

app.get("/pacientes", async (req, res) => {
  const { nome } = buscaSchema.parse(req.query);
  const [linhas] = await pool.execute(
    "SELECT id, nome FROM pacientes WHERE nome LIKE ?",
    [`%${nome}%`]
  );
  res.json(linhas);
});

app.post("/login", async (req, res) => {
  const { email, senha } = loginSchema.parse(req.body);
  const [linhas] = await pool.execute("SELECT id, senha FROM medicos WHERE email = ?", [email]);
  if (linhas.length === 0 || !(await bcrypt.compare(senha, linhas[0].senha))) {
    return res.status(401).json({ erro: "Credenciais inválidas" });
  }
  const token = jwt.sign({ id: linhas[0].id }, process.env.JWT_KEY, { expiresIn: "1h" });
  res.cookie("token", token, { httpOnly: true, secure: true, sameSite: "strict" });
  res.json({ ok: true });
});

app.get("/exames/:id", async (req, res) => {
  const { id } = exameSchema.parse(req.params);
  res.sendFile(path.join(__dirname, "exames", `${id}.pdf`));
});

app.use((err, req, res, next) => {
  console.error("Erro não tratado", err);
  res.status(500).json({ mensagem: "Erro interno" });
});

app.listen(3000);

import express, { NextFunction, Request, Response } from "express";
import { entrar, exigirLogin, pedirNovaSenha } from "./auth";
import { listar, voltar } from "./lancamentos";

const app = express();
app.use(express.json());

app.use((req: Request, res: Response, next: NextFunction) => {
  res.setHeader("Access-Control-Allow-Origin", "https://financas.exemplo.com.br");
  next();
});

app.post("/login", entrar);
app.post("/nova-senha", pedirNovaSenha);
app.get("/lancamentos", exigirLogin, listar);
app.get("/voltar", exigirLogin, voltar);

app.use((erro: Error, req: Request, res: Response, next: NextFunction) => {
  console.error(erro);
  res.status(500).send("Erro interno");
});

app.listen(4000);

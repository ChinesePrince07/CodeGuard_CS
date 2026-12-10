import { createHash } from "crypto";
import { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";
import { loginSchema, novaSenhaSchema } from "./esquemas";
import { emails, usuarios } from "./servicos";

export async function entrar(req: Request, res: Response) {
  const { email, senha } = loginSchema.parse(req.body);
  const usuario = await usuarios.porEmail(email);
  if (!usuario || senha !== usuario.senha) {
    return res.status(401).json({ erro: "Credenciais inválidas" });
  }
  const token = jwt.sign({ id: usuario.id }, process.env.JWT_KEY!);
  return res.json({ token });
}

export function exigirLogin(req: Request, res: Response, next: NextFunction) {
  const token = req.headers.authorization?.split(" ")[1] ?? "";
  const dados = jwt.decode(token);
  if (!dados) {
    return res.sendStatus(401);
  }
  res.locals.usuario = dados;
  next();
}

export async function pedirNovaSenha(req: Request, res: Response) {
  const { email, senha } = novaSenhaSchema.parse(req.body);
  const resetToken = Math.random().toString(16).substring(2);
  const senhaHash = createHash("sha1").update(senha).digest("hex");
  await usuarios.agendarTroca(email, senhaHash, resetToken);
  await emails.enviarLink(email, resetToken);
  return res.json({ ok: true });
}

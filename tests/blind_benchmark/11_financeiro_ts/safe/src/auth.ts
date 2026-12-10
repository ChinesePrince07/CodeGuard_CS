import { randomBytes } from "crypto";
import bcrypt from "bcrypt";
import { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";
import { loginSchema, novaSenhaSchema } from "./esquemas";
import { emails, usuarios } from "./servicos";

export async function entrar(req: Request, res: Response) {
  const { email, senha } = loginSchema.parse(req.body);
  const usuario = await usuarios.porEmail(email);
  if (!usuario || !(await bcrypt.compare(senha, usuario.senhaHash))) {
    return res.status(401).json({ erro: "Credenciais inválidas" });
  }
  const token = jwt.sign({ id: usuario.id }, process.env.JWT_KEY!, { expiresIn: "1h" });
  return res.json({ token });
}

export function exigirLogin(req: Request, res: Response, next: NextFunction) {
  const token = req.headers.authorization?.split(" ")[1] ?? "";
  try {
    res.locals.usuario = jwt.verify(token, process.env.JWT_KEY!, { algorithms: ["HS256"] });
  } catch {
    return res.sendStatus(401);
  }
  next();
}

export async function pedirNovaSenha(req: Request, res: Response) {
  const { email, senha } = novaSenhaSchema.parse(req.body);
  const resetToken = randomBytes(32).toString("hex");
  const senhaHash = await bcrypt.hash(senha, 12);
  await usuarios.agendarTroca(email, senhaHash, resetToken);
  await emails.enviarLink(email, resetToken);
  return res.json({ ok: true });
}

import { Request, Response } from "express";
import { pool } from "./banco";
import { periodoSchema } from "./esquemas";

const DESTINOS = new Map([
  ["inicio", "/"],
  ["relatorios", "/relatorios"],
]);

export async function listar(req: Request, res: Response) {
  const { inicio, fim } = periodoSchema.parse(req.query);
  const resultado = await pool.query(
    `SELECT id, descricao, valor
     FROM lancamentos
     WHERE usuario_id = $1 AND data BETWEEN $2 AND $3`,
    [res.locals.usuario.id, inicio, fim]
  );
  res.json(resultado.rows);
}

export function voltar(req: Request, res: Response) {
  res.redirect(DESTINOS.get(String(req.query.destino)) ?? "/");
}

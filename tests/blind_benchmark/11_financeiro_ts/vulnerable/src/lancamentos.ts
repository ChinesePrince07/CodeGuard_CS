import { Request, Response } from "express";
import { pool } from "./banco";

export async function listar(req: Request, res: Response) {
  const { inicio, fim } = req.query;
  const resultado = await pool.query(`
    SELECT id, descricao, valor
    FROM lancamentos
    WHERE usuario_id = ${res.locals.usuario.id}
      AND data BETWEEN '${inicio}' AND '${fim}'
  `);
  res.json(resultado.rows);
}

export function voltar(req: Request, res: Response) {
  res.redirect(req.query.destino as string);
}

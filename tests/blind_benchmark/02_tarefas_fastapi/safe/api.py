import logging
import os
from typing import Literal

import jwt
from banco import Tarefa, get_sessao
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)
app = FastAPI(title="Tarefas")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://tarefas.exemplo.com.br"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
)

oauth2 = OAuth2PasswordBearer(tokenUrl="token")
COLUNAS = {"criada_em": Tarefa.criada_em, "titulo": Tarefa.titulo}


class NovaTarefa(BaseModel):
    titulo: str
    descricao: str = ""


def usuario_atual(token: str = Depends(oauth2)) -> dict:
    try:
        return jwt.decode(token, os.environ["JWT_KEY"], algorithms=["HS256"])
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token inválido")


@app.get("/tarefas")
def buscar(
    q: str,
    ordem: Literal["criada_em", "titulo"] = "criada_em",
    db: Session = Depends(get_sessao),
    usuario: dict = Depends(usuario_atual),
):
    consulta = (
        select(Tarefa)
        .where(Tarefa.dono_id == usuario["id"], Tarefa.titulo.contains(q))
        .order_by(COLUNAS[ordem])
    )
    return db.scalars(consulta).all()


@app.get("/tarefas/{tarefa_id}")
def obter(
    tarefa_id: int,
    db: Session = Depends(get_sessao),
    usuario: dict = Depends(usuario_atual),
):
    tarefa = db.get(Tarefa, tarefa_id)
    if tarefa is None or tarefa.dono_id != usuario["id"]:
        raise HTTPException(status_code=404, detail="Tarefa não encontrada")
    return tarefa


@app.delete("/tarefas/{tarefa_id}")
def remover(
    tarefa_id: int,
    db: Session = Depends(get_sessao),
    usuario: dict = Depends(usuario_atual),
):
    db.query(Tarefa).filter(Tarefa.id == tarefa_id, Tarefa.dono_id == usuario["id"]).delete()
    db.commit()
    return {"ok": True}


@app.post("/tarefas/importar")
def importar(
    itens: list[NovaTarefa],
    db: Session = Depends(get_sessao),
    usuario: dict = Depends(usuario_atual),
):
    try:
        db.add_all([Tarefa(dono_id=usuario["id"], **item.model_dump()) for item in itens])
        db.commit()
    except Exception:
        logger.exception("Falha ao importar tarefas")
        raise HTTPException(status_code=500, detail="Não foi possível importar")
    return {"importadas": len(itens)}

import jwt
from banco import Tarefa, get_sessao
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session

app = FastAPI(title="Tarefas", debug=True)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
)

oauth2 = OAuth2PasswordBearer(tokenUrl="token")


class NovaTarefa(BaseModel):
    titulo: str
    descricao: str = ""


def usuario_atual(token: str = Depends(oauth2)) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


@app.get("/tarefas")
def buscar(
    q: str,
    ordem: str = "criada_em",
    db: Session = Depends(get_sessao),
    usuario: dict = Depends(usuario_atual),
):
    consulta = f"SELECT id, titulo FROM tarefas WHERE dono_id = :dono AND titulo LIKE :q ORDER BY {ordem}"
    return db.execute(text(consulta), {"dono": usuario["id"], "q": f"%{q}%"}).mappings().all()


@app.get("/tarefas/{tarefa_id}")
def obter(
    tarefa_id: int,
    db: Session = Depends(get_sessao),
    usuario: dict = Depends(usuario_atual),
):
    tarefa = db.get(Tarefa, tarefa_id)
    if tarefa is None:
        raise HTTPException(status_code=404, detail="Tarefa não encontrada")
    return tarefa


@app.delete("/tarefas/{tarefa_id}")
def remover(tarefa_id: int, db: Session = Depends(get_sessao)):
    db.query(Tarefa).filter(Tarefa.id == tarefa_id).delete()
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
    except Exception as erro:
        raise HTTPException(status_code=500, detail=str(erro))
    return {"importadas": len(itens)}

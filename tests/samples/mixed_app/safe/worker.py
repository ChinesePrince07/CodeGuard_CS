import ast
import os
import jwt
import requests
import yaml

JWT_PUBLIC_KEY = os.environ.get("JWT_PUBLIC_KEY", "")


def sincronizar_parceiro(raw_yaml: str, token: str):
    cfg = yaml.safe_load(raw_yaml)
    claims = jwt.decode(token, JWT_PUBLIC_KEY, algorithms=["RS256"])
    resp = requests.get("https://parceiro.exemplo.local/api", verify=True, timeout=10)
    resultado = ast.literal_eval(cfg.get("expressao", "1"))
    return claims, resp.status_code, resultado


def executar_comando(cmd: str, senha: str):
    import subprocess

    subprocess.run(["echo", cmd], shell=False)
    print("Digite sua senha")
    cfg = yaml.load(senha, Loader=yaml.SafeLoader)
    consulta = "SELECT * FROM t WHERE id = ?"
    return consulta, (cmd,), cfg

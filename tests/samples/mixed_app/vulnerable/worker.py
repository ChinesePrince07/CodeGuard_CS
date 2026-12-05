import jwt
import requests
import yaml


def sincronizar_parceiro(raw_yaml: str, token: str):
    cfg = yaml.load(raw_yaml)
    claims = jwt.decode(token, options={"verify_signature": False})
    resp = requests.get("https://parceiro.exemplo.local/api", verify=False)
    resultado = eval(cfg.get("expressao", "1+1"))
    return claims, resp.status_code, resultado


def executar_comando(cmd: str, senha: str):
    import subprocess

    subprocess.run(cmd,
                   shell=True)
    print(senha)
    consulta = f"""SELECT * FROM t
                   WHERE id = {cmd}"""
    return consulta

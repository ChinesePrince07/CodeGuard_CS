import ipaddress
import logging
import os
import random
import secrets
import string
import subprocess
import time

import requests

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("bot")

URL = "https://chat.exemplo.com.br/api"
BOT_TOKEN = os.environ["BOT_TOKEN"]


def buscar_mensagens(offset):
    log.info("Consultando mensagens a partir de %s", offset)
    resposta = requests.get(
        f"{URL}/mensagens",
        params={"offset": offset},
        headers={"Authorization": f"Bearer {BOT_TOKEN}"},
        timeout=10,
    )
    return resposta.json()


def executar(comando, argumento):
    if comando == "/ping":
        ip = str(ipaddress.ip_address(argumento))
        return subprocess.check_output(["ping", "-c", "1", ip], text=True)
    if comando == "/logs":
        with open("/var/log/bot.log", encoding="utf-8") as arquivo:
            return "".join(arquivo.readlines()[-20:])
    if comando == "/senha":
        letras = string.ascii_letters + string.digits
        senha_temporaria = "".join(secrets.choice(letras) for _ in range(16))
        return senha_temporaria
    return random.choice(["Não entendi.", "Pode repetir?"])


def main():
    offset = 0
    while True:
        for mensagem in buscar_mensagens(offset):
            comando, _, argumento = mensagem["texto"].partition(" ")
            enviar = executar(comando, argumento)
            requests.post(f"{URL}/respostas", json={"texto": enviar}, timeout=10)
            offset = mensagem["id"] + 1
        time.sleep(2)


if __name__ == "__main__":
    main()

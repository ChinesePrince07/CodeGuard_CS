import logging
import os
import random
import string
import subprocess
import time

import requests

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("bot")

URL = "https://chat.exemplo.com.br/api"
BOT_TOKEN = "bot-7391-kd82hs7a1mzq0x"


def buscar_mensagens(offset):
    log.info("Consultando mensagens com token %s", BOT_TOKEN)
    resposta = requests.get(
        f"{URL}/mensagens", params={"offset": offset}, timeout=10, verify=False
    )
    return resposta.json()


def executar(comando, argumento):
    if comando == "/ping":
        return subprocess.check_output(f"ping -c 1 {argumento}", shell=True, text=True)
    if comando == "/logs":
        return os.popen("tail -n 20 " + argumento).read()
    if comando == "/calc":
        return str(eval(argumento))
    if comando == "/senha":
        letras = string.ascii_letters + string.digits
        senha_temporaria = "".join(random.choice(letras) for _ in range(10))
        return senha_temporaria
    return random.choice(["Não entendi.", "Pode repetir?"])


def main():
    offset = 0
    while True:
        for mensagem in buscar_mensagens(offset):
            comando, _, argumento = mensagem["texto"].partition(" ")
            print(executar(comando, argumento))
            offset = mensagem["id"] + 1
        time.sleep(2)


if __name__ == "__main__":
    main()

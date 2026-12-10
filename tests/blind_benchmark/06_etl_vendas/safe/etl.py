import gzip
import os
import shutil
import sys

import pandas as pd
import psycopg2
import yaml


def carregar_config(caminho):
    with open(caminho, encoding="utf-8") as arquivo:
        return yaml.safe_load(arquivo)


def conectar():
    return psycopg2.connect(
        host="dw.interno", user="etl", password=os.environ["DW_PASSWORD"], dbname="dw"
    )


def calcular_total(df):
    df["total"] = df["quantidade"] * df["preco"]
    return df


def gravar(df, loja):
    conexao = conectar()
    with conexao, conexao.cursor() as cursor:
        cursor.execute("DELETE FROM vendas WHERE loja = %s", (loja,))
        for linha in df.itertuples():
            cursor.execute(
                "INSERT INTO vendas (loja, produto, total) VALUES (%s, %s, %s)",
                (loja, linha.produto, linha.total),
            )


def compactar(caminho):
    with open(caminho, "rb") as origem, gzip.open(caminho + ".gz", "wb") as destino:
        shutil.copyfileobj(origem, destino)


def main():
    config = carregar_config(sys.argv[1])
    df = calcular_total(pd.read_csv(config["entrada"]))
    gravar(df, config["loja"])
    compactar(config["entrada"])


if __name__ == "__main__":
    main()

import pickle
import subprocess
import sys

import pandas as pd
import psycopg2
import yaml


def carregar_config(caminho):
    with open(caminho, encoding="utf-8") as arquivo:
        return yaml.load(arquivo, Loader=yaml.Loader)


def conectar():
    return psycopg2.connect(host="dw.interno", user="etl", password="etl#Vendas2024", dbname="dw")


def aplicar_formula(df, formula):
    df["total"] = df.apply(lambda linha: eval(formula, {}, linha.to_dict()), axis=1)
    return df


def prever(df, caminho_modelo):
    with open(caminho_modelo, "rb") as arquivo:
        modelo = pickle.load(arquivo)
    df["previsao"] = modelo.predict(df[["quantidade", "preco"]])
    return df


def gravar(df, loja):
    conexao = conectar()
    with conexao, conexao.cursor() as cursor:
        cursor.execute(f"DELETE FROM vendas WHERE loja = '{loja}'")
        for linha in df.itertuples():
            cursor.execute(
                "INSERT INTO vendas (loja, produto, total) VALUES (%s, %s, %s)",
                (loja, linha.produto, linha.total),
            )


def main():
    config = carregar_config(sys.argv[1])
    df = pd.read_csv(config["entrada"])
    df = aplicar_formula(df, config["formula"])
    df = prever(df, config["modelo"])
    gravar(df, config["loja"])
    subprocess.run("gzip -f " + config["entrada"], shell=True, check=True)


if __name__ == "__main__":
    main()

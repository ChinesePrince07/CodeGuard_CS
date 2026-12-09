"""Corpus de casos da regra CG-006."""

from __future__ import annotations

from ._case import Case, neg, pos

CASES: list[Case] = [
    pos(
        "CG-006",
        "python",
        "CG-006 pos: os.system com variável",
        """
        import os

        def ping(host):
            os.system(f"ping -c 1 {host}")
        """,
    ),
    pos(
        "CG-006",
        "python",
        "CG-006 pos: subprocess.run com shell=True",
        """
        import subprocess

        def listar(pasta):
            subprocess.run(f"ls {pasta}", shell=True)
        """,
    ),
    pos(
        "CG-006",
        "javascript",
        "CG-006 pos: child_process.exec em JS",
        """
        const { exec } = require("child_process");
        function runCmd(arg) {
            child_process.exec("ls " + arg);
        }
        """,
    ),
    neg(
        "CG-006",
        "python",
        "CG-006 neg: subprocess.run com lista e shell=False",
        """
        import subprocess

        def listar_seguro(pasta):
            subprocess.run(["ls", "-la", pasta], shell=False, check=True)
        """,
    ),
    neg(
        "CG-006",
        "python",
        "CG-006 neg: chamada em comentário",
        """
        # os.system("rm -rf /")
        status = "ok"
        """,
    ),
    neg(
        "CG-006",
        "javascript",
        "CG-006 neg: execFile sem shell",
        """
        const { execFile } = require("child_process");
        execFile("/bin/ls", ["-la"]);
        """,
    ),
    # --- Etapa 5: shell variável, getoutput, create_subprocess_shell e spawn shell: true ---
    pos(
        "CG-006",
        "python",
        "subprocess.run com shell controlado por variável (não-False)",
        """
        import subprocess

        def executar(cmd, flag):
            return subprocess.run(cmd, shell=flag)
        """,
    ),
    pos(
        "CG-006",
        "python",
        "subprocess.getoutput e subprocess.getstatusoutput sempre invocam shell",
        """
        import subprocess

        def inspecionar(cmd):
            a = subprocess.getoutput(cmd)
            b = subprocess.getstatusoutput(cmd)
            return a, b
        """,
    ),
    pos(
        "CG-006",
        "python",
        "asyncio.create_subprocess_shell executa comando via shell",
        """
        import asyncio

        async def rodar(cmd):
            return await asyncio.create_subprocess_shell(cmd)
        """,
    ),
    pos(
        "CG-006",
        "javascript",
        "spawn e spawnSync com opção shell: true",
        """
        const { spawn, spawnSync } = require("child_process");

        function rodar(cmd) {
            spawn(cmd, { shell: true });
            spawnSync(cmd, { shell: true });
        }
        """,
    ),
    neg(
        "CG-006",
        "python",
        "subprocess.run com lista de argumentos e shell=False explícito",
        """
        import subprocess

        def listar():
            return subprocess.run(["ls", "-la"], shell=False)
        """,
    ),
    neg(
        "CG-006",
        "javascript",
        "execFile em Node.js sem shell",
        """
        const { execFile } = require("child_process");

        function listar(cb) {
            execFile("ls", ["-la"], cb);
        }
        """,
    ),
    neg(
        "CG-006",
        "javascript",
        "método .exec() de expressão regular não é execução de comando",
        """
        function casar(texto) {
            return /a(b)/.exec(texto);
        }
        """,
    ),
    # --- Ajuste 3: aliases de child_process e exec(variável) direto em JavaScript ---
    pos(
        "CG-006",
        "javascript",
        "alias cp.exec com variável",
        """
        const cp = require("child_process");
        function rodar(cmd) {
            return cp.exec(cmd);
        }
        """,
    ),
    pos(
        "CG-006",
        "javascript",
        "exec desestruturado de child_process chamado com variável",
        """
        const { exec } = require("child_process");
        function rodar(cmd) {
            exec(cmd, (err, out) => console.log(out));
        }
        """,
    ),
    pos(
        "CG-006",
        "javascript",
        "execSync com propriedade da requisição",
        """
        const { execSync } = require("child_process");
        app.get("/run", (req, res) => res.send(execSync(req.query.cmd)));
        """,
    ),
    neg(
        "CG-006",
        "javascript",
        "definição de função ou método chamado exec não é execução",
        """
        function exec(cmd) {
            return cmd;
        }
        class Db {
            exec(sql) {
                return sql;
            }
        }
        """,
    ),
    neg(
        "CG-006",
        "javascript",
        "RegExp .exec() com variável e função com sufixo exec",
        """
        function casar(re, texto) {
            const m = re.exec(texto);
            return myexec(texto) || m;
        }
        """,
    ),
]

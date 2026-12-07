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
]

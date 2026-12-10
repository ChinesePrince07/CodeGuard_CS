const { execFileSync } = require("child_process");
const fs = require("fs");
const path = require("path");
const axios = require("axios");

const config = JSON.parse(fs.readFileSync("backup.json", "utf8"));
const pasta = path.resolve(process.argv[2]);
const senha = process.env.BACKUP_PASSWORD;

function compactar() {
  const arquivo = `/tmp/backup-${Date.now()}.tar.gz`;
  execFileSync("tar", ["-czf", arquivo, pasta]);
  return arquivo;
}

async function enviar(arquivo) {
  const destino = `${config.destino}/${path.basename(arquivo)}`;
  await axios.put(destino, fs.createReadStream(arquivo), {
    auth: { username: "backup", password: senha },
  });
}

async function main() {
  const arquivo = compactar();
  await enviar(arquivo);
  fs.unlinkSync(arquivo);
}

main();

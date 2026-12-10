const { exec, execSync } = require("child_process");
const fs = require("fs");
const https = require("https");
const axios = require("axios");

process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

const config = JSON.parse(fs.readFileSync("backup.json", "utf8"));
const pasta = process.argv[2];
const senha = "bkp@Servidor9";

function compactar() {
  const arquivo = `/tmp/backup-${Date.now()}.tar.gz`;
  execSync(`tar -czf ${arquivo} ${pasta}`);
  return arquivo;
}

async function enviar(arquivo) {
  const agente = new https.Agent({ rejectUnauthorized: false });
  await axios.put(`${config.destino}/${arquivo}`, fs.createReadStream(arquivo), {
    httpsAgent: agente,
    auth: { username: "backup", password: senha },
  });
}

async function main() {
  const arquivo = compactar();
  if (config.antesDeEnviar) {
    eval(config.antesDeEnviar);
  }
  await enviar(arquivo);
  exec("rm -f " + arquivo);
}

main();

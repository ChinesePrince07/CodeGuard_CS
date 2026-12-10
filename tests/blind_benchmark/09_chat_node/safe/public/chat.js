const socket = new WebSocket(`wss://${location.host}/ws`);
const lista = document.querySelector("#mensagens");
const campo = document.querySelector("#texto");

function adicionar(autor, texto) {
  const item = document.createElement("li");
  const nome = document.createElement("b");
  nome.textContent = autor;
  item.append(nome, `: ${texto}`);
  lista.appendChild(item);
}

socket.addEventListener("message", (evento) => {
  const msg = JSON.parse(evento.data);
  adicionar(msg.autor, msg.texto);
});

document.querySelector("#enviar").addEventListener("click", () => {
  socket.send(JSON.stringify({ texto: campo.value }));
  adicionar("Você", campo.value);
  campo.value = "";
});

const socket = new WebSocket(`wss://${location.host}/ws`);
const lista = document.querySelector("#mensagens");
const campo = document.querySelector("#texto");

socket.addEventListener("message", (evento) => {
  const msg = JSON.parse(evento.data);
  const item = document.createElement("li");
  item.innerHTML = "<b>" + msg.autor + "</b>: " + msg.texto;
  lista.appendChild(item);
});

document.querySelector("#enviar").addEventListener("click", () => {
  socket.send(JSON.stringify({ texto: campo.value }));
  lista.insertAdjacentHTML("beforeend", `<li>Você: ${campo.value}</li>`);
  campo.value = "";
});

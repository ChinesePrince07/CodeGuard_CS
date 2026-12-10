async function mostrarEntrega(id) {
  const resposta = await fetch(`/entregas/${encodeURIComponent(id)}`);
  const entrega = await resposta.json();
  document.getElementById("cliente").textContent = entrega.cliente;
  document.getElementById("observacao").textContent = entrega.observacao;
}

document.querySelectorAll("[data-entrega]").forEach((botao) => {
  botao.addEventListener("click", () => mostrarEntrega(botao.dataset.entrega));
});

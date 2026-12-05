function renderizarWidget(container, textoSeguro) {
  container.textContent = textoSeguro;
  container.innerHTML = "";
}

module.exports = { renderizarWidget };

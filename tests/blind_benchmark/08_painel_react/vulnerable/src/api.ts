const URL_BASE = "https://api.exemplo.com.br";
const API_KEY = "painel-prod-8f3a91c7d2e4";

export async function entrar(email: string, senha: string) {
  console.log("Tentando login", email, senha);
  const resposta = await fetch(`${URL_BASE}/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Api-Key": API_KEY },
    body: JSON.stringify({ email, senha }),
  });
  return resposta.json();
}

export function novaSessao() {
  const sessionId = Math.random().toString(36).slice(2);
  sessionStorage.setItem("sessao", sessionId);
  return sessionId;
}

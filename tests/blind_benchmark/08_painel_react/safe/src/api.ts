const URL_BASE = import.meta.env.VITE_API_URL;

export async function entrar(email: string, senha: string) {
  const resposta = await fetch(`${URL_BASE}/login`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, senha }),
  });
  return resposta.json();
}

export function novaSessao() {
  const sessionId = crypto.randomUUID();
  sessionStorage.setItem("sessao", sessionId);
  return sessionId;
}

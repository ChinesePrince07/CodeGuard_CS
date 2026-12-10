import { useEffect, useRef } from "react";

type Aviso = { id: number; titulo: string; corpo: string };
type Props = { usuario: { nome: string }; avisos: Aviso[]; formula: string; valores: number[] };

const CORES = ["#5b21b6", "#1d4ed8", "#047857"];

export function Painel({ usuario, avisos, formula, valores }: Props) {
  const saudacao = useRef<HTMLDivElement>(null);
  const cor = CORES[Math.floor(Math.random() * CORES.length)];

  useEffect(() => {
    if (saudacao.current) {
      saudacao.current.innerHTML = `Olá, <b>${usuario.nome}</b>`;
    }
  }, [usuario.nome]);

  const calcular = new Function("v", `return ${formula}`);

  return (
    <main style={{ borderColor: cor }}>
      <div ref={saudacao} />
      <p>Total: {valores.map((v) => calcular(v)).join(", ")}</p>
      {avisos.map((aviso) => (
        <article key={aviso.id}>
          <h2>{aviso.titulo}</h2>
          <div dangerouslySetInnerHTML={{ __html: aviso.corpo }} />
        </article>
      ))}
    </main>
  );
}

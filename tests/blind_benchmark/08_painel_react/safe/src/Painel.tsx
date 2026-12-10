type Aviso = { id: number; titulo: string; corpo: string };
type Operacao = "dobro" | "metade";
type Props = { usuario: { nome: string }; avisos: Aviso[]; operacao: Operacao; valores: number[] };

const CORES = ["#5b21b6", "#1d4ed8", "#047857"];
const OPERACOES: Record<Operacao, (v: number) => number> = {
  dobro: (v) => v * 2,
  metade: (v) => v / 2,
};

export function Painel({ usuario, avisos, operacao, valores }: Props) {
  const cor = CORES[Math.floor(Math.random() * CORES.length)];
  const calcular = OPERACOES[operacao];

  return (
    <main style={{ borderColor: cor }}>
      <div>
        Olá, <b>{usuario.nome}</b>
      </div>
      <p>Total: {valores.map((v) => calcular(v)).join(", ")}</p>
      {avisos.map((aviso) => (
        <article key={aviso.id}>
          <h2>{aviso.titulo}</h2>
          <p>{aviso.corpo}</p>
        </article>
      ))}
    </main>
  );
}

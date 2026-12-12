// Facial Doctor — Edge Function "backup"
// Exporta um backup JSON das tabelas principais do banco.
// Chamada 1x por semana por um agendamento (cron) externo da Muse, que
// salva o arquivo retornado. Protegida pelo segredo compartilhado no
// header x-backup-secret, comparado com BACKUP_SECRET. Sem segredo
// configurado, recusa tudo (503); segredo errado, 401.
//
// O que entra: clientes, procedimentos, funcionarios (SEM senha_hash —
// só usuario, nome, papel, email, precisa_trocar_senha), agendamentos
// e bloqueios. Ficam de fora de propósito: codigos_validacao,
// codigos_recuperacao e sessoes_cliente (dados temporários/sensíveis,
// sem valor num backup). Como as senhas não vão no backup, ao restaurar
// os funcionários precisam de senhas novas (ver README, seção Backup).
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-backup-secret",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
};
function json(body: Record<string, unknown>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...cors, "Content-Type": "application/json" },
  });
}
const sb = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
  { auth: { persistSession: false } },
);

// Comparação em tempo constante para não vazar o segredo por timing.
function segredoConfere(recebido: string | null, esperado: string): boolean {
  if (!recebido || recebido.length !== esperado.length) return false;
  let diff = 0;
  for (let i = 0; i < esperado.length; i++) {
    diff |= recebido.charCodeAt(i) ^ esperado.charCodeAt(i);
  }
  return diff === 0;
}

// Lê a tabela inteira paginando de 1000 em 1000 (limite padrão do PostgREST).
async function lerTabela(tabela: string, colunas: string): Promise<Record<string, unknown>[]> {
  const linhas: Record<string, unknown>[] = [];
  const pagina = 1000;
  for (let inicio = 0; ; inicio += pagina) {
    const { data, error } = await sb
      .from(tabela)
      .select(colunas)
      .order("id", { ascending: true })
      .range(inicio, inicio + pagina - 1);
    if (error) throw new Error(`Falha ao ler ${tabela}: ${error.message}`);
    linhas.push(...((data || []) as Record<string, unknown>[]));
    if (!data || data.length < pagina) break;
  }
  return linhas;
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "GET" && req.method !== "POST") {
    return json({ ok: false, error: "Método não permitido." }, 405);
  }
  const segredo = Deno.env.get("BACKUP_SECRET");
  if (!segredo) {
    console.error("BACKUP_SECRET não configurado; backup recusado.");
    return json({ ok: false, error: "Backup não configurado." }, 503);
  }
  if (!segredoConfere(req.headers.get("x-backup-secret"), segredo)) {
    return json({ ok: false, error: "Não autorizado." }, 401);
  }
  try {
    const [clientes, procedimentos, funcionarios, agendamentos, bloqueios, profissionais, lista_espera, auditoria] =
      await Promise.all([
        lerTabela("clientes", "*"),
        lerTabela("procedimentos", "*"),
        // Nunca exportar senha_hash (nem tentativas/bloqueio de login).
        lerTabela("funcionarios", "id, usuario, nome, papel, email, precisa_trocar_senha, criado_em"),
        lerTabela("agendamentos", "*"),
        lerTabela("bloqueios", "*"),
        lerTabela("profissionais", "*"),
        lerTabela("lista_espera", "*"),
        lerTabela("auditoria", "*"),
      ]);
    const geradoEm = new Date();
    const backup = {
      ok: true,
      gerado_em: geradoEm.toISOString(),
      projeto: "face-doctor-agendamento",
      tabelas: { clientes, procedimentos, funcionarios, agendamentos, bloqueios, profissionais, lista_espera, auditoria },
      contagens: {
        clientes: clientes.length,
        procedimentos: procedimentos.length,
        funcionarios: funcionarios.length,
        agendamentos: agendamentos.length,
        bloqueios: bloqueios.length,
        profissionais: profissionais.length,
        lista_espera: lista_espera.length,
        auditoria: auditoria.length,
      },
    };
    const dia = geradoEm.toISOString().slice(0, 10);
    return new Response(JSON.stringify(backup, null, 2), {
      status: 200,
      headers: {
        ...cors,
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="backup-facial-doctor-${dia}.json"`,
      },
    });
  } catch (e) {
    console.error("Falha ao gerar backup:", (e as Error).message);
    return json({ ok: false, error: "Não foi possível gerar o backup." }, 500);
  }
});

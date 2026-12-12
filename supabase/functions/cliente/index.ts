// Facial Doctor — Edge Function "cliente"
// Todas as operações do cliente passam por aqui (service_role no servidor).
// O navegador nunca lê/escreve clientes/agendamentos direto: depois dos
// revokes, anon não tem acesso a essas tabelas.
// Sessão: token aleatório devolvido por enviar-codigo/verify-code; aqui o
// token é conferido pelo SHA-256 em sessoes_cliente (validade de 2h).
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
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

const DUR = 90, GAP = 10; // minutos: procedimento + intervalo
const NAO_CADASTRADO =
  "Cliente não cadastrado. Realize um agendamento agora para realizar seu procedimento e concluir seu cadastro.";

async function sha256Hex(text: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function isEmail(s: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
}
function horaParaMin(h: string): number {
  const [hh, mm] = String(h).split(":").map(Number);
  return hh * 60 + (mm || 0);
}
function minParaHora(m: number): string {
  return String(Math.floor(m / 60)).padStart(2, "0") + ":" + String(m % 60).padStart(2, "0");
}
// Data/hora do agendamento são horário local da clínica (America/Sao_Paulo, UTC-3).
function instante(data: string, hora: string): number {
  return new Date(`${data}T${String(hora).slice(0, 5)}:00-03:00`).getTime();
}

async function clienteDaSessao(token: unknown) {
  if (!token || typeof token !== "string") return null;
  const hash = await sha256Hex(token);
  const { data: sessao } = await sb
    .from("sessoes_cliente")
    .select("cliente_id, expira_em")
    .eq("token_hash", hash)
    .maybeSingle();
  if (!sessao || new Date(sessao.expira_em).getTime() < Date.now()) return null;
  const { data: cliente } = await sb
    .from("clientes")
    .select("id, nome_completo, cpf, data_nascimento, telefone, email")
    .eq("id", sessao.cliente_id)
    .maybeSingle();
  return cliente || null;
}

async function intervalosOcupados(de: string, ate: string) {
  const busy: { data: string; inicio: string; fim: string }[] = [];
  const { data: ag } = await sb
    .from("agendamentos")
    .select("data, hora")
    .gte("data", de)
    .lte("data", ate)
    .not("status", "eq", "cancelado");
  for (const a of ag || []) {
    const ini = horaParaMin(a.hora);
    busy.push({ data: a.data, inicio: minParaHora(ini), fim: minParaHora(ini + DUR) });
  }
  const { data: bl } = await sb
    .from("bloqueios")
    .select("data, hora_inicio, hora_fim")
    .gte("data", de)
    .lte("data", ate);
  for (const b of bl || []) {
    busy.push({
      data: b.data,
      inicio: String(b.hora_inicio).slice(0, 5),
      fim: String(b.hora_fim).slice(0, 5),
    });
  }
  return busy;
}

async function temConflito(data: string, hora: string, ignorarId?: string): Promise<boolean> {
  const t = horaParaMin(hora);
  const { data: ag } = await sb
    .from("agendamentos")
    .select("id, hora")
    .eq("data", data)
    .not("status", "eq", "cancelado");
  for (const a of ag || []) {
    if (ignorarId && a.id === ignorarId) continue;
    const s = horaParaMin(a.hora);
    if (t < s + DUR && t + DUR + GAP > s) return true;
  }
  const { data: bl } = await sb
    .from("bloqueios")
    .select("hora_inicio, hora_fim")
    .eq("data", data);
  for (const b of bl || []) {
    const s = horaParaMin(b.hora_inicio), e = horaParaMin(b.hora_fim);
    if (t < e && t + DUR + GAP > s) return true;
  }
  return false;
}


/* CAPTCHA Cloudflare Turnstile: confere o token no servidor.
   Sem segredo configurado, deixa passar (não trava o site) e avisa no log. */
async function verifyTurnstile(token: unknown): Promise<boolean> {
  const secret = Deno.env.get("TURNSTILE_SECRET_KEY");
  if (!secret) { console.warn("TURNSTILE_SECRET_KEY não configurado; CAPTCHA não conferido."); return true; }
  if (!token || typeof token !== "string") return false;
  try {
    const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ secret, response: token }),
    });
    const j = await r.json().catch(() => ({}));
    return j.success === true;
  } catch (e) {
    console.warn("Falha ao conferir Turnstile:", (e as Error).message);
    return false;
  }
}
const TS_ERROR = "Verificação de segurança não concluída. Aguarde um instante e tente de novo.";

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ ok: false, error: "Método não permitido." }, 405);
  let body: Record<string, any>;
  try {
    body = await req.json();
  } catch {
    return json({ ok: false, error: "Corpo inválido." }, 400);
  }
  const action = body.action;

  try {
    // ---------- HORÁRIOS OCUPADOS (público, sem dados pessoais) ----------
    if (action === "busy") {
      const de = String(body.de || body.data || "");
      const ate = String(body.ate || body.data || "");
      if (!/^\d{4}-\d{2}-\d{2}$/.test(de) || !/^\d{4}-\d{2}-\d{2}$/.test(ate)) {
        return json({ ok: false, error: "Informe a data." }, 400);
      }
      return json({ ok: true, busy: await intervalosOcupados(de, ate) });
    }

    // ---------- EXISTE CADASTRO? (só sim/não, nenhum dado) ----------
    if (action === "lookup") {
      const cpf = String(body.cpf || "").replace(/\D/g, "");
      const email = String(body.email || "").trim().toLowerCase();
      let q = sb.from("clientes").select("id").limit(1);
      if (cpf.length === 11) q = q.eq("cpf", cpf);
      else if (isEmail(email)) q = q.eq("email", email);
      else return json({ ok: false, error: "Informe CPF ou e-mail válido." }, 400);
      const { data } = await q.maybeSingle();
      return json({ ok: true, existe: !!data });
    }

    // ---------- AGENDAR ----------
    if (action === "book") {
      if (!(await verifyTurnstile(body.turnstile_token))) return json({ ok: false, error: TS_ERROR }, 400);
      const procedimentoId = String(body.procedimento_id || "");
      const data = String(body.data || "");
      const hora = String(body.hora || "").slice(0, 5);
      const obs = body.observacoes ? String(body.observacoes).slice(0, 500) : null;
      const c = body.cliente || {};
      const nome = String(c.nome_completo || "").trim();
      const cpf = String(c.cpf || "").replace(/\D/g, "");
      const nasc = String(c.data_nascimento || "");
      const tel = String(c.telefone || "").trim();
      const email = String(c.email || "").trim().toLowerCase();
      if (!/^\d{4}-\d{2}-\d{2}$/.test(data) || !/^\d{2}:\d{2}$/.test(hora)) {
        return json({ ok: false, error: "Escolha data e horário." }, 400);
      }
      if (!nome || cpf.length !== 11 || !nasc || !tel || !isEmail(email)) {
        return json({ ok: false, error: "Confira os dados: nome, CPF, nascimento, telefone e e-mail são obrigatórios." }, 400);
      }
      if (instante(data, hora) < Date.now() + 90 * 60 * 1000) {
        return json({ ok: false, error: "Escolha um horário com pelo menos 1h30 de antecedência." }, 400);
      }
      const { data: proc } = await sb
        .from("procedimentos")
        .select("id")
        .eq("id", procedimentoId)
        .eq("ativo", true)
        .maybeSingle();
      if (!proc) return json({ ok: false, error: "Procedimento não encontrado." }, 404);
      if (await temConflito(data, hora)) {
        return json({ ok: false, error: "Este horário acabou de ser ocupado. Escolha outro horário." }, 409);
      }
      const { data: porCpf } = await sb.from("clientes").select("id").eq("cpf", cpf).maybeSingle();
      const { data: porEmail } = await sb.from("clientes").select("id").eq("email", email).maybeSingle();
      if (porCpf && porEmail && porCpf.id !== porEmail.id) {
        return json({ ok: false, error: "CPF e e-mail pertencem a cadastros diferentes. Confira os dados." }, 409);
      }
      const existente = porCpf || porEmail;
      let clienteId: string;
      if (existente) {
        // Cliente já cadastrado só agenda com sessão válida (código no e-mail).
        const dono = await clienteDaSessao(body.token);
        if (!dono || dono.id !== existente.id) {
          return json({ ok: false, error: "Você já tem cadastro. Valide com o código enviado para o seu e-mail para confirmar o agendamento.", precisa_codigo: true }, 401);
        }
        clienteId = existente.id;
      } else {
        const { data: novo, error } = await sb
          .from("clientes")
          .insert({ nome_completo: nome, cpf, data_nascimento: nasc, telefone: tel, email })
          .select("id")
          .single();
        if (error || !novo) return json({ ok: false, error: "Não foi possível salvar o cadastro." }, 500);
        clienteId = novo.id;
      }
      const { data: ag, error: e2 } = await sb
        .from("agendamentos")
        .insert({ cliente_id: clienteId, procedimento_id: procedimentoId, data, hora: hora + ":00", status: "pendente", observacoes: obs })
        .select("id")
        .single();
      if (e2 || !ag) return json({ ok: false, error: "Não foi possível concluir o agendamento." }, 500);
      return json({ ok: true, agendamento_id: ag.id });
    }

    // ---------- AÇÕES COM SESSÃO ----------
    const cliente = await clienteDaSessao(body.token);
    if (!cliente) {
      return json({ ok: false, error: "Sessão expirada. Peça um novo código para entrar." }, 401);
    }

    if (action === "my") {
      const { data: agendamentos } = await sb
        .from("agendamentos")
        .select("*, procedimentos(nome, preco)")
        .eq("cliente_id", cliente.id)
        .order("data", { ascending: false });
      return json({ ok: true, cliente, agendamentos: agendamentos || [] });
    }

    if (action === "cancel" || action === "reschedule") {
      const { data: ag } = await sb
        .from("agendamentos")
        .select("*")
        .eq("id", String(body.agendamento_id || ""))
        .eq("cliente_id", cliente.id)
        .maybeSingle();
      if (!ag) return json({ ok: false, error: "Agendamento não encontrado." }, 404);
      if (instante(ag.data, ag.hora) - Date.now() <= 24 * 60 * 60 * 1000) {
        return json({ ok: false, error: "Só é possível cancelar ou remarcar até 24 horas antes do horário." }, 400);
      }
      if (action === "cancel") {
        const { error } = await sb.from("agendamentos").update({ status: "cancelado" }).eq("id", ag.id);
        if (error) return json({ ok: false, error: "Não foi possível cancelar." }, 500);
        return json({ ok: true });
      }
      const data = String(body.data || "");
      const hora = String(body.hora || "").slice(0, 5);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(data) || !/^\d{2}:\d{2}$/.test(hora)) {
        return json({ ok: false, error: "Escolha a nova data e hora." }, 400);
      }
      if (instante(data, hora) < Date.now() + 90 * 60 * 1000) {
        return json({ ok: false, error: "Escolha um horário com pelo menos 1h30 de antecedência." }, 400);
      }
      if (await temConflito(data, hora, ag.id)) {
        return json({ ok: false, error: "Este horário está ocupado. Escolha outro horário." }, 409);
      }
      const { error } = await sb
        .from("agendamentos")
        .update({ data, hora: hora + ":00", status: "pendente" })
        .eq("id", ag.id);
      if (error) return json({ ok: false, error: "Não foi possível remarcar." }, 500);
      return json({ ok: true });
    }

    if (action === "update-profile") {
      const nome = String(body.nome_completo || "").trim();
      const tel = String(body.telefone || "").trim();
      const nasc = String(body.data_nascimento || "");
      const email = String(body.email || "").trim().toLowerCase();
      if (!nome || !tel || !nasc || !isEmail(email)) {
        return json({ ok: false, error: "Confira nome, telefone, nascimento e e-mail." }, 400);
      }
      const { data: outro } = await sb.from("clientes").select("id").eq("email", email).maybeSingle();
      if (outro && outro.id !== cliente.id) {
        return json({ ok: false, error: "Este e-mail já pertence a outro cadastro." }, 409);
      }
      const { data: atualizado, error } = await sb
        .from("clientes")
        .update({ nome_completo: nome, telefone: tel, data_nascimento: nasc, email })
        .eq("id", cliente.id)
        .select("id, nome_completo, cpf, data_nascimento, telefone, email")
        .single();
      if (error || !atualizado) return json({ ok: false, error: "Não foi possível salvar seus dados." }, 500);
      return json({ ok: true, cliente: atualizado });
    }

    return json({ ok: false, error: "Ação desconhecida." }, 400);
  } catch (e) {
    return json({ ok: false, error: "Erro no servidor: " + (e as Error).message }, 500);
  }
});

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

// Agenda por profissional: com profissional_id, ocupam os agendamentos
// daquele profissional E os sem profissional (bloqueio geral). Sem
// profissional_id ("sem preferência"/consulta geral), todos ocupam.
async function intervalosOcupados(de: string, ate: string, profissionalId?: string | null) {
  const busy: { data: string; inicio: string; fim: string }[] = [];
  let q = sb
    .from("agendamentos")
    .select("data, hora, profissional_id")
    .gte("data", de)
    .lte("data", ate)
    .not("status", "eq", "cancelado");
  if (profissionalId) q = q.or(`profissional_id.eq.${profissionalId},profissional_id.is.null`);
  const { data: ag } = await q;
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

async function temConflito(data: string, hora: string, ignorarId?: string, profissionalId?: string | null): Promise<boolean> {
  const t = horaParaMin(hora);
  const { data: ag } = await sb
    .from("agendamentos")
    .select("id, hora, profissional_id")
    .eq("data", data)
    .not("status", "eq", "cancelado");
  for (const a of ag || []) {
    if (ignorarId && a.id === ignorarId) continue;
    // Com profissional escolhido, só conflitam o mesmo profissional e os
    // agendamentos sem profissional (bloqueio geral). Sem profissional
    // escolhido, qualquer agendamento no horário conflita.
    if (profissionalId && a.profissional_id && a.profissional_id !== profissionalId) continue;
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
/* ---------- Avisos por e-mail (Resend) ----------
   Falha de e-mail nunca desfaz a operação: só registra no log. */
const EMAIL_FROM = "Facial Doctor <agendamento@facedoctoribirapuera.com.br>";
const ENDERECO = "Av. Exemplo, 1000 — Sala 101, Centro, São Paulo/SP";
function escHtml(s: unknown): string {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c] as string));
}
function fmtDataHora(data: string, hora: string): string {
  const d = new Date(`${data}T12:00:00-03:00`);
  const dia = d.toLocaleDateString("pt-BR", { timeZone: "America/Sao_Paulo", weekday: "long", day: "2-digit", month: "long", year: "numeric" });
  return `${dia.charAt(0).toUpperCase() + dia.slice(1)}, às ${String(hora).slice(0, 5)}`;
}
async function enviarEmail(to: string, subject: string, html: string): Promise<boolean> {
  const key = Deno.env.get("RESEND_API_KEY");
  if (!key || !to) { console.warn("Aviso por e-mail não enviado: RESEND_API_KEY ou destinatário ausente."); return false; }
  try {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}` },
      body: JSON.stringify({ from: EMAIL_FROM, to: [to], subject, html }),
    });
    if (!res.ok) { console.error("Resend falhou no aviso:", res.status, await res.text().catch(() => "")); return false; }
    return true;
  } catch (e) {
    console.error("Falha ao enviar aviso por e-mail:", (e as Error).message);
    return false;
  }
}
function htmlAviso(titulo: string, intro: string, nome: string, procedimento: string, data: string, hora: string, extra = ""): string {
  const primeiroNome = escHtml(String(nome || "").trim().split(/\s+/)[0] || "");
  return `<div style="font-family:Arial,sans-serif;color:#3d2c2c;max-width:520px;margin:0 auto">` +
    `<h2 style="color:#9d5c6e">${escHtml(titulo)}</h2>` +
    `<p>Olá${primeiroNome ? ", " + primeiroNome : ""}! ${intro}</p>` +
    `<p style="background:#f9e8e4;border-radius:12px;padding:14px 16px">` +
    `<b>Procedimento:</b> ${escHtml(procedimento)}<br>` +
    `<b>Data e hora:</b> ${escHtml(fmtDataHora(data, hora))}<br>` +
    `<b>Endereço:</b> ${escHtml(ENDERECO)}</p>` +
    extra +
    `<p>Equipe Facial Doctor</p></div>`;
}
const TS_ERROR = "Verificação de segurança não concluída. Aguarde um instante e tente de novo.";

/* ---------- Auditoria: quem mexeu em cada agendamento ----------
   Falha ao auditar nunca desfaz a ação principal: só registra no log. */
async function auditar(ev: {
  agendamento_id?: string | null;
  cliente_id?: string | null;
  ator_tipo: "cliente" | "equipe" | "sistema";
  ator?: string | null;
  acao: string;
  detalhes?: Record<string, unknown> | null;
}): Promise<void> {
  try {
    const { error } = await sb.from("auditoria").insert({
      agendamento_id: ev.agendamento_id || null,
      cliente_id: ev.cliente_id || null,
      ator_tipo: ev.ator_tipo,
      ator: ev.ator || null,
      acao: ev.acao,
      detalhes: ev.detalhes || null,
    });
    if (error) console.error("Falha ao registrar auditoria:", ev.acao, error.message);
  } catch (e) {
    console.error("Falha ao registrar auditoria:", ev.acao, (e as Error).message);
  }
}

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
    // ---------- PROFISSIONAIS ATIVOS (público) ----------
    if (action === "professionals") {
      const { data, error } = await sb
        .from("profissionais")
        .select("id, nome, especialidade")
        .eq("ativo", true)
        .order("nome");
      if (error) return json({ ok: false, error: "Não foi possível carregar os profissionais." }, 500);
      return json({ ok: true, profissionais: data || [] });
    }

    // ---------- HORÁRIOS OCUPADOS (público, sem dados pessoais) ----------
    if (action === "busy") {
      const de = String(body.de || body.data || "");
      const ate = String(body.ate || body.data || "");
      if (!/^\d{4}-\d{2}-\d{2}$/.test(de) || !/^\d{4}-\d{2}-\d{2}$/.test(ate)) {
        return json({ ok: false, error: "Informe a data." }, 400);
      }
      const profissionalId = body.profissional_id ? String(body.profissional_id) : null;
      if (profissionalId && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(profissionalId)) {
        return json({ ok: false, error: "Profissional inválido." }, 400);
      }
      return json({ ok: true, busy: await intervalosOcupados(de, ate, profissionalId) });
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
      const profissionalId = body.profissional_id ? String(body.profissional_id) : null;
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
        .select("id, nome")
        .eq("id", procedimentoId)
        .eq("ativo", true)
        .maybeSingle();
      if (!proc) return json({ ok: false, error: "Procedimento não encontrado." }, 404);
      let profissionalNome: string | null = null;
      if (profissionalId) {
        const { data: prof } = await sb
          .from("profissionais")
          .select("id, nome")
          .eq("id", profissionalId)
          .eq("ativo", true)
          .maybeSingle();
        if (!prof) return json({ ok: false, error: "Profissional não encontrado ou indisponível. Escolha outro profissional." }, 404);
        profissionalNome = prof.nome;
      }
      if (await temConflito(data, hora, undefined, profissionalId)) {
        return json({ ok: false, error: "Este horário acabou de ser ocupado. Escolha outro horário." }, 409);
      }
      const { data: porCpf } = await sb.from("clientes").select("id").eq("cpf", cpf).maybeSingle();
      const { data: porEmail } = await sb.from("clientes").select("id").eq("email", email).maybeSingle();
      if (porCpf && porEmail && porCpf.id !== porEmail.id) {
        return json({ ok: false, error: "CPF e e-mail pertencem a cadastros diferentes. Confira os dados." }, 409);
      }
      const existente = porCpf || porEmail;
      let clienteId: string;
      let clienteEmail = email;
      let clienteNome = nome;
      if (existente) {
        // Cliente já cadastrado só agenda com sessão válida (código no e-mail).
        const dono = await clienteDaSessao(body.token);
        if (!dono || dono.id !== existente.id) {
          return json({ ok: false, error: "Você já tem cadastro. Valide com o código enviado para o seu e-mail para confirmar o agendamento.", precisa_codigo: true }, 401);
        }
        clienteId = existente.id;
        clienteEmail = dono.email || email;
        clienteNome = dono.nome_completo || nome;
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
        .insert({ cliente_id: clienteId, procedimento_id: procedimentoId, profissional_id: profissionalId, data, hora: hora + ":00", status: "pendente", observacoes: obs })
        .select("id")
        .single();
      if (e2 || !ag) return json({ ok: false, error: "Não foi possível concluir o agendamento." }, 500);
      await auditar({
        agendamento_id: ag.id, cliente_id: clienteId, ator_tipo: "cliente", ator: clienteNome,
        acao: "agendamento-criado",
        detalhes: {
          procedimento: proc.nome || null, data, hora, status: "pendente",
          profissional: profissionalNome, cliente_novo: !existente,
        },
      });
      await enviarEmail(clienteEmail, "Facial Doctor - agendamento recebido",
        htmlAviso("Agendamento recebido", "Recebemos o seu agendamento e ele está aguardando a confirmação da clínica.",
          clienteNome, proc.nome || "Procedimento", data, hora,
          (profissionalNome ? `<p>Profissional: <b>${escHtml(profissionalNome)}</b></p>` : "") +
          "<p>Chegue <b>10 minutos antes</b> do horário. Se precisar remarcar ou cancelar, faça isso em <b>Meus agendamentos</b> no site, até 24 horas antes.</p>"));
      return json({ ok: true, agendamento_id: ag.id, profissional_nome: profissionalNome });
    }

    // ---------- AÇÕES COM SESSÃO ----------
    const cliente = await clienteDaSessao(body.token);
    if (!cliente) {
      return json({ ok: false, error: "Sessão expirada. Peça um novo código para entrar." }, 401);
    }

    if (action === "delete-account") {
      // LGPD: a própria cliente, com sessão válida, apaga cadastro e agendamentos.
      // Auditoria ANTES de apagar (a tabela não tem FK, então o registro fica).
      // Sem nome/CPF/e-mail no registro, para não reter dado pessoal apagado.
      const { count: qtdAg } = await sb
        .from("agendamentos")
        .select("id", { count: "exact", head: true })
        .eq("cliente_id", cliente.id);
      await auditar({
        cliente_id: cliente.id, ator_tipo: "cliente", ator: "cliente (excluiu a conta)",
        acao: "conta-excluida",
        detalhes: { agendamentos_apagados: qtdAg ?? null },
      });
      const { error: eAg } = await sb.from("agendamentos").delete().eq("cliente_id", cliente.id);
      if (eAg) return json({ ok: false, error: "Não foi possível excluir seus dados agora. Tente de novo ou fale com a clínica." }, 500);
      const { error: eSes } = await sb.from("sessoes_cliente").delete().eq("cliente_id", cliente.id);
      if (eSes) return json({ ok: false, error: "Não foi possível excluir seus dados agora. Tente de novo ou fale com a clínica." }, 500);
      // Códigos de validação antigos (por e-mail/CPF): limpeza complementar,
      // falha aqui não impede a exclusão do cadastro.
      const ids = [cliente.email, String(cliente.cpf || "").replace(/\D/g, "")].filter(Boolean);
      if (ids.length) {
        const { error: eCod } = await sb.from("codigos_validacao").delete().in("identificador", ids);
        if (eCod) console.warn("Falha ao limpar códigos de validação na exclusão:", eCod.message);
      }
      const { error: eCli } = await sb.from("clientes").delete().eq("id", cliente.id);
      if (eCli) return json({ ok: false, error: "Não foi possível excluir seu cadastro agora. Tente de novo ou fale com a clínica." }, 500);
      return json({ ok: true });
    }

    if (action === "my") {
      const { data: agendamentos } = await sb
        .from("agendamentos")
        .select("*, procedimentos(nome, preco), profissionais(nome, especialidade)")
        .eq("cliente_id", cliente.id)
        .order("data", { ascending: false });
      const lista = (agendamentos || []).map((a: any) => ({
        ...a,
        profissional_nome: a.profissionais?.nome || null,
        profissional_especialidade: a.profissionais?.especialidade || null,
      }));
      return json({ ok: true, cliente, agendamentos: lista });
    }

    if (action === "cancel" || action === "reschedule") {
      const { data: ag } = await sb
        .from("agendamentos")
        .select("*, procedimentos(nome)")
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
        await auditar({
          agendamento_id: ag.id, cliente_id: cliente.id, ator_tipo: "cliente", ator: cliente.nome_completo,
          acao: "agendamento-cancelado",
          detalhes: {
            procedimento: ag.procedimentos?.nome || null,
            data: ag.data, hora: String(ag.hora).slice(0, 5),
            de: ag.status, para: "cancelado",
          },
        });
        await enviarEmail(cliente.email, "Facial Doctor - agendamento cancelado",
          htmlAviso("Agendamento cancelado", "O seu agendamento abaixo foi cancelado, como você pediu.",
            cliente.nome_completo, ag.procedimentos?.nome || "Procedimento", ag.data, ag.hora,
            "<p>Quando quiser, agende um novo horário pelo site. Será um prazer te atender.</p>"));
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
      if (await temConflito(data, hora, ag.id, ag.profissional_id || null)) {
        return json({ ok: false, error: "Este horário está ocupado. Escolha outro horário." }, 409);
      }
      const { error } = await sb
        .from("agendamentos")
        .update({ data, hora: hora + ":00", status: "pendente", lembrete_enviado_em: null })
        .eq("id", ag.id);
      if (error) return json({ ok: false, error: "Não foi possível remarcar." }, 500);
      await auditar({
        agendamento_id: ag.id, cliente_id: cliente.id, ator_tipo: "cliente", ator: cliente.nome_completo,
        acao: "agendamento-remarcado",
        detalhes: {
          procedimento: ag.procedimentos?.nome || null,
          de: { data: ag.data, hora: String(ag.hora).slice(0, 5), status: ag.status },
          para: { data, hora, status: "pendente" },
        },
      });
      await enviarEmail(cliente.email, "Facial Doctor - agendamento remarcado",
        htmlAviso("Agendamento remarcado", "O seu agendamento foi remarcado para o novo horário abaixo e aguarda a confirmação da clínica.",
          cliente.nome_completo, ag.procedimentos?.nome || "Procedimento", data, hora,
          "<p>Chegue <b>10 minutos antes</b> do horário. Se precisar remarcar ou cancelar, faça isso em <b>Meus agendamentos</b> no site, até 24 horas antes.</p>"));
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

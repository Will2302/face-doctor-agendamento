// Painel interno Facial Doctor - login, gestao de usuarios e operacoes da equipe no servidor.
// Agenda/clientes/bloqueios/procedimentos/zerar base tambem passam por aqui:
// o navegador nao acessa clientes/agendamentos direto (revokes para anon).
// As senhas (hash bcrypt) nunca saem do servidor.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import bcrypt from "https://esm.sh/bcryptjs@2.4.3";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });
}
const sb = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

async function autenticar(usuario: string, senha: string) {
  const { data } = await sb.from("funcionarios").select("*").eq("usuario", usuario).maybeSingle();
  if (!data) return null;
  // Conta bloqueada pelo limite de tentativas não autentica em nenhuma ação
  // (senão daria para testar senhas pelas outras ações do painel).
  if (data.bloqueado_ate && new Date(data.bloqueado_ate).getTime() > Date.now()) return null;
  if (!bcrypt.compareSync(senha, data.senha_hash)) return null;
  return data;
}

/* ---------- Limite de tentativas de login da equipe ----------
   5 senhas erradas seguidas bloqueiam o login por 15 minutos.
   Senha certa zera o contador e o bloqueio. Usuário inexistente recebe
   a mesma resposta genérica de senha errada, sem revelar se existe. */
const LOGIN_MAX_TENTATIVAS = 5;
const LOGIN_BLOQUEIO_MIN = 15;
function msgBloqueio(bloqueadoAte: string): string {
  const minutos = Math.max(1, Math.ceil((new Date(bloqueadoAte).getTime() - Date.now()) / 60000));
  return `Muitas tentativas de login. Aguarde ${minutos} minuto${minutos === 1 ? "" : "s"} e tente de novo, ou use "Esqueci minha senha".`;
}
async function loginComLimite(usuario: string, senha: string) {
  const generico = { ok: false as const, status: 401, error: "Usuário ou senha incorretos." };
  const { data } = await sb.from("funcionarios").select("*").eq("usuario", usuario).maybeSingle();
  if (!data) return generico;
  // Bloqueado: recusa sem conferir a senha (nem a certa entra durante o bloqueio).
  if (data.bloqueado_ate && new Date(data.bloqueado_ate).getTime() > Date.now()) {
    return { ok: false as const, status: 429, error: msgBloqueio(data.bloqueado_ate) };
  }
  if (!bcrypt.compareSync(senha, data.senha_hash)) {
    const tentativas = (Number(data.tentativas_login) || 0) + 1;
    if (tentativas >= LOGIN_MAX_TENTATIVAS) {
      const bloqueadoAte = new Date(Date.now() + LOGIN_BLOQUEIO_MIN * 60 * 1000).toISOString();
      const { error } = await sb.from("funcionarios")
        .update({ tentativas_login: 0, bloqueado_ate: bloqueadoAte }).eq("id", data.id);
      if (error) console.error("Não foi possível bloquear o login:", error.message);
      return { ok: false as const, status: 429, error: msgBloqueio(bloqueadoAte) };
    }
    const { error } = await sb.from("funcionarios")
      .update({ tentativas_login: tentativas }).eq("id", data.id);
    if (error) console.error("Não foi possível registrar a tentativa de login:", error.message);
    return generico;
  }
  // Senha certa: zera contador e bloqueio (se havia algum).
  if ((Number(data.tentativas_login) || 0) > 0 || data.bloqueado_ate) {
    const { error } = await sb.from("funcionarios")
      .update({ tentativas_login: 0, bloqueado_ate: null }).eq("id", data.id);
    if (error) console.error("Não foi possível zerar as tentativas de login:", error.message);
  }
  return { ok: true as const, usuario: data };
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
    if (j.success !== true) console.warn("Turnstile recusado:", JSON.stringify({ "error-codes": j["error-codes"] || [], hostname: j.hostname || null }));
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

/* ---------- Recuperação de senha da equipe ----------
   Código de 6 dígitos enviado para o e-mail cadastrado do funcionário.
   No banco fica só o hash SHA-256; validade 15 min, máx. 5 tentativas. */
function sha256Hex(text: string): Promise<string> {
  return crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)).then(
    (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join(""),
  );
}
function randomCode(): string {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return String(100000 + (buf[0] % 900000));
}
function isEmail(s: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
}
function htmlRecuperacao(usuario: string, codigo: string): string {
  return `<div style="font-family:Arial,sans-serif;color:#3d2c2c;max-width:520px;margin:0 auto">` +
    `<h2 style="color:#9d5c6e">Recuperação de senha</h2>` +
    `<p>Recebemos um pedido para redefinir a senha do usuário <b>${escHtml(usuario)}</b> da área da equipe Facial Doctor.</p>` +
    `<p>Seu código de recuperação é:</p>` +
    `<p style="font-size:28px;letter-spacing:.3em"><b>${escHtml(codigo)}</b></p>` +
    `<p>O código vale por <b>15 minutos</b>. Se você não pediu a recuperação, ignore este e-mail — sua senha continua a mesma.</p>` +
    `<p>Equipe Facial Doctor</p></div>`;
}

/* ---------- Lista de espera por horário ocupado ----------
   Ao cancelar um agendamento, avisa por e-mail quem aguarda exatamente
   aquela data, procedimento e HORA (hora_preferida), com profissional
   compatível. Registros antigos sem hora_preferida não são avisados.
   Falha de e-mail nunca desfaz o cancelamento; quem não recebeu o e-mail
   continua "aguardando" para ser avisado num próximo cancelamento. */
async function avisarListaEspera(ag: {
  cliente_id?: string | null; procedimento_id?: string | null;
  profissional_id?: string | null; data: string; hora: string;
  procedimentoNome?: string | null;
}): Promise<void> {
  try {
    if (!ag.procedimento_id) return;
    const { data: fila, error } = await sb
      .from("lista_espera")
      .select("id, cliente_id, profissional_id, hora_preferida, clientes(nome_completo, email)")
      .eq("data_preferida", ag.data)
      .eq("hora_preferida", String(ag.hora).slice(0, 5) + ":00")
      .eq("procedimento_id", ag.procedimento_id)
      .eq("status", "aguardando")
      .order("criado_em", { ascending: true });
    if (error) { console.error("Falha ao buscar lista de espera:", error.message); return; }
    for (const item of fila || []) {
      if (ag.cliente_id && item.cliente_id === ag.cliente_id) continue;
      if (item.profissional_id && ag.profissional_id && item.profissional_id !== ag.profissional_id) continue;
      const cli = ((item as Record<string, unknown>).clientes || {}) as Record<string, string>;
      if (!cli.email) continue;
      const enviado = await enviarEmail(cli.email, "Facial Doctor - abriu um horário para você",
        htmlAviso("Abriu um horário!", "Você estava na nossa lista de espera e um horário acabou de abrir. Agende pelo site o quanto antes, porque ele pode ser ocupado por outra pessoa.",
          cli.nome_completo || "", ag.procedimentoNome || "Procedimento", ag.data, ag.hora,
          "<p>Entre no site, escolha o procedimento e esse horário para confirmar o seu agendamento.</p>"));
      if (enviado) {
        const { error: eUp } = await sb.from("lista_espera")
          .update({ status: "avisado", avisado_em: new Date().toISOString() }).eq("id", item.id);
        if (eUp) console.error("Falha ao marcar lista de espera como avisado:", eUp.message);
      }
    }
  } catch (e) {
    console.error("Falha ao avisar lista de espera:", (e as Error).message);
  }
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const body = await req.json();
    const { action, usuario, senha } = body;

    // Recuperação de senha: não exige senha atual (é justamente para quem esqueceu).
    if (action === "forgot-password") {
      if (!(await verifyTurnstile(body.turnstile_token))) return json({ ok: false, error: TS_ERROR }, 400);
      const alvo = String(usuario || "").trim();
      if (!alvo) return json({ ok: false, error: "Digite o usuário." }, 400);
      // Resposta sempre genérica: não revela se o usuário existe nem se tem e-mail.
      const generico = { ok: true, message: "Se houver um e-mail cadastrado para esse usuário, você receberá um código de recuperação em instantes." };
      const { data: func } = await sb.from("funcionarios").select("id, usuario, email").eq("usuario", alvo).maybeSingle();
      if (!func || !func.email || !isEmail(func.email)) return json(generico);
      const codigo = randomCode();
      // Invalida códigos anteriores ainda não usados deste funcionário.
      await sb.from("codigos_recuperacao").update({ usado: true }).eq("funcionario_id", func.id).eq("usado", false);
      const { error } = await sb.from("codigos_recuperacao").insert({
        funcionario_id: func.id,
        codigo_hash: await sha256Hex(codigo),
        expira_em: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
      });
      if (error) { console.error("Não foi possível gerar código de recuperação:", error.message); return json(generico); }
      await enviarEmail(func.email, "Facial Doctor - código de recuperação de senha", htmlRecuperacao(func.usuario, codigo));
      return json(generico);
    }
    if (action === "reset-password") {
      const alvo = String(usuario || "").trim();
      const codigo = String(body.codigo || "").replace(/\D/g, "");
      const nova = String(body.nova_senha || "");
      const invalido = { ok: false, error: "Código inválido ou expirado. Peça um novo código e tente de novo." };
      if (!alvo || !/^\d{6}$/.test(codigo)) return json(invalido, 400);
      if (nova.length < 6) return json({ ok: false, error: "A nova senha precisa ter ao menos 6 caracteres." }, 400);
      const { data: func } = await sb.from("funcionarios").select("id, usuario").eq("usuario", alvo).maybeSingle();
      if (!func) return json(invalido, 400);
      const { data: row } = await sb.from("codigos_recuperacao")
        .select("id, codigo_hash, expira_em, tentativas")
        .eq("funcionario_id", func.id).eq("usado", false)
        .order("criado_em", { ascending: false }).limit(1).maybeSingle();
      if (!row || row.tentativas >= 5 || new Date(row.expira_em).getTime() < Date.now()) return json(invalido, 400);
      if ((await sha256Hex(codigo)) !== row.codigo_hash) {
        await sb.from("codigos_recuperacao").update({ tentativas: row.tentativas + 1 }).eq("id", row.id);
        return json(invalido, 400);
      }
      await sb.from("codigos_recuperacao").update({ usado: true }).eq("funcionario_id", func.id).eq("usado", false);
      const { error } = await sb.from("funcionarios")
        .update({ senha_hash: bcrypt.hashSync(nova, 10), precisa_trocar_senha: false, tentativas_login: 0, bloqueado_ate: null })
        .eq("id", func.id);
      if (error) return json({ ok: false, error: "Não foi possível salvar a nova senha." }, 500);
      return json({ ok: true });
    }

    if (!usuario || !senha) return json({ ok: false, error: "Digite usuário e senha." }, 400);

    if (action === "login") {
      // CAPTCHA primeiro; depois o limite de tentativas (5 erros = 15 min).
      if (!(await verifyTurnstile(body.turnstile_token))) return json({ ok: false, error: TS_ERROR }, 400);
      const r = await loginComLimite(usuario, senha);
      if (!r.ok) return json({ ok: false, error: r.error }, r.status);
      const u = r.usuario;
      return json({ ok: true, usuario: u.usuario, papel: u.papel, precisa_trocar_senha: u.precisa_trocar_senha });
    }
    if (action === "change-password") {
      const u = await autenticar(usuario, senha);
      if (!u) return json({ ok: false, error: "Senha atual incorreta." }, 401);
      const nova = String(body.nova_senha || "");
      if (nova.length < 4) return json({ ok: false, error: "A nova senha precisa ter ao menos 4 caracteres." }, 400);
      const novoUsuario = String(body.novo_usuario || u.usuario).trim() || u.usuario;
      const hash = bcrypt.hashSync(nova, 10);
      const { error } = await sb.from("funcionarios").update({ usuario: novoUsuario, senha_hash: hash, precisa_trocar_senha: false }).eq("id", u.id);
      if (error) return json({ ok: false, error: "Não foi possível salvar: " + error.message }, 500);
      return json({ ok: true, usuario: novoUsuario });
    }
    // Acoes da equipe: exigem usuario+senha validos de funcionario.
    const staff = await autenticar(usuario, senha);
    if (!staff) return json({ ok: false, error: "Usuário ou senha incorretos." }, 401);
    const isAdmin = staff.papel === "admin";
    const adminOnly = ["list-users", "add-user", "set-email", "verify", "procs-edit", "wipe", "professional-add", "professional-edit", "professional-toggle"];
    if (adminOnly.includes(action) && !isAdmin) {
      return json({ ok: false, error: "Apenas o super usuário ADMIN pode fazer isso." }, 403);
    }

    if (action === "agenda") {
      let q = sb.from("agendamentos")
        .select("*, clientes(nome_completo, telefone), procedimentos(nome), profissionais(nome, especialidade)")
        .eq("data", String(body.data || ""));
      // Filtro opcional: id do profissional, "sem" = sem profissional, vazio = todos.
      const filtroProf = String(body.profissional_id || "");
      if (filtroProf === "sem") q = q.is("profissional_id", null);
      else if (filtroProf) q = q.eq("profissional_id", filtroProf);
      const { data, error } = await q.order("hora");
      if (error) return json({ ok: false, error: "Não foi possível carregar a agenda." }, 500);
      return json({ ok: true, agendamentos: data || [] });
    }
    if (action === "week") {
      const inicio = String(body.inicio || "");
      const fim = new Date(inicio + "T12:00:00");
      fim.setDate(fim.getDate() + 6);
      const fimStr = fim.getFullYear() + "-" + String(fim.getMonth() + 1).padStart(2, "0") + "-" + String(fim.getDate()).padStart(2, "0");
      let qw = sb.from("agendamentos")
        .select("*, clientes(nome_completo), procedimentos(nome), profissionais(nome, especialidade)")
        .gte("data", inicio).lte("data", fimStr);
      const filtroProfW = String(body.profissional_id || "");
      if (filtroProfW === "sem") qw = qw.is("profissional_id", null);
      else if (filtroProfW) qw = qw.eq("profissional_id", filtroProfW);
      const { data, error } = await qw.order("data").order("hora");
      if (error) return json({ ok: false, error: "Não foi possível carregar a agenda." }, 500);
      return json({ ok: true, agendamentos: data || [] });
    }
    if (action === "set-status") {
      const status = String(body.status || "");
      if (!["pendente", "confirmado", "concluído", "cancelado"].includes(status)) {
        return json({ ok: false, error: "Status inválido." }, 400);
      }
      const { data: ag } = await sb.from("agendamentos")
        .select("*, clientes(nome_completo, email), procedimentos(nome)")
        .eq("id", String(body.id || "")).maybeSingle();
      if (!ag) return json({ ok: false, error: "Agendamento não encontrado." }, 404);
      const { error } = await sb.from("agendamentos").update({ status }).eq("id", ag.id);
      if (error) return json({ ok: false, error: "Não foi possível atualizar o agendamento." }, 500);
      if (ag.status !== status) {
        await auditar({
          agendamento_id: ag.id, cliente_id: ag.cliente_id || null,
          ator_tipo: "equipe", ator: staff.usuario, acao: "status-alterado",
          detalhes: {
            procedimento: ag.procedimentos?.nome || null,
            cliente: ag.clientes?.nome_completo || null,
            data: ag.data, hora: String(ag.hora).slice(0, 5),
            de: ag.status, para: status,
          },
        });
      }
      if (status === "cancelado" && ag.status !== status) {
        await avisarListaEspera({
          cliente_id: ag.cliente_id || null, procedimento_id: ag.procedimento_id || null,
          profissional_id: ag.profissional_id || null, data: ag.data, hora: ag.hora,
          procedimentoNome: ag.procedimentos?.nome || null,
        });
      }
      if ((status === "confirmado" || status === "cancelado") && ag.status !== status && ag.clientes?.email) {
        const confirmado = status === "confirmado";
        await enviarEmail(ag.clientes.email,
          confirmado ? "Facial Doctor - agendamento confirmado" : "Facial Doctor - agendamento cancelado",
          htmlAviso(confirmado ? "Agendamento confirmado" : "Agendamento cancelado",
            confirmado
              ? "A clínica confirmou o seu agendamento. Te esperamos no horário abaixo."
              : "A clínica precisou cancelar o seu agendamento abaixo. Pedimos desculpas pelo transtorno.",
            ag.clientes.nome_completo, ag.procedimentos?.nome || "Procedimento", ag.data, ag.hora,
            confirmado
              ? "<p>Chegue <b>10 minutos antes</b> do horário. Se precisar remarcar ou cancelar, faça isso em <b>Meus agendamentos</b> no site, até 24 horas antes.</p>"
              : "<p>Entre em contato com a clínica ou agende um novo horário pelo site.</p>"));
      }
      return json({ ok: true });
    }
    if (action === "search-clients") {
      const q = String(body.q || "").trim().toLowerCase().replace(/[%,()]/g, "");
      if (!q) return json({ ok: true, clientes: [] });
      const { data, error } = await sb.from("clientes").select("*")
        .or(`nome_completo.ilike.%${q}%,cpf.ilike.%${q}%,telefone.ilike.%${q}%,email.ilike.%${q}%`)
        .limit(20);
      if (error) return json({ ok: false, error: "Não foi possível buscar clientes." }, 500);
      return json({ ok: true, clientes: data || [] });
    }
    if (action === "client-detail") {
      const { data: cliente } = await sb.from("clientes").select("*").eq("id", String(body.id || "")).maybeSingle();
      if (!cliente) return json({ ok: false, error: "Cliente não encontrado." }, 404);
      const { data: agendamentos } = await sb.from("agendamentos")
        .select("*, procedimentos(nome), profissionais(nome, especialidade)")
        .eq("cliente_id", cliente.id).order("data", { ascending: false });
      return json({ ok: true, cliente, agendamentos: agendamentos || [] });
    }
    if (action === "blocks-list") {
      const { data, error } = await sb.from("bloqueios").select("*").order("data", { ascending: false }).limit(20);
      if (error) return json({ ok: false, error: "Não foi possível carregar os bloqueios." }, 500);
      return json({ ok: true, bloqueios: data || [] });
    }
    if (action === "block-add") {
      const bloqueio = {
        data: String(body.data || ""),
        hora_inicio: String(body.hora_inicio || ""),
        hora_fim: String(body.hora_fim || ""),
        motivo: body.motivo ? String(body.motivo).slice(0, 200) : null,
      };
      const { data: novo, error } = await sb.from("bloqueios").insert(bloqueio).select("id").single();
      if (error) return json({ ok: false, error: "Não foi possível adicionar o bloqueio." }, 500);
      await auditar({
        ator_tipo: "equipe", ator: staff.usuario, acao: "bloqueio-adicionado",
        detalhes: {
          bloqueio_id: novo?.id || null, data: bloqueio.data,
          hora_inicio: bloqueio.hora_inicio.slice(0, 5), hora_fim: bloqueio.hora_fim.slice(0, 5),
          motivo: bloqueio.motivo,
        },
      });
      return json({ ok: true });
    }
    if (action === "audit-list") {
      // Qualquer funcionário autenticado vê o histórico (quem mexeu no quê).
      const limiteBruto = Number(body.limite);
      const limite = Number.isFinite(limiteBruto) ? Math.min(200, Math.max(1, Math.floor(limiteBruto))) : 50;
      let q = sb.from("auditoria")
        .select("id, agendamento_id, cliente_id, ator_tipo, ator, acao, detalhes, criado_em")
        .order("criado_em", { ascending: false })
        .limit(limite);
      const agendamentoId = String(body.agendamento_id || "");
      if (agendamentoId) {
        if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(agendamentoId)) {
          return json({ ok: false, error: "Agendamento inválido." }, 400);
        }
        q = q.eq("agendamento_id", agendamentoId);
      }
      const { data, error } = await q;
      if (error) return json({ ok: false, error: "Não foi possível carregar a auditoria." }, 500);
      return json({ ok: true, registros: data || [] });
    }
    if (action === "procs-edit") {
      const field = String(body.field || "");
      if (!["preco", "ativo", "duracao_min"].includes(field)) return json({ ok: false, error: "Campo inválido." }, 400);
      const patch: Record<string, unknown> = {};
      if (field === "preco") {
        if (!(Number(body.value) > 0)) return json({ ok: false, error: "Preço inválido." }, 400);
        patch[field] = Number(body.value);
      } else if (field === "duracao_min") {
        // Duração do procedimento: entre 90 e 180 minutos.
        const dur = Math.round(Number(body.value));
        if (!Number.isFinite(dur) || dur < 90 || dur > 180) {
          return json({ ok: false, error: "A duração precisa ficar entre 90 e 180 minutos." }, 400);
        }
        patch[field] = dur;
      } else {
        patch[field] = !!body.value;
      }
      const { error } = await sb.from("procedimentos").update(patch).eq("id", String(body.id || ""));
      if (error) return json({ ok: false, error: "Não foi possível editar o procedimento." }, 500);
      return json({ ok: true });
    }
    if (action === "wipe") {
      // Zerar base no servidor: a senha do ADMIN ja foi conferida acima.
      // Contagens antes, para o registro de auditoria dizer o que foi apagado.
      const { count: qtdAg } = await sb.from("agendamentos").select("id", { count: "exact", head: true });
      const { count: qtdCli } = await sb.from("clientes").select("id", { count: "exact", head: true });
      const e1 = await sb.from("agendamentos").delete().neq("id", "00000000-0000-0000-0000-000000000000");
      if (e1.error) return json({ ok: false, error: "Não foi possível zerar: " + e1.error.message }, 500);
      await sb.from("sessoes_cliente").delete().neq("id", "00000000-0000-0000-0000-000000000000");
      await sb.from("lista_espera").delete().neq("id", "00000000-0000-0000-0000-000000000000");
      const e2 = await sb.from("clientes").delete().neq("id", "00000000-0000-0000-0000-000000000000");
      if (e2.error) return json({ ok: false, error: "Não foi possível zerar: " + e2.error.message }, 500);
      // A auditoria NÃO é zerada: é o registro de quem zerou a base.
      await auditar({
        ator_tipo: "equipe", ator: staff.usuario, acao: "base-zerada",
        detalhes: { agendamentos_apagados: qtdAg ?? null, clientes_apagados: qtdCli ?? null },
      });
      return json({ ok: true });
    }
    if (action === "report") {
      // Relatório do período (qualquer funcionário autenticado).
      // Receita estimada = soma do preço ATUAL do procedimento apenas dos
      // agendamentos "confirmado" e "concluído" (pendente/cancelado fora).
      // Não há preço histórico gravado no agendamento, por isso "estimada".
      const inicio = String(body.inicio || ""), fim = String(body.fim || "");
      const dataOk = (d: string) => /^\d{4}-\d{2}-\d{2}$/.test(d) && !isNaN(new Date(d + "T12:00:00Z").getTime()) &&
        new Date(d + "T12:00:00Z").toISOString().slice(0, 10) === d;
      if (!dataOk(inicio) || !dataOk(fim)) return json({ ok: false, error: "Informe data de início e fim válidas." }, 400);
      const dias = Math.round((new Date(fim + "T12:00:00Z").getTime() - new Date(inicio + "T12:00:00Z").getTime()) / 86400000);
      if (dias < 0) return json({ ok: false, error: "A data de início precisa ser antes da data de fim." }, 400);
      if (dias + 1 > 366) return json({ ok: false, error: "Período máximo do relatório: 366 dias." }, 400);
      const statusFiltro = String(body.status || "");
      if (statusFiltro && !["pendente", "confirmado", "concluído", "cancelado"].includes(statusFiltro)) {
        return json({ ok: false, error: "Status inválido." }, 400);
      }
      const filtroProf = String(body.profissional_id || "");
      // Pagina de 1000 em 1000 para não truncar períodos grandes.
      const rows: Record<string, unknown>[] = [];
      for (let de = 0; ; de += 1000) {
        let q = sb.from("agendamentos")
          .select("id, data, hora, status, profissional_id, clientes(nome_completo, telefone, email), procedimentos(nome, preco), profissionais(nome, especialidade)")
          .gte("data", inicio).lte("data", fim);
        if (statusFiltro) q = q.eq("status", statusFiltro);
        if (filtroProf === "sem") q = q.is("profissional_id", null);
        else if (filtroProf) q = q.eq("profissional_id", filtroProf);
        const { data, error } = await q.order("data").order("hora").range(de, de + 999);
        if (error) return json({ ok: false, error: "Não foi possível gerar o relatório." }, 500);
        rows.push(...((data || []) as Record<string, unknown>[]));
        if (!data || data.length < 1000) break;
      }
      const agendamentos = rows.map((a) => {
        const c = (a.clientes || {}) as Record<string, unknown>;
        const pr = (a.procedimentos || {}) as Record<string, unknown>;
        const pf = (a.profissionais || {}) as Record<string, unknown>;
        return {
          id: a.id, data: a.data, hora: String(a.hora || "").slice(0, 5), status: a.status,
          cliente_nome: c.nome_completo || "", cliente_telefone: c.telefone || "", cliente_email: c.email || "",
          procedimento: pr.nome || "", preco: Number(pr.preco) || 0,
          profissional_id: a.profissional_id || null,
          profissional: pf.nome || "Sem preferência",
        };
      });
      const contaReceita = (st: unknown) => st === "confirmado" || st === "concluído";
      const porStatus: Record<string, number> = { pendente: 0, confirmado: 0, "concluído": 0, cancelado: 0 };
      const mapProc = new Map<string, { nome: string; total: number; receita_estimada: number }>();
      const mapProf = new Map<string, { profissional_id: string | null; nome: string; total: number; receita_estimada: number }>();
      let receita = 0;
      for (const a of agendamentos) {
        if (String(a.status) in porStatus) porStatus[String(a.status)]++;
        const rec = contaReceita(a.status) ? a.preco : 0;
        receita += rec;
        const kp = a.procedimento || "(sem procedimento)";
        const ep = mapProc.get(kp) || { nome: kp, total: 0, receita_estimada: 0 };
        ep.total++; ep.receita_estimada += rec; mapProc.set(kp, ep);
        const kf = String(a.profissional_id || "sem");
        const ef = mapProf.get(kf) || { profissional_id: a.profissional_id as string | null, nome: a.profissional, total: 0, receita_estimada: 0 };
        ef.total++; ef.receita_estimada += rec; mapProf.set(kf, ef);
      }
      const ordena = <T extends { total: number; receita_estimada: number }>(arr: T[]) =>
        arr.sort((x, y) => y.receita_estimada - x.receita_estimada || y.total - x.total);
      return json({
        ok: true, inicio, fim, agendamentos,
        resumo: {
          total: agendamentos.length,
          por_status: porStatus,
          por_procedimento: ordena([...mapProc.values()]),
          por_profissional: ordena([...mapProf.values()]),
          receita_estimada: Math.round(receita * 100) / 100,
          receita_definicao: "Soma do preço atual do procedimento apenas dos agendamentos confirmado e concluído (pendente e cancelado não entram).",
        },
      });
    }
    if (action === "professionals-list") {
      // Qualquer funcionário lista (filtro da agenda); gerenciar é só admin.
      const { data, error } = await sb.from("profissionais")
        .select("id, nome, especialidade, ativo, criado_em").order("nome");
      if (error) return json({ ok: false, error: "Não foi possível carregar os profissionais." }, 500);
      return json({ ok: true, profissionais: data || [] });
    }
    if (action === "professional-add") {
      const nome = String(body.nome || "").trim();
      const especialidade = String(body.especialidade || "").trim();
      if (!nome) return json({ ok: false, error: "Digite o nome do profissional." }, 400);
      const { data, error } = await sb.from("profissionais")
        .insert({ nome, especialidade: especialidade || null, ativo: true })
        .select("id, nome, especialidade, ativo").single();
      if (error || !data) return json({ ok: false, error: "Não foi possível adicionar o profissional." }, 500);
      return json({ ok: true, profissional: data });
    }
    if (action === "professional-edit") {
      const nome = String(body.nome || "").trim();
      const especialidade = String(body.especialidade || "").trim();
      if (!nome) return json({ ok: false, error: "Digite o nome do profissional." }, 400);
      const { data, error } = await sb.from("profissionais")
        .update({ nome, especialidade: especialidade || null })
        .eq("id", String(body.id || ""))
        .select("id, nome, especialidade, ativo");
      if (error) return json({ ok: false, error: "Não foi possível salvar o profissional." }, 500);
      if (!data || !data.length) return json({ ok: false, error: "Profissional não encontrado." }, 404);
      return json({ ok: true, profissional: data[0] });
    }
    if (action === "professional-toggle") {
      const { data, error } = await sb.from("profissionais")
        .update({ ativo: !!body.ativo })
        .eq("id", String(body.id || ""))
        .select("id, nome, especialidade, ativo");
      if (error) return json({ ok: false, error: "Não foi possível atualizar o profissional." }, 500);
      if (!data || !data.length) return json({ ok: false, error: "Profissional não encontrado." }, 404);
      return json({ ok: true, profissional: data[0] });
    }
    if (action === "waitlist-list") {
      // Qualquer funcionário vê a lista de espera; filtro opcional por status.
      const statusFiltro = String(body.status || "");
      if (statusFiltro && !["aguardando", "avisado", "atendido", "cancelado"].includes(statusFiltro)) {
        return json({ ok: false, error: "Status inválido." }, 400);
      }
      let q = sb.from("lista_espera")
        .select("id, data_preferida, hora_preferida, periodo, status, criado_em, avisado_em, clientes(nome_completo, telefone, email), procedimentos(nome), profissionais(nome, especialidade)")
        .order("data_preferida", { ascending: true })
        .order("hora_preferida", { ascending: true, nullsFirst: false })
        .order("criado_em", { ascending: true })
        .limit(200);
      if (statusFiltro) q = q.eq("status", statusFiltro);
      const { data, error } = await q;
      if (error) return json({ ok: false, error: "Não foi possível carregar a lista de espera." }, 500);
      const lista = (data || []).map((x) => {
        const r = x as Record<string, any>;
        return {
          id: r.id, data_preferida: r.data_preferida,
          hora_preferida: r.hora_preferida ? String(r.hora_preferida).slice(0, 5) : null,
          hora: r.hora_preferida ? String(r.hora_preferida).slice(0, 5) : null,
          periodo: r.periodo, status: r.status,
          criado_em: r.criado_em, avisado_em: r.avisado_em,
          cliente_nome: r.clientes?.nome_completo || "", cliente_telefone: r.clientes?.telefone || "",
          cliente_email: r.clientes?.email || "",
          procedimento: r.procedimentos?.nome || "",
          profissional: r.profissionais?.nome || "Sem preferência",
        };
      });
      return json({ ok: true, lista_espera: lista });
    }
    if (action === "waitlist-set-status") {
      const status = String(body.status || "");
      if (!["aguardando", "avisado", "atendido", "cancelado"].includes(status)) {
        return json({ ok: false, error: "Status inválido." }, 400);
      }
      const patch: Record<string, unknown> = { status };
      if (status === "avisado") patch.avisado_em = new Date().toISOString();
      const { data, error } = await sb.from("lista_espera")
        .update(patch).eq("id", String(body.id || "")).select("id, status");
      if (error) return json({ ok: false, error: "Não foi possível atualizar a lista de espera." }, 500);
      if (!data || !data.length) return json({ ok: false, error: "Item da lista de espera não encontrado." }, 404);
      await auditar({
        ator_tipo: "equipe", ator: staff.usuario, acao: "lista-espera-status",
        detalhes: { lista_espera_id: data[0].id, para: status },
      });
      return json({ ok: true });
    }
    if (action === "list-users") {
      const { data } = await sb.from("funcionarios").select("usuario,papel,precisa_trocar_senha,email").order("usuario");
      return json({ ok: true, users: data || [] });
    }
    if (action === "add-user") {
      const novo = String(body.novo_usuario || "").trim();
      const papel = body.papel === "admin" ? "admin" : "funcionario";
      const senhaInicial = String(body.senha_inicial || "1234");
      const email = String(body.email || "").trim().toLowerCase();
      if (!novo) return json({ ok: false, error: "Digite o usuário." }, 400);
      if (email && !isEmail(email)) return json({ ok: false, error: "E-mail inválido." }, 400);
      const hash = bcrypt.hashSync(senhaInicial, 10);
      const { error } = await sb.from("funcionarios").insert({ usuario: novo, senha_hash: hash, papel, precisa_trocar_senha: true, email: email || null });
      if (error) return json({ ok: false, error: "Não foi possível criar: " + error.message }, 500);
      return json({ ok: true });
    }
    if (action === "set-email") {
      // Só admin (conferido acima): cadastra/edita o e-mail de recuperação.
      const alvo = String(body.usuario_alvo || "").trim();
      const email = String(body.email || "").trim().toLowerCase();
      if (!alvo) return json({ ok: false, error: "Usuário não informado." }, 400);
      if (email && !isEmail(email)) return json({ ok: false, error: "E-mail inválido." }, 400);
      const { data, error } = await sb.from("funcionarios")
        .update({ email: email || null }).eq("usuario", alvo).select("usuario,email");
      if (error) return json({ ok: false, error: "Não foi possível salvar o e-mail." }, 500);
      if (!data || !data.length) return json({ ok: false, error: "Usuário não encontrado." }, 404);
      return json({ ok: true, usuario: data[0].usuario, email: data[0].email });
    }
    if (action === "verify") return json({ ok: true }); // confirma senha do admin (ex.: zerar base)
    return json({ ok: false, error: "Ação desconhecida." }, 400);
  } catch (e) {
    return json({ ok: false, error: "Erro no servidor: " + (e as Error).message }, 500);
  }
});

// Facial Doctor — Edge Function "lembretes"
// Chamada 1x por dia por um agendamento (cron) externo: envia e-mail de
// lembrete para quem tem agendamento amanhã (America/Sao_Paulo).
// Protegida pelo segredo compartilhado no header x-lembrete-secret,
// comparado com LEMBRETE_SECRET. Sem segredo configurado, recusa tudo.
// Marca lembrete_enviado_em para não enviar duas vezes (ver lembretes.sql).
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-lembrete-secret",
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

// Amanhã no fuso da clínica, como YYYY-MM-DD.
function amanhaSaoPaulo(): string {
  const partes = new Intl.DateTimeFormat("en-CA", {
    timeZone: "America/Sao_Paulo", year: "numeric", month: "2-digit", day: "2-digit",
  }).formatToParts(new Date());
  const get = (t: string) => Number(partes.find((p) => p.type === t)?.value);
  const d = new Date(Date.UTC(get("year"), get("month") - 1, get("day") + 1));
  return d.toISOString().slice(0, 10);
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

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ ok: false, error: "Método não permitido." }, 405);
  const segredo = Deno.env.get("LEMBRETE_SECRET");
  if (!segredo) {
    console.error("LEMBRETE_SECRET não configurado; lembretes recusados.");
    return json({ ok: false, error: "Lembretes não configurados." }, 503);
  }
  if (req.headers.get("x-lembrete-secret") !== segredo) {
    return json({ ok: false, error: "Não autorizado." }, 401);
  }
  try {
    const amanha = amanhaSaoPaulo();
    const { data: ags, error } = await sb
      .from("agendamentos")
      .select("id, data, hora, status, clientes(nome_completo, email), procedimentos(nome)")
      .eq("data", amanha)
      .in("status", ["pendente", "confirmado"])
      .is("lembrete_enviado_em", null)
      .order("hora");
    if (error) {
      console.error("Falha ao buscar agendamentos de amanhã:", error.message);
      return json({ ok: false, error: "Não foi possível buscar os agendamentos." }, 500);
    }
    let enviados = 0, falhas = 0;
    for (const ag of ags || []) {
      const email = ag.clientes?.email;
      if (!email) { falhas++; continue; }
      const ok = await enviarEmail(email, "Facial Doctor - lembrete do seu agendamento amanhã",
        htmlAviso("Lembrete do seu agendamento", "Passando para lembrar do seu agendamento <b>amanhã</b>:",
          ag.clientes.nome_completo, ag.procedimentos?.nome || "Procedimento", ag.data, ag.hora,
          "<p>Chegue <b>10 minutos antes</b> do horário. Se precisar remarcar ou cancelar, faça isso em <b>Meus agendamentos</b> no site.</p>"));
      if (!ok) { falhas++; continue; }
      const { error: e2 } = await sb
        .from("agendamentos")
        .update({ lembrete_enviado_em: new Date().toISOString() })
        .eq("id", ag.id);
      if (e2) console.error("Lembrete enviado, mas não marcou lembrete_enviado_em:", ag.id, e2.message);
      enviados++;
    }
    return json({ ok: true, data: amanha, total: (ags || []).length, enviados, falhas });
  } catch (e) {
    return json({ ok: false, error: "Erro no servidor: " + (e as Error).message }, 500);
  }
});

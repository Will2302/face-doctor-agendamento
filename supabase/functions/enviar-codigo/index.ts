// Facial Doctor — Edge Function "enviar-codigo"
// Gera, envia por e-mail (Resend) e verifica o código de 6 dígitos.
// O código NUNCA é devolvido ao navegador: só o hash SHA-256 é guardado.
// Regras: 6 dígitos, válido por 10 minutos, no máximo 3 tentativas.
//
// Segredos necessários (Supabase Dashboard → Edge Functions → Secrets,
// colados pelo usuário, nunca no chat nem no código):
//   RESEND_API_KEY       chave da Resend (Sending access)
//   SUPABASE_URL         (já existe como segredo embutido nas Edge Functions)
//   SUPABASE_SERVICE_ROLE_KEY (já existe como segredo embutido)
//
// IMPORTANTE — limite do plano gratuito da Resend: sem um domínio verificado
// na Resend, ela só envia e-mails para o e-mail do dono da conta
// (williamr.santos@outlook.com). Para enviar o código para o e-mail de
// qualquer cliente, verifique um domínio na Resend (Settings → Domains) e
// troque o "from" abaixo para um remetente desse domínio.

import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const RESEND_URL = "https://api.resend.com/emails";
const FROM = "Facial Doctor <agendamento@facedoctoribirapuera.com.br>";
const SUBJECT = "Facial Doctor - seu codigo de validacao";
const CODE_TTL_MINUTES = 10;
const MAX_TRIES = 3;

function json(body: Record<string, unknown>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function sha256Hex(text: string): Promise<string> {
  return crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)).then(
    (buf) =>
      [...new Uint8Array(buf)]
        .map((b) => b.toString(16).padStart(2, "0"))
        .join(""),
  );
}

function randomCode(): string {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return String(100000 + (buf[0] % 900000));
}

function randomToken(): string {
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  return [...buf].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function isEmail(s: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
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
const TS_ERROR = "Verificação de segurança não concluída. Aguarde um instante e tente de novo.";

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }
  if (req.method !== "POST") {
    return json({ ok: false, error: "Método não permitido." }, 405);
  }

  const resendKey = Deno.env.get("RESEND_API_KEY");
  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!resendKey || !supabaseUrl || !serviceKey) {
    return json(
      { ok: false, error: "Servidor de códigos não configurado." },
      500,
    );
  }

  let body: { action?: string; identificador?: string; codigo?: string };
  try {
    body = await req.json();
  } catch {
    return json({ ok: false, error: "Corpo inválido." }, 400);
  }
  const action = body.action;
  const identificador = String(body.identificador || "").trim().toLowerCase();
  if (!identificador) {
    return json({ ok: false, error: "Informe o e-mail." }, 400);
  }

  const sb = createClient(supabaseUrl, serviceKey, {
    auth: { persistSession: false },
  });

  // ---------- ENVIAR CÓDIGO ----------
  if (action === "send-code") {
    if (!(await verifyTurnstile(body.turnstile_token))) return json({ ok: false, error: TS_ERROR }, 400);
    // O identificador pode ser um CPF: nesse caso buscamos o e-mail do cliente.
    let email = identificador;
    if (!isEmail(identificador)) {
      const digits = identificador.replace(/\D/g, "");
      if (digits.length !== 11) {
        return json(
          { ok: false, error: "Informe um e-mail válido ou o CPF cadastrado." },
          400,
        );
      }
      const { data: cliente } = await sb
        .from("clientes")
        .select("email")
        .eq("cpf", digits)
        .maybeSingle();
      if (!cliente?.email) {
        return json(
          {
            ok: false,
            error:
              "Cliente não cadastrado. Realize um agendamento agora para realizar seu procedimento e concluir seu cadastro.",
          },
          404,
        );
      }
      email = String(cliente.email).toLowerCase();
    } else {
      // E-mail: só envia código para cliente já cadastrado.
      const { data: cliente } = await sb
        .from("clientes")
        .select("id")
        .eq("email", email)
        .maybeSingle();
      if (!cliente) {
        return json(
          {
            ok: false,
            error:
              "Cliente não cadastrado. Realize um agendamento agora para realizar seu procedimento e concluir seu cadastro.",
          },
          404,
        );
      }
    }

    const codigo = randomCode();
    const codigoHash = await sha256Hex(codigo);
    const expira = new Date(Date.now() + CODE_TTL_MINUTES * 60 * 1000);

    // Invalida códigos anteriores ainda não usados deste identificador.
    await sb
      .from("codigos_validacao")
      .update({ usado: true })
      .eq("identificador", email)
      .eq("usado", false);

    const { error: insertError } = await sb.from("codigos_validacao").insert({
      identificador: email,
      codigo_hash: codigoHash,
      expira_em: expira.toISOString(),
      tentativas: 0,
      usado: false,
    });
    if (insertError) {
      return json(
        { ok: false, error: "Não foi possível gerar o código." },
        500,
      );
    }

    const res = await fetch(RESEND_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${resendKey}`,
      },
      body: JSON.stringify({
        from: FROM,
        to: [email],
        subject: SUBJECT,
        html:
          `<p>Olá! Seu código de validação da <b>Facial Doctor</b> é:</p>` +
          `<p style="font-size:28px;letter-spacing:.3em"><b>${codigo}</b></p>` +
          `<p>Ele é válido por 10 minutos e pode ser tentado no máximo 3 vezes.</p>` +
          `<p>Se você não pediu este código, ignore este e-mail.</p>`,
      }),
    });
    if (!res.ok) {
      // O e-mail não saiu: remove o código para não deixar lixo válido.
      await sb
        .from("codigos_validacao")
        .delete()
        .eq("identificador", email)
        .eq("codigo_hash", codigoHash);
      const detail = await res.text().catch(() => "");
      console.error("Resend falhou:", res.status, detail);
      return json(
        {
          ok: false,
          error:
            "Não foi possível enviar o e-mail. Confira o e-mail digitado e tente de novo.",
        },
        502,
      );
    }

    // Nunca devolve o código na resposta.
    return json({ ok: true });
  }

  // ---------- VERIFICAR CÓDIGO ----------
  if (action === "verify-code") {
    const codigo = String(body.codigo || "").replace(/\D/g, "");
    if (!/^\d{6}$/.test(codigo)) {
      return json({ ok: false, valid: false, error: "Código inválido." }, 400);
    }
    // O identificador pode ser e-mail ou CPF; o código fica guardado pelo e-mail.
    let email = identificador;
    if (!isEmail(identificador)) {
      const digits = identificador.replace(/\D/g, "");
      if (digits.length !== 11) {
        return json({ ok: false, valid: false, error: "Informe um e-mail válido ou o CPF cadastrado." }, 400);
      }
      const { data: clienteCpf } = await sb
        .from("clientes")
        .select("email")
        .eq("cpf", digits)
        .maybeSingle();
      if (!clienteCpf?.email) {
        return json({ ok: false, valid: false, error: "Cliente não cadastrado. Realize um agendamento agora para realizar seu procedimento e concluir seu cadastro." }, 404);
      }
      email = String(clienteCpf.email).toLowerCase();
    }
    const { data: row } = await sb
      .from("codigos_validacao")
      .select("id, codigo_hash, expira_em, tentativas, usado")
      .eq("identificador", email)
      .eq("usado", false)
      .order("criado_em", { ascending: false })
      .limit(1)
      .maybeSingle();

    if (!row) {
      return json({
        ok: true,
        valid: false,
        error: "Código não encontrado. Peça um novo código.",
      });
    }
    if (new Date(row.expira_em).getTime() < Date.now()) {
      await sb
        .from("codigos_validacao")
        .update({ usado: true })
        .eq("id", row.id);
      return json({
        ok: true,
        valid: false,
        error: "O código expirou. Peça um novo código.",
      });
    }
    if ((row.tentativas as number) >= MAX_TRIES) {
      await sb
        .from("codigos_validacao")
        .update({ usado: true })
        .eq("id", row.id);
      return json({
        ok: true,
        valid: false,
        error: "Muitas tentativas. Peça um novo código.",
      });
    }

    const hash = await sha256Hex(codigo);
    if (hash !== row.codigo_hash) {
      const tentativas = (row.tentativas as number) + 1;
      await sb
        .from("codigos_validacao")
        .update({
          tentativas,
          usado: tentativas >= MAX_TRIES,
        })
        .eq("id", row.id);
      return json({
        ok: true,
        valid: false,
        tentativas_restantes: Math.max(0, MAX_TRIES - tentativas),
        error:
          tentativas >= MAX_TRIES
            ? "Muitas tentativas. Peça um novo código."
            : `Código incorreto. Tentativa ${tentativas} de ${MAX_TRIES}.`,
      });
    }

    await sb
      .from("codigos_validacao")
      .update({ usado: true })
      .eq("id", row.id);

    // Código válido: cria a sessão do cliente (token só em memória no
    // navegador; no banco fica apenas o SHA-256, validade de 2 horas).
    const { data: cliente } = await sb
      .from("clientes")
      .select("id, nome_completo, cpf, data_nascimento, telefone, email")
      .eq("email", email)
      .maybeSingle();
    if (!cliente) {
      return json({
        ok: false,
        valid: false,
        error: "Cliente não cadastrado. Realize um agendamento agora para realizar seu procedimento e concluir seu cadastro.",
      }, 404);
    }
    const token = randomToken();
    const { error: sessaoError } = await sb.from("sessoes_cliente").insert({
      cliente_id: cliente.id,
      token_hash: await sha256Hex(token),
      expira_em: new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString(),
    });
    if (sessaoError) {
      return json({ ok: false, valid: false, error: "Não foi possível iniciar a sessão. Peça um novo código." }, 500);
    }
    return json({ ok: true, valid: true, token, cliente });
  }

  return json({ ok: false, error: "Ação desconhecida." }, 400);
});

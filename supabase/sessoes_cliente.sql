-- Facial Doctor — sessões de cliente + grants do servidor
-- Rodar no SQL Editor do Supabase ANTES de publicar o site novo.
-- A sessão é criada pela Edge Function enviar-codigo após validar o código
-- de 6 dígitos: o navegador guarda o token só em memória e o banco guarda
-- apenas o SHA-256 do token (validade de 2 horas).

create table if not exists public.sessoes_cliente (
  id uuid primary key default gen_random_uuid(),
  cliente_id uuid not null references public.clientes(id) on delete cascade,
  token_hash text not null unique,
  expira_em timestamptz not null,
  criado_em timestamptz not null default now()
);

create index if not exists sessoes_cliente_token_hash_idx
  on public.sessoes_cliente (token_hash);
create index if not exists sessoes_cliente_cliente_idx
  on public.sessoes_cliente (cliente_id);

alter table public.sessoes_cliente enable row level security;
-- Nenhuma policy: só a service_role (Edge Functions) acessa.

grant select, insert, update, delete on public.sessoes_cliente to service_role;

-- Grants completos para as Edge Functions (service_role) nas tabelas do site.
grant select, insert, update, delete on public.clientes to service_role;
grant select, insert, update, delete on public.agendamentos to service_role;
grant select, insert, update, delete on public.bloqueios to service_role;
grant select, insert, update, delete on public.procedimentos to service_role;

-- =====================================================================
-- REVOKES FINAIS — rodar SOMENTE depois que o site novo estiver no ar
-- e testado (antes disso o site antigo quebra). Descomente e execute:
-- =====================================================================
-- revoke select, insert, update, delete on public.clientes, public.agendamentos from anon, authenticated;
-- revoke insert, update, delete on public.bloqueios, public.procedimentos from anon, authenticated;
-- (procedimentos e bloqueios mantêm SELECT público: sem dados pessoais.
--  A tabela funcionarios já foi revogada anteriormente.)

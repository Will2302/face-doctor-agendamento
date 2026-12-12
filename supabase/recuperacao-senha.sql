-- Facial Doctor — recuperação de senha da equipe por e-mail
-- Rodar no SQL Editor do Supabase ANTES de publicar a função painel nova
-- (forgot-password/reset-password leem funcionarios.email e codigos_recuperacao;
--  list-users/add-user/set-email também usam a coluna email).
--
-- Depois de rodar, o ADMIN cadastra o e-mail de cada funcionário no painel
-- (Usuários → campo E-mail → Salvar). Sem e-mail cadastrado, a recuperação
-- não envia código (a resposta do site continua genérica, sem revelar isso).

-- E-mail de recuperação de cada funcionário (opcional).
alter table public.funcionarios
  add column if not exists email text;

-- Códigos de recuperação: só o hash SHA-256 é guardado, nunca o código.
-- Validade de 15 minutos e no máximo 5 tentativas são conferidos na função.
create table if not exists public.codigos_recuperacao (
  id uuid primary key default gen_random_uuid(),
  funcionario_id uuid not null references public.funcionarios(id) on delete cascade,
  codigo_hash text not null,
  expira_em timestamptz not null,
  tentativas int not null default 0,
  usado boolean not null default false,
  criado_em timestamptz not null default now()
);

create index if not exists codigos_recuperacao_funcionario_idx
  on public.codigos_recuperacao (funcionario_id, criado_em desc);

-- Sem acesso direto do navegador: RLS ligado, nenhuma policy,
-- e só a service_role (Edge Function painel) lê/escreve.
alter table public.codigos_recuperacao enable row level security;
revoke all on public.codigos_recuperacao from anon, authenticated;
grant select, insert, update, delete on public.codigos_recuperacao to service_role;

-- A service_role já tem acesso a funcionarios (login/painel); garantir a
-- coluna nova dentro das permissões existentes da tabela.
grant select, insert, update, delete on public.funcionarios to service_role;

-- Facial Doctor — limite de tentativas de login da equipe
-- Rodar no SQL Editor do Supabase ANTES de publicar a função painel nova
-- (a ação login lê/grava tentativas_login e bloqueado_ate em funcionarios).
--
-- Regra conferida na função painel: 5 senhas erradas seguidas bloqueiam
-- o login por 15 minutos; senha certa zera o contador e o bloqueio.

alter table public.funcionarios
  add column if not exists tentativas_login int not null default 0;

alter table public.funcionarios
  add column if not exists bloqueado_ate timestamptz;

-- A service_role já tem acesso a funcionarios (login/painel); garantir as
-- colunas novas dentro das permissões existentes da tabela.
-- O navegador (anon/authenticated) continua sem acesso direto à tabela.
grant select, insert, update, delete on public.funcionarios to service_role;

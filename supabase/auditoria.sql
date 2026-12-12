-- Facial Doctor — registro de auditoria (quem mexeu em cada agendamento)
-- Rodar no SQL Editor do Supabase ANTES de publicar as funções cliente/painel
-- novas (elas gravam em auditoria; sem a tabela, a ação principal continua
-- funcionando e a falha de auditoria fica só no log da função).
--
-- Sem FK para agendamentos/clientes de propósito: o registro precisa
-- sobreviver à exclusão da conta pela cliente (LGPD) e ao "zerar base".
-- Por isso agendamento_id/cliente_id são só uuids de referência histórica.

create table if not exists public.auditoria (
  id uuid primary key default gen_random_uuid(),
  agendamento_id uuid,
  cliente_id uuid,
  ator_tipo text not null check (ator_tipo in ('cliente', 'equipe', 'sistema')),
  ator text,
  acao text not null,
  detalhes jsonb,
  criado_em timestamptz not null default now()
);

create index if not exists auditoria_agendamento_idx
  on public.auditoria (agendamento_id, criado_em desc);
create index if not exists auditoria_criado_idx
  on public.auditoria (criado_em desc);

-- Sem acesso direto do navegador: RLS ligado, nenhuma policy,
-- e só a service_role (Edge Functions cliente/painel) lê/escreve.
alter table public.auditoria enable row level security;
revoke all on public.auditoria from anon, authenticated;
grant select, insert, update, delete on public.auditoria to service_role;

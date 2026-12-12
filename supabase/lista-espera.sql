-- Facial Doctor — lista de espera (item 12)
-- Rodar no SQL Editor do Supabase ANTES de publicar as funções cliente/painel
-- e o site novos (eles leem/escrevem em lista_espera).
--
-- Como funciona: a cliente entra na lista para um procedimento numa data
-- preferida (com profissional e período opcionais). Quando um agendamento
-- daquela data/procedimento é cancelado, quem está aguardando em período e
-- profissional compatíveis recebe e-mail avisando que abriu horário e o
-- registro passa para "avisado". A cliente então agenda pelo site normalmente
-- (a lista não reserva o horário automaticamente).

create table if not exists public.lista_espera (
  id uuid primary key default gen_random_uuid(),
  cliente_id uuid not null references public.clientes(id) on delete cascade,
  procedimento_id uuid not null references public.procedimentos(id) on delete cascade,
  profissional_id uuid references public.profissionais(id) on delete set null,
  data_preferida date not null,
  periodo text not null default 'qualquer'
    check (periodo in ('manha', 'tarde', 'noite', 'qualquer')),
  status text not null default 'aguardando'
    check (status in ('aguardando', 'avisado', 'atendido', 'cancelado')),
  criado_em timestamptz not null default now(),
  avisado_em timestamptz
);

create index if not exists lista_espera_data_proc_status_idx
  on public.lista_espera (data_preferida, procedimento_id, status, criado_em);
create index if not exists lista_espera_cliente_idx
  on public.lista_espera (cliente_id, criado_em desc);

-- Sem acesso direto do navegador: RLS ligado, nenhuma policy,
-- e só a service_role (Edge Functions cliente/painel) lê/escreve.
alter table public.lista_espera enable row level security;
revoke all on public.lista_espera from anon, authenticated;
grant select, insert, update, delete on public.lista_espera to service_role;

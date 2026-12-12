-- Facial Doctor — agenda por profissional
-- Rodar no SQL Editor do Supabase ANTES de publicar as funções cliente/painel
-- e o site novos (eles leem profissionais e agendamentos.profissional_id).
-- Regra de conflito: agendamento com profissional bloqueia só aquele
-- profissional; agendamento SEM profissional (profissional_id nulo, ex.:
-- "Sem preferência" ou registros antigos) bloqueia todos.

create table if not exists public.profissionais (
  id uuid primary key default gen_random_uuid(),
  nome text not null,
  especialidade text,
  ativo boolean not null default true,
  criado_em timestamptz not null default now()
);

alter table public.agendamentos
  add column if not exists profissional_id uuid
  references public.profissionais(id) on delete set null;

create index if not exists agendamentos_profissional_data_idx
  on public.agendamentos (profissional_id, data);

alter table public.profissionais enable row level security;

-- Leitura pública só dos profissionais ativos (nome/especialidade aparecem
-- no agendamento). Escrita nunca pelo navegador: só service_role (funções).
drop policy if exists "profissionais ativos sao publicos" on public.profissionais;
create policy "profissionais ativos sao publicos"
  on public.profissionais
  for select
  to anon, authenticated
  using (ativo = true);

revoke insert, update, delete on public.profissionais from anon, authenticated;
grant select on public.profissionais to anon, authenticated;
grant select, insert, update, delete on public.profissionais to service_role;

-- Profissionais de demonstração (exemplos editáveis no painel, aba
-- Profissionais): troque pelos nomes reais da clínica ou desative.
insert into public.profissionais (nome, especialidade)
select 'Dra. Exemplo', 'Harmonização facial'
where not exists (select 1 from public.profissionais where nome = 'Dra. Exemplo');

insert into public.profissionais (nome, especialidade)
select 'Dr. Exemplo', 'Estética facial'
where not exists (select 1 from public.profissionais where nome = 'Dr. Exemplo');

-- Facial Doctor — lembrete por e-mail no dia anterior
-- Rodar no SQL Editor do Supabase ANTES de publicar as funções novas
-- (cliente/reschedule limpa esta coluna ao remarcar).
alter table public.agendamentos
  add column if not exists lembrete_enviado_em timestamptz;

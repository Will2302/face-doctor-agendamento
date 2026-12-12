-- Facial Doctor — lista de espera por horário ocupado específico
-- Rodar no SQL Editor do Supabase ANTES de publicar as funções cliente/painel
-- e o site novos (eles leem/escrevem hora_preferida em lista_espera).
--
-- A cliente entra na lista para um procedimento numa data E hora específicas
-- (um horário que já está ocupado). Quando um agendamento daquela data,
-- procedimento e hora exata é cancelado (com profissional compatível), quem
-- está aguardando recebe e-mail avisando que o horário abriu e o registro
-- passa para "avisado". A lista não reserva o horário automaticamente.
-- Registros antigos, sem hora_preferida, não são avisados automaticamente.
-- A coluna periodo continua existindo por compatibilidade (fica 'qualquer').

alter table public.lista_espera
  add column if not exists hora_preferida time;

create index if not exists lista_espera_data_hora_proc_status_idx
  on public.lista_espera (data_preferida, hora_preferida, procedimento_id, status, criado_em);

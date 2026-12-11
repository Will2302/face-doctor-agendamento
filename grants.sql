-- Face Doctor — grants e políticas que faltam no Supabase
-- Rode no SQL Editor do projeto face-doctor-agendamento.
-- MOTIVO: as políticas RLS existem, mas o papel `anon` (chave pública)
-- não tinha permissão de tabela (GRANT). Sem isso o site retorna 42501
-- "permission denied for table ..." ao ler procedimentos.
-- Verificado em 11/12/2026: SELECT em procedimentos via REST retornou 42501.

grant usage on schema public to anon, authenticated;

-- Leitura pública
grant select on public.procedimentos to anon, authenticated;
grant select on public.bloqueios to anon, authenticated;

-- Clientes e agendamentos: o site cria e lê
grant select, insert, update on public.clientes to anon, authenticated;
grant select, insert, update, delete on public.agendamentos to anon, authenticated;

-- Funcionários: o login é verificado no navegador (bcryptjs).
-- ATENÇÃO: isso expõe os hashes bcrypt via chave anon. É o modelo
-- pedido para este site estático. Para produção ideal, mova a verificação
-- de senha para uma Edge Function com a service_role key.
grant select, update on public.funcionarios to anon, authenticated;

-- Políticas que ainda não existiam (funcionários)
create policy "funcionarios login" on public.funcionarios
  for select using (true);
create policy "funcionarios trocar senha" on public.funcionarios
  for update using (true) with check (true);

-- Exclusão de clientes (zerar base, só ADMIN — conferido no app)
create policy "clientes excluir" on public.clientes
  for delete using (true);
create policy "agendamentos excluir" on public.agendamentos
  for delete using (true);

-- Conferência
select tablename, rowsecurity from pg_tables where schemaname='public' order by tablename;
select policyname, tablename from pg_policies order by tablename, policyname;

# Face Doctor — Agendamento (deploy)

Site estático pronto para o Cloudflare Pages, conectado ao Supabase.

## Arquivos

- `index.html` — site completo (sem build): início, 28 procedimentos, agendamento em 4 passos, Meus agendamentos, área de funcionários.
- `grants.sql` — **rode no SQL Editor do Supabase antes de publicar** (ver abaixo).
- `README.md` — este arquivo.

## Configuração

- Supabase URL: https://evbrdwfiagqhftqogvff.supabase.co
- Chave pública (anon/publishable) embutida no `index.html` — ela é pública por design.
- **Nenhuma senha, service_role key ou senha de banco neste repositório.**

## Antes de publicar — rode o grants.sql

Em 11/12/2026 a leitura de `procedimentos` via REST retornou erro `42501`:
as políticas RLS existiam, mas o papel `anon` não tinha GRANT nas tabelas.
Rode `grants.sql` no SQL Editor do projeto `face-doctor-agendamento` no
Supabase e confirme que a leitura de procedimentos funciona.

## Deploy no Cloudflare Pages

1. No GitHub, autorize o app **Cloudflare Workers and Pages** (o usuário precisa clicar em "Authorize" — o navegador automatizado não consegue).
2. No Cloudflare, Workers & Pages → Create → From Git repository → selecione o repositório `face-doctor-agendamento`.
3. Framework preset: **None / Static**. Build command: vazio. Output directory: `/` (raiz).
4. Deploy. O site fica no endereço `*.pages.dev` da Cloudflare.

## O que o site faz

- **Procedimentos:** lidos do Supabase (com lista de 28 embutida como fallback).
- **Agendamento (4 passos):** procedimento → data/hora (90 min + 10 min, Seg–Sáb 10h–22h, Dom 14h–20h, bloqueios e agendamentos existentes respeitados) → dados do cliente (CPF com validação, máscaras, autofill por CPF/e-mail) → confirmação com link de WhatsApp.
- **Meus agendamentos:** login por e-mail/CPF com código simulado de 6 dígitos na tela (10 min, 3 tentativas); remarcar/cancelar até 24h antes; histórico de 24 meses.
- **Funcionários:** login contra a tabela `funcionarios` com verificação bcrypt no navegador (bcryptjs via CDN); troca obrigatória de senha no primeiro acesso; agenda dia/semana, confirmar/concluir/cancelar, busca de clientes com histórico de 24 meses, gestão de procedimentos e bloqueios, gestão de usuários (admin), zerar base só para `papel=admin` com confirmação em etapas + senha do usuário logado.

## Limitações conhecidas

- O login de funcionários lê o hash bcrypt via chave anon (necessário para verificar a senha no navegador, num site estático). Para produção ideal, mover a verificação para uma Edge Function com service_role.
- O código de 6 dígitos é simulação (exibido na tela). CAPTCHA e envio real por SMS/e-mail dependem de servidor/serviço de envio — fora do escopo deste deploy estático.
- O site não foi testado com um navegador real (apenas validação de sintaxe e de conexão). Teste o fluxo completo após o deploy.

## Backup do banco

O plano gratuito do Supabase **não tem backup automático**. Para cobrir isso,
a Edge Function `backup` exporta um JSON com as tabelas principais
(`clientes`, `procedimentos`, `funcionarios` sem `senha_hash`,
`agendamentos`, `bloqueios`) e um agendamento semanal da Muse chama essa
função e guarda o arquivo. Códigos de validação/recuperação e sessões ficam
de fora de propósito (são temporários).

### Como funciona

1. No Supabase, em Edge Functions → Secrets, crie o segredo `BACKUP_SECRET`
   com um valor longo e aleatório (nunca coloque esse valor no repositório).
2. Publique a função `supabase/functions/backup/index.ts` (verify_jwt = false,
   já configurado em `supabase/config.toml`).
3. O agendamento semanal da Muse faz `POST` para
   `https://evbrdwfiagqhftqogvff.supabase.co/functions/v1/backup` com os
   headers `apikey`/`Authorization` (chave publishable) e
   `x-backup-secret: <BACKUP_SECRET>`, e salva a resposta como
   `backup-facial-doctor-AAAA-MM-DD.json`. Sem o segredo configurado a função
   responde 503; com segredo errado, 401.

Guarde os arquivos de backup fora do repositório público: eles contêm dados
pessoais das clientes (nome, CPF, telefone, e-mail).

### Como restaurar manualmente

1. Recrie as tabelas se necessário (SQL de criação no registro do banco
   salvo na Muse) e rode os arquivos de `supabase/*.sql` na ordem indicada
   neles.
2. Importe o JSON tabela por tabela, nesta ordem (por causa das chaves
   estrangeiras): `procedimentos`, `clientes`, `funcionarios`, `bloqueios`,
   `agendamentos`. No SQL Editor dá para inserir direto do JSON, por exemplo:

   ```sql
   insert into public.clientes
   select * from jsonb_populate_recordset(null::public.clientes, $json$[ ...cole o array "clientes" aqui... ]$json$)
   on conflict (id) do nothing;
   ```

   Repita trocando o nome da tabela e o array correspondente. Confira as
   contagens do campo `contagens` do arquivo contra o banco depois.
3. **Funcionários voltam sem senha** (o backup não guarda `senha_hash`):
   defina senhas novas para cada usuário (admin primeiro) antes de liberar o
   acesso da equipe, e confira os e-mails de recuperação.

### Alternativa: Supabase Pro

O plano Pro do Supabase (US$ 25/mês) inclui backup diário automático do
banco inteiro (com restauração pelo painel), além de não pausar o projeto
por inatividade. Se a clínica entrar em operação real, é a opção recomendada;
o backup semanal em JSON continua útil como cópia extra fora do Supabase.

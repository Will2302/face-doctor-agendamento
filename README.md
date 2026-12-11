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

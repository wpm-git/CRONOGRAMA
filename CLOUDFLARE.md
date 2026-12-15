# Publicar o Cronograma privado no Cloudflare

O endereço antigo do GitHub Pages continua usando armazenamento local. Os dados privados só circulam no endereço novo do Cloudflare Pages.

1. Em **Workers & Pages → Create → Pages → Import an existing Git repository**, escolha `wpm-git/CRONOGRAMA`, branch `main`, build command `exit 0`, output directory `.`. Não use upload manual: Pages Functions exigem deploy via Git ou Wrangler.
2. Em **Storage & Databases → D1**, crie `cronograma-privado`. No console SQL do banco, execute o conteúdo de `schema.sql` uma vez.
3. No projeto Pages, adicione em **Settings → Bindings** o binding D1 **DB** apontando para `cronograma-privado`. Publique novamente após incluir o binding.
4. Em **Settings → Variables and Secrets**, configure `ACCESS_TEAM_DOMAIN` (por exemplo `minha-equipe.cloudflareaccess.com`), `ACCESS_AUD` (Application AUD Tag exibida na aplicação Access) e `OWNER_EMAIL` (seu e-mail exato, minúsculas ou maiúsculas). Não coloque credenciais no GitHub.
5. Em **Settings → Enable access policy**, ative a proteção de previews. Em Zero Trust → Access → Applications, crie/configure também proteção para o endereço principal `<projeto>.pages.dev`, com uma política **Allow** somente para `OWNER_EMAIL`. Em **Session Duration** da aplicação e da política, escolha **1 mês / 30 dias** (sem outra regra de tempo menor); repita na aplicação dos previews, se necessário. A sessão é por navegador/dispositivo e pede novo login após o prazo, ao sair ou ao limpar cookies. A proteção padrão de previews sozinha **não** protege o endereço principal. Siga as instruções atuais do Cloudflare para remover `*` do subdomínio da aplicação e criar política separada para previews. Se usar domínio próprio, proteja também esse domínio.
6. Teste em janela anônima: a página deve exigir login; ao entrar com o e-mail escolhido, `api/state` deve mostrar a lista vazia. Sem Access, o middleware recusa acesso e nunca mostra os dados.
7. No aparelho/navegador original, abra o endereço antigo → Configurações → **Exportar backup**. Entre no endereço Cloudflare e use **Importar backup**. Confira os registros em um segundo aparelho antes de deixar de usar o endereço antigo.

A importação substitui os dados atuais depois de confirmação. Não trabalhe nos dois endereços ao mesmo tempo: eles não sincronizam entre si. O aplicativo guarda uma cópia local para recuperar falhas de conexão; o acesso ao servidor exige internet. Se dois dispositivos alterarem a mesma versão simultaneamente, a interface mostra conflito e bloqueia novos envios até revisar/exportar os dados e atualizar. Exporte backups periódicos.

**Privacidade:** não registre dados pessoais ou informações sigilosas de inquéritos sem autorização institucional para armazená-los neste serviço. O repositório é público; nele só há código e esquema, nunca os registros ou chaves.

## Se o projeto foi criado como Worker (`cronogramadiario.workers.dev`)

Este repositório também inclui `worker.js` e `wrangler.jsonc` para a publicação existente como Worker. Após o próximo build no GitHub, todas as rotas passam pela mesma validação do Access, inclusive os arquivos estáticos. Sem as variáveis de acesso ou DB, a aplicação recusa o acesso.

1. Crie no painel D1 o banco `cronogramadiario-db` e copie seu **Database ID** (UUID). Informe esse ID para ser incluído no `wrangler.jsonc` com o binding `DB`, evitando perder a ligação nas próximas implantações. A tabela é criada automaticamente pelo Worker após o primeiro acesso autenticado.
2. Em Zero Trust > Access > Applications, proteja o endereço `cronogramadiario.wpereiramaria.workers.dev` e permita apenas seu e-mail. Configure Session Duration da aplicação e da política para 30 dias. Confira o AUD Tag dessa aplicação e o Team Domain.
3. Em Worker > Settings > Variables and Secrets, configure `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD` e `OWNER_EMAIL` de acordo com esses valores. `keep_vars` preserva as variáveis do painel em futuras implantações.
4. Em uma janela anônima, confira que a página exige login. Entre com o e-mail permitido e verifique a tela; use o backup exportado do navegador original para importar seus registros.

Não publique nem importe registros antes de confirmar a proteção de login e a ligação com D1. O endereço `cronograma.wpereiramaria.workers.dev` é outro Worker antigo e não recebe essas alterações.

## Confirmação de e-mail no primeiro login na branch multiusuario-seguro

Use apenas o Worker cronograma-multiusuario-teste e seu D1. Antes de publicar, aplique o bloco CREATE TABLE IF NOT EXISTS login_codes de schema.sql no banco existente. Preserve o segredo RESEND_API_KEY. Configure RESEND_FROM com um remetente de domínio verificado no Resend para entregar códigos a outros usuários. Sem essa variável, onboarding@resend.dev permite testar apenas com o e-mail do titular do Resend.

Abra a raiz do Worker. No primeiro login de cada conta, após a senha, digite o código em até dez minutos. Para solicitar outro, volte ao login e informe a senha após um minuto. O novo código substitui o anterior. Há cinco tentativas por código. Sessões anteriores continuam válidas até vencerem ou serem revogadas.

Execute node --test auth.test.mjs com Node 24 para testar com SQLite em memória e envio simulado.

## Cronograma integrado no Worker de teste

Na branch multiusuario-seguro, execute `node build.mjs && node --test auth.test.mjs` com Node 24. O Wrangler executa o build antes de publicar bundle.js. O build combina worker.js, accounts-test.html, app.html, o manifesto, o service worker e os ícones. index.html continua sendo a edição local independente.

Após o login, Configurações → Administrar usuários abre o painel exclusivo do master e Abrir Cronograma retorna à mesma sessão. A tela isolada recebe apenas os dados autorizados da conta por MessageChannel. A credencial fica em um cookie HttpOnly, Secure e SameSite=Strict. Cada aba seleciona a própria sessão por um identificador aleatório que sozinho não autoriza acesso. A rota /api/workspace usa a linha workspace de account_state por conta e verifica versão em cada gravação. Cronograma inclui procedimentos e calendário. Relatórios usam apenas módulos acessíveis. Alterações de permissão são conferidas a cada requisição e a tela revalida a sessão a cada 30 segundos.

Para migrar dados antigos, exporte um backup na instalação original e use Configurações na conta MASTER para importar. A importação substitui os dados da conta atual. Aguarde o aviso de gravação. O limite de armazenamento por documento é de 990 mil caracteres JSON. Não há cópia offline no Worker. Exporte um backup antes de fechar se houver conflito ou falha de gravação. O Worker de teste não deve receber dados policiais reais.

Em bancos anteriores à confirmação única, aplique uma vez `ALTER TABLE accounts ADD COLUMN email_verified_at INTEGER` antes da publicação. Apenas contas com confirmação comprovada devem ser migradas. Os próximos logins usam e-mail e senha em qualquer dispositivo. Ao mudar o endereço de uma conta, limpe email_verified_at e invalide códigos e sessões na mesma transação.

A instalação pelo Worker inicia em `/` e exige conexão. O service worker ignora navegações e chamadas de API. A sessão dura até oito horas e é descartada ao recarregar. A edição do GitHub Pages usa armazenamento local separado.

O Resend entrega o convite e a senha provisória diretamente ao destinatário. Para enviar a outras pessoas, configure RESEND_FROM com domínio verificado e mantenha RESEND_API_KEY nos segredos do Worker. Reenviar um convite invalida o anterior e mantém as permissões. Contas comuns podem importar backups nos módulos autorizados. A prévia no servidor filtra o conteúdo antes da confirmação, sem gravar no banco.

Em Administração, Gerar link de convite permite enviar o convite pessoalmente pelo canal privado escolhido pelo master. O link vale por 24 horas, é de uso único e substitui qualquer convite pendente dessa conta. A pessoa informa o e-mail cadastrado e cria a senha. A ativação por link não comprova a titularidade do e-mail. O login dessas contas consulta o evento link_activated em account_audit. Preserve esse registro. A recuperação por senha provisória continua dependendo do envio por e-mail.

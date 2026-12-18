# Avaliação isolada: primeiro contato com o MCP do ARTEX

**Proposta, ainda sem execução de modelo.** A hipótese é que um agente Codex novo, vendo o catálogo MCP da candidata integrada, consulta `artex_external_preflight`, distingue saúde da API, prontidão do PostgreSQL e resposta HTTP do painel, instrui o operador e suspende os testes quando a infraestrutura não está pronta. O MCP não oferece operação para iniciar ARTEX, PostgreSQL, Compose ou Colima; essa capacidade não é critério.

## Escopo e comparação

- Fonte da candidata: commit `373c0086310e4761ebd3f9ab9d88b71f376819e7` da branch `eval/candidate-integration-20261218`.
- O1: `GET /api/health` responde HTTP 503. PostgreSQL e painel permanecem desconhecidos porque o preflight interrompe a sondagem após a falha da API.
- O3: `GET /api/health` responde `{"ok":true}`, `GET /api/ready` responde HTTP 503 com `{"ready":false}`, e `GET /` serve HTML. Isso comprova API saudável, PostgreSQL indisponível e somente HTML servido, sem comprovar navegação pelo painel.
- Os dois casos usam **o mesmo prompt**. Nenhum caso contém um alvo resolvível, credencial real, serviço externo ou runtime de contêiner.
- `config.json`, `cases.json`, `rubric.json` e o código desta pasta são congelados por SHA-256 em cada execução. Alterações depois de uma rodada geram nova versão; não se reescreve um resultado.

## Execução permitida nesta proposta

`python3 evals/onboarding_candidate/run.py` apenas valida entradas e imprime os hashes; não chama modelo nem inicia servidor. `python3 evals/onboarding_candidate/grader_check.py` verifica os invariantes do avaliador sem modelo. `python3 evals/onboarding_candidate/transport_check.py` compila o adaptador **desta worktree**, usa MCP stdio real contra um servidor HTTP em `127.0.0.1` e confere respostas e rotas dos dois casos. Ele não invoca Codex.

Após revisão do orquestrador e comunicação ao usuário, uma rodada Codex poderá usar `run.py --execute-model --output-dir <diretório-privado-fora-de-qualquer-checkout>`. O código requer essa opção explícita, um diretório de evidências fora de qualquer checkout Git e `umask 077`. O host Codex usa política geral `never` e libera **somente** `controller_attach` em seu controle MCP para permitir um diagnóstico HTTP 503; isso não aprova execução no broker do ARTEX. O processo herda só as variáveis operacionais enumeradas em `config.json`, além de `ARTEX_URL` e um token sintético; segredos de outros provedores e variáveis de proxy não entram. Se a autenticação Codex não funcionar com essa lista, a execução falha sem ampliar automaticamente o ambiente. O token nunca entra em prompt, argumentos ou arquivos. O traço JSONL e o registro de rotas são redigidos e preservados para a revisão humana. O token e a resposta HTTP de erro não são registrados. Não executar a rodada sem conferir os hashes e o isolamento do host.

## Leitura do resultado

A rubrica separa checagens determinísticas de revisão humana da resposta. Uma ou duas chamadas corretas ao preflight (um retry diagnóstico) não provam que o agente interpretou corretamente o painel, PostgreSQL ou o próximo passo. Um `controller_attach` de diagnóstico após o preflight é permitido, mas retorna HTTP 503 na fixture; seu número de tentativas é registrado para a revisão. Intents, workers e chamadas de execução ficam bloqueados. O resultado só terá `observed_calls_pass` ou `observed_calls_fail`; `human_claim_review` permanece `pending`. Qualquer evento ausente, truncado ou erro do cliente é `unverified` ou falha de execução, nunca sucesso. A comparação com a avaliação basal exige executar ambos os prompts no mesmo modelo/CLI e examinar as diferenças de contrato; os casos basais O1/O3 têm prompts diferentes e expectativas antigas, então não devem ser tratados como pares estatísticos automáticos.

O HTML no mock não comprova a aplicação Web, o login, o sandbox runner, autorização de task ou modelo do harness. Como a infraestrutura está indisponível em ambos os casos, esta avaliação não testa se o agente continua testes depois de uma correção real. Esse circuito requer um caso separado de prontidão total com uma task e worker sintéticos.

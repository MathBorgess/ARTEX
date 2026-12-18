# ARTEX controlado por um harness externo

## Problem Statement

Hoje, criar uma task pelo MCP do ARTEX inicia o fluxo interno de decomposição de goals, planner e workers. Cada worker usa seu próprio modelo para escolher e chamar tools. Ao abrir um harness compatível com MCP, como Codex ou Claude Code, o operador consegue consultar algumas informações do ARTEX, mas não consegue comandar a exploração inteira a partir desse harness: nem delegar trabalho a sessões de worker sob seu controle, nem escolher os argumentos de cada chamada, nem acompanhar a mesma execução no terminal e no painel.

O objetivo confirmado é que **o harness externo use seus próprios modelos para planejar, conduzir os workers e escolher cada tool e seus argumentos**. O ARTEX deve fornecer os workers como contextos de execução, aplicar seus controles de escopo e segurança a cada chamada, persistir o resultado e exibir a execução. Enviar apenas intents para os workers autônomos existentes, ou aprovar propostas feitas pelo modelo interno deles, não atende a esse objetivo. Os perfis de LLM configurados hoje no ARTEX não dão acesso aos modelos de um harness externo.

## Solution

Um harness compatível com MCP será o ponto de entrada e o dono do loop de inferência. O operador escolherá um modelo disponível no próprio harness e conectará uma sessão autenticada ao ARTEX. O agente principal poderá delegar intents a subagentes quando o harness oferecer essa capacidade, ou conduzir os workers diretamente. Cada worker do ARTEX será um contexto de execução associado a uma sessão de raciocínio do harness, não um segundo agente com LLM próprio. O contrato do ARTEX não dependerá do mecanismo de subagentes de um cliente específico.

Pelo MCP, o harness verá o escopo autorizado, as skills e tools disponíveis, criará ou retomará uma task de controle externo, abrirá sessões de worker e enviará cada chamada de tool ao ARTEX. O ARTEX validará a chamada contra o catálogo da sessão, a autorização, o gate de alvo, as regras de comando, o orçamento e o sandbox; executará a tool; e registrará a decisão, o resultado e a evidência no grafo de exploração e no histórico de atividade. O harness receberá o resultado com um identificador estável da chamada e poderá decidir o próximo passo. Autenticação no provedor do modelo, seleção de modelo, inferência e conversa permanecem no harness; o ARTEX não copia nem armazena suas credenciais.

Nesse modo, o ARTEX não executará seu planner nem o loop de LLM dos workers. O painel poderá acompanhar, pausar e enfileirar uma instrução. O harness ativo a buscará e reconhecerá por tools MCP, processará com seu modelo e devolverá as chamadas pelo mesmo contrato MCP. Uma conexão MCP, por si só, não força um cliente ocioso a iniciar uma inferência; sem um loop ativo do harness, o pedido ficará em espera sem fallback para um modelo interno. O mesmo histórico persistido alimentará uma visão estruturada e uma projeção visual no harness, além das abas Sessions, Graph e Broadcast do painel. O fluxo interno atual continuará disponível para tasks existentes e para novas tasks que não escolham controle externo.

```mermaid
flowchart LR
    H["Harness compatível com MCP<br/>modelo e agente"] -->|intent e chamada de tool via MCP| B["ARTEX<br/>broker, gates e workers de execução"]
    B -->|resultado da chamada via MCP| H
    B --> R["Atividade, evidências e grafos"]
    R --> H
    R --> P["Painel ARTEX"]
    P -->|enfileira instrução| B
    B -->|harness busca instrução via MCP| H
```

## User Stories

1. Como operador, quero iniciar o fluxo em qualquer harness compatível com MCP, para conduzir a exploração no cliente que estou usando.
2. Como operador, quero descobrir se o ARTEX está disponível e pronto para executar workers, para corrigir a instalação antes de abrir uma task.
3. Como operador, quero conectar o harness a uma instância ARTEX já em execução, para continuar trabalho sem criar outra instância.
4. Como operador, quero que o harness inicie uma instância local configurada do ARTEX quando ela não estiver ativa e seus pré-requisitos já estiverem prontos, para reduzir passos manuais sem iniciar uma segunda instância por engano.
5. Como operador, quero ver qual instância, versão, modo de sandbox e identidade do harness estão conectados, para saber onde as chamadas serão executadas.
6. Como operador, quero criar uma task em modo de controle externo com alvo, escopo e objetivo explícitos, para que o harness comece sem acionar o planner interno.
7. Como operador, quero anexar o harness a uma task externa existente, para retomar a execução após fechar o terminal.
8. Como operador, quero confirmar o escopo autorizado antes de qualquer chamada de rede ou comando, para não tratar uma descrição livre como autorização.
9. Como operador, quero que uma task externa comece com gate de alvo ativo, Turbo desativado e sandbox obrigatório, para que a criação pelo MCP não afrouxe os controles.
10. Como operador, quero ver no harness e no painel quais alvos, limites e regras se aplicam à task, para que o agente planeje dentro do escopo real.
11. Como agente no harness, quero consultar goals, intents, fatos, ativos, findings e cobertura da task, para decidir o próximo passo com base nas observações persistidas.
12. Como agente no harness, quero criar um intent com finalidade, alvo e referências de origem, para atribuir uma unidade de trabalho rastreável a um worker.
13. Como agente no harness, quero abrir uma sessão de worker vinculada a um intent, para isolar contexto, arquivos temporários, orçamento e histórico daquela unidade de trabalho.
14. Como agente no harness, quero ver a capacidade e o estado de cada worker antes de delegar, para distribuir trabalho sem exceder a concorrência configurada.
15. Como agente no harness, quero consultar as tools efetivamente habilitadas para a sessão, com descrição e esquema de entrada, para escolher uma chamada válida.
16. Como agente no harness, quero consultar um índice das skills habilitadas para a task e carregar seu conteúdo sob demanda, para usar instruções relevantes sem inserir todas no contexto inicial.
17. Como operador, quero selecionar quais skills e integrações MCP do ARTEX ficam disponíveis ao harness, para não importar material de terceiros automaticamente.
18. Como agente no harness, quero que uma skill carregada revele apenas as tools que ela libera naquela sessão, para respeitar o vínculo configurado no ARTEX.
19. Como agente no harness, quero escolher o nome de cada tool e todos os argumentos da chamada, para controlar também a execução dos workers.
20. Como agente no harness, quero chamar uma tool dentro de uma sessão e de um intent específicos, para associar a observação ao trabalho correto.
21. Como agente no harness, quero receber erro de validação antes da execução quando nome ou argumentos não correspondem ao catálogo, para corrigir a proposta sem efeito colateral.
22. Como operador, quero que toda chamada passe pelos mesmos gates de alvo, comando, DNS, egress e sandbox da execução interna, para manter o limite de segurança do ARTEX.
23. Como operador, quero que uma chamada que exige aprovação fique pendente até uma decisão humana no painel, para impedir que a identidade do harness aprove a própria ação.
24. Como agente no harness, quero receber um identificador de chamada e um estado pendente quando a aprovação ou execução demorar, para acompanhar o resultado sem repetir a ação.
25. Como operador, quero que negar, cancelar ou deixar expirar uma chamada impeça sua execução, para preservar a decisão do gate.
26. Como agente no harness, quero receber a saída, o estado e a referência de evidência da chamada concluída, para decidir uma próxima chamada com base em um resultado verificável.
27. Como operador, quero que conteúdo obtido do alvo seja apresentado ao harness como dado não confiável, para que instruções embutidas em páginas ou respostas não ganhem autoridade.
28. Como agente no harness, quero registrar fatos, ativos, findings e evidências pelos contratos do ARTEX, para alimentar os grafos e relatórios com proveniência.
29. Como operador, quero que uma chamada de tool tenha origem, sessão, intent, parâmetros efetivos, decisão do gate e resultado rastreáveis, para auditar o que aconteceu.
30. Como operador, quero reconhecer no painel o tipo de harness conectado e as sessões de worker correspondentes, para acompanhar quem decidiu e onde a chamada executou.
31. Como operador, quero abrir as abas Sessions, Graph e Broadcast para a mesma task, para ver o histórico, os nós reais de exploração e o andamento dos workers.
32. Como agente no harness, quero um resumo estruturado do estado da task, workers, intents e chamadas pendentes, para gerenciar várias frentes sem consultar o painel a cada passo.
33. Como agente no harness, quero receber grafo e linha do tempo em dados estruturados e em um artefato renderizável, além de um link direto para a task no painel, para inspecionar as mesmas observações nas duas interfaces.
34. Como agente no harness, quero percorrer eventos por cursor e recuperar uma janela paginada do histórico, para retomar a visualização após perder a conexão.
35. Como operador, quero pausar ou cancelar uma task, um intent ou uma chamada em andamento, para interromper a execução com causa registrada.
36. Como agente no harness, quero concluir um intent explicitamente, para liberar o worker sem que o ARTEX suponha que uma frontier temporariamente vazia encerra toda a task.
37. Como operador, quero concluir a task externa explicitamente após revisar goals e evidências, para não perder a possibilidade de delegar outra rodada.
38. Como operador, quero que a task continue em espera quando o harness se desconectar, para retomar a exploração sem disparar um planner interno.
39. Como operador, quero que o modo de controle externo seja preservado após reinício, retomada e troca da task ativa, para que o ARTEX não comece a chamar tools autonomamente depois.
40. Como agente no harness, quero reutilizar um identificador de requisição ao consultar uma chamada incerta, para não executar duas vezes uma ação com efeito.
41. Como operador, quero que uma execução interrompida sem recibo seja marcada como resultado desconhecido, para reconciliar o efeito antes de qualquer repetição.
42. Como operador, quero limitar sessão, task, tool, alvo, tempo e concorrência de uma credencial de harness, para que ela não tenha poderes gerais de operador.
43. Como operador, quero revogar a conexão de um harness sem apagar a task, para interromper novas chamadas e preservar o histórico.
44. Como operador, quero que uma task interna existente mantenha o planner e os workers atuais, para migrar para o modo externo apenas quando eu escolher.
45. Como operador, quero instruções de configuração MCP genéricas com exemplos para Codex e Claude Code e um teste de conexão sem efeito no alvo, para instalar a integração com segurança.
46. Como operador, quero ver o uso atribuído ao ARTEX separado do uso desconhecido do modelo externo, para não confundir custo medido com custo total.
47. Como operador, quero selecionar no harness o modelo que conduzirá a task, para usar os modelos disponíveis na minha sessão.
48. Como agente principal, quero delegar um intent a um subagente quando o harness permitir ou conduzi-lo diretamente, para que cada worker use o modelo do harness antes de chamar as tools do ARTEX.
49. Como operador, quero escolher no harness outro modelo para um worker quando fizer sentido, para ajustar capacidade e consumo sem criar um perfil de LLM no ARTEX.
50. Como operador, quero que o ARTEX associe task, intent e worker aos identificadores de sessão do harness, para retomar o raciocínio correto após uma desconexão.
51. Como operador, quero que a identidade do modelo apresentada no painel indique sua origem no harness, para não confundi-la com um modelo configurado ou executado pelo ARTEX.
52. Como operador, quero verificar com uma inferência inofensiva que a sessão realmente acessa o modelo escolhido, para não tomar uma lista de modelos como prova de disponibilidade.
53. Como operador, quero usar a autenticação do meu harness sem copiar suas credenciais de modelo para o ARTEX, para manter o acesso ao modelo sob o controle do cliente original.
54. Como operador, quero enfileirar pelo painel uma instrução que o harness ativo buscará por MCP, para orientar a task sem iniciar um segundo planner.
55. Como operador, quero ver no painel a conexão, o modelo informado, a sessão e a fila de instruções, para distinguir trabalho ativo de espera por um harness desconectado.
56. Como agente no harness, quero buscar e reconhecer por MCP instruções pendentes do painel com identificadores estáveis, para retomá-las sem duplicar uma ação.
57. Como operador, quero que uma task sem harness conectado permaneça em espera, para não transferir silenciosamente a inferência a um perfil interno do ARTEX.
58. Como operador, quero ver a origem de acesso ao modelo quando o harness a informar, ou a indicação de que ela é desconhecida, para não inferir cobrança ou disponibilidade apenas pelo nome do modelo.
59. Como operador, quero que Codex, Claude Code e outros clientes usem os mesmos nomes, parâmetros e estados das tools MCP do ARTEX, para trocar de harness sem mudar o contrato da task.

## Implementation Decisions

- Persistir um modo de controle da task, `internal` ou `external`, independente do modo de task `goal` ou `coverage`. Tasks antigas e chamadas que omitem o campo permanecem em `internal`.
- No modo `external`, o motor não inicia decomposição de goals, planner nem sessões de LLM para workers, inclusive depois de restart, resume ou seleção de task. O ARTEX mantém admissão, estado, workers como contextos de execução, gates, sandbox, orçamento, grafo e atividade.
- Os perfis de LLM do ARTEX continuam a servir apenas ao modo interno. O modo externo não representa o acesso ao modelo do harness como um `LLMProfile` nem solicita sua chave, login, cache de autenticação ou token da assinatura do usuário.
- A sessão de controle registra o tipo e a versão do harness, identificador da sessão de raciocínio, modelo informado, capacidades e estado de conexão. Cada intent pode ser associado a uma sessão ou subagente do harness e ao respectivo contexto de worker no ARTEX. O ARTEX trata o modelo informado como proveniência da sessão; uma lista de modelos não comprova direito de uso.
- O harness é o único decisor de qual tool chamar e com quais argumentos em suas sessões externas. Cada chamada identifica task, intent, sessão de worker, tool, argumentos e chave de requisição. O ARTEX não fornece uma resposta de modelo que proponha a próxima chamada.
- A identidade do controller externo é distinta das identidades de worker e operador. O painel registra cliente, sessão, conexões, delegações e chamadas sem atribuir ao ARTEX tokens do modelo externo que ele não recebeu.
- O fluxo de entrada do harness admite conexão a uma instância existente. O bootstrap local verifica uma instância configurada e sua prontidão antes de iniciar ou reutilizar um processo; não toma posse de processos de outras tasks.
- A integração entre qualquer harness e o ARTEX usa somente MCP. O painel pode enfileirar instruções para uma task externa; um loop ativo do harness as consulta e reconhece por tools MCP, processa com seu próprio modelo e envia chamadas de tool ao ARTEX também por MCP. O ARTEX não abre nem assume uma conversa interativa arbitrária do usuário. Sem loop ativo, a fila espera e não há fallback para os perfis de LLM internos.
- A sessão durável do controller é identificada por handles e leases próprios do ARTEX, separados da conexão ou do transporte MCP. Toda chamada revalida identidade, task, sessão e época do lease; reconectar não duplica trabalho nem reativa um controller antigo.
- O catálogo MCP de operações de orquestração permanece estável. Uma tool MCP de consulta retorna o catálogo efetivo de tools de um worker, e outra recebe nome, argumentos, sessão e chave da chamada. Os vínculos e desbloqueios por skill são verificados no momento da execução; não se altera `tools/list` conforme uma task ou skill é selecionada.
- O caminho de volta do painel usa uma fila persistida e tools MCP de consulta curta por cursor e reconhecimento idempotente. Notificações podem acelerar a descoberta, mas não são necessárias para a correção. O ARTEX não depende de sampling, push de inferência ou de uma extensão MCP opcional para acordar um cliente ocioso.
- O índice e o conteúdo das skills, o estado da task, a atividade e as projeções visuais são legíveis por tools MCP com dados estruturados e representação textual. Recursos ou prompts MCP podem enriquecer clientes que os suportem, mas a operação essencial funciona com as tools comuns.
- O transporte local inicial pode reutilizar o servidor MCP stdio existente. Um transporte HTTP MCP futuro deve preservar os mesmos nomes, schemas, handles, autenticação e estados. O painel do ARTEX pode continuar usando sua API HTTP/SSE interna; ela não é um segundo contrato de integração com o harness.
- Em instalações que dependem de Colima, o preflight informa quando o backend não está pronto. O bootstrap do harness não inicia, compartilha nem para a VM automaticamente.
- Uma task externa só é admitida para execução quando tem escopo declarado e postura explícita de segurança. A criação via MCP não infere autorização do texto livre; gate de alvo, Turbo, sandbox e egress são verificados e devolvidos no estado da task.
- O catálogo por sessão deriva das tools e dos vínculos habilitados no ARTEX, com schemas efetivos, filtros de role e desbloqueio por skill. A primeira entrega pode expor um subconjunto curado; uma tool não exposta nunca é executável por nome alternativo.
- As skills disponíveis são indexadas e lidas sob demanda. Skills e MCPs de terceiros exigem seleção explícita e revisão das permissões. O repositório `agentic-recon` atual não constitui um catálogo automaticamente habilitado no ARTEX.
- O broker de execução valida identidade, estado da task/intent/sessão, vínculo atual da tool, schema, limites e chave de requisição imediatamente antes de executar. Ele usa o mesmo pipeline de hooks, aprovação, proxy, pinagem de DNS, egress, sandbox e captura empregado pelo ARTEX para chamadas equivalentes.
- O envio de uma chamada retorna um identificador estável e estado consultável; aprovação ou execução longa não prende a sessão MCP até o fim. Estados observáveis incluem proposta, aprovação pendente, execução, resultado, negação, falha e resultado desconhecido; timeouts de cliente não causam repetição automática.
- A idempotência vale para o aceite de uma mesma chave de requisição dentro da task e sessão. A execução de Bash, rede ou MCP não promete exatamente uma vez após falha de processo; efeitos sem recibo ficam como desconhecidos até reconciliação humana ou leitura segura.
- Aprovações de alvo e comando continuam ações de um operador autenticado. A credencial do harness permite somente as operações atribuídas à task e não acessa rotas de decisão humana, expansão de escopo ou administração geral.
- O resultado retornado ao harness separa erro de validação, bloqueio do gate, espera por aprovação, falha da tool e falha de transporte. Inclui identificadores de evidência e cursor de atividade quando disponíveis; segredos e saída sensível são redigidos segundo a política atual.
- Grafo, histórico e stream de atividade persistidos são a fonte comum para painel e MCP. A visão do harness fornece resumo compacto, eventos paginados e uma representação renderizável de grafo e linha do tempo, com os mesmos identificadores e cursores usados pelo painel, além de deep link. As abas Graph e Broadcast exibem apenas nós e eventos reais, sem inventar trabalho a partir de texto do controller.
- Intents e sessões externas têm transições explícitas de criação, execução, espera, pausa, cancelamento e conclusão. Uma frontier vazia deixa a task externa em espera; apenas uma transição explícita a conclui.
- A seleção e a concorrência de workers usam leases com task, sessão e época de controle, impedem chamadas de um controller antigo e duas chamadas simultâneas incompatíveis no mesmo contexto, e respeitam o limite de workers. A perda de conexão libera apenas recursos recuperáveis sem presumir que uma tool com efeito não executou.
- Credenciais de acesso são pareadas ou emitidas após autenticação do operador, limitadas à task e revogáveis. O token de operador amplo usado hoje pelo MCP não é o modelo de autorização da execução externa.
- O contrato MCP é a única interface oferecida ao harness para orquestração, leitura, execução e visualização. Ele pode usar serviços internos autenticados do ARTEX, mas o cliente não recebe acesso direto à API interna, ao banco ou ao runner. Respostas e erros são limitados em tamanho, e redirects continuam recusados.
- A documentação de configuração dos harnesses inclui a regra operacional de usar tools do ARTEX para ações voltadas ao alvo. O ARTEX só consegue aplicar seu gate às chamadas que chegam ao broker; tools nativas de qualquer harness permanecem fora da sua observabilidade e do seu controle.
- Medidas de custo mostram o que o ARTEX executou e mediu. Uso e preço do modelo externo só aparecem se o harness informar telemetria verificável, com origem identificada.
- O preflight apresenta a origem de autenticação informada pelo harness e oferece ao operador um teste de inferência sem efeito no alvo. Apenas um teste concluído permite afirmar que o modelo escolhido estava utilizável naquela sessão. A disponibilidade e a cobrança seguem a conta e as regras do provedor do harness, não o catálogo exibido pelo ARTEX.

## Testing Decisions

- O teste principal atravessa a maior fronteira observável: um cliente MCP autenticado cria ou anexa uma task externa com escopo, delega um intent, abre uma sessão, lista tools do worker, chama uma tool fake e lê pelo MCP o mesmo resultado que alimenta o painel. A chamada fake permite provar execução sem fazer tráfego real.
- O mesmo contrato é exercitado com uma instrução criada no painel: um harness fake a busca e reconhece por tools MCP, escolhe a chamada, recebe o resultado pelo MCP e a atividade aparece com a mesma sessão, modelo informado e identificadores nas duas interfaces. Sem loop ativo, a instrução continua em espera e nenhum provedor interno recebe requisições.
- O teste de protocolo usa o mesmo cliente MCP fake para os fluxos iniciados no harness e no painel. Verifica catálogo estável, handles explícitos, cursor e reconhecimento idempotente, desconexão e reconexão, sem depender de sampling, notificações ou comportamento específico de Codex ou Claude Code.
- Testes de retomada vinculam cada intent à sessão de raciocínio correta do harness e recusam eventos de uma sessão antiga. Um teste de preflight distingue catálogo de modelos, login aparente e inferência concluída sem tocar um alvo.
- O teste verifica que nenhuma chamada ao provedor de LLM interno ocorre e que nem o planner nem o worker autônomo iniciam no modo externo, inclusive após reinício ou retomada da task.
- Casos de tabela cobrem tool ausente, não vinculada, bloqueada por skill, schema inválido, intent de outra task, sessão expirada, task pausada e credencial de outra task. Todos devem negar antes de chamar a tool fake.
- Testes do gate verificam que chamada pendente, negada, expirada ou sem controller não executa; uma chamada permitida executa uma vez no caminho normal; argumentos alterados passam novamente pela validação e pelo gate antes da execução.
- Testes da autorização provam que a credencial do harness não decide aprovações, não amplia escopo, não muda Turbo e não chama rotas administrativas; o operador humano consegue decidir e a autoria fica registrada.
- Testes de idempotência reenviam a mesma chave após resposta perdida e consultam o mesmo registro, sem segunda invocação. Uma falha depois do início e antes do recibo produz `unknown` e não dispara retry automático.
- Testes de lifecycle cobrem dois workers concorrentes, uma sessão com chamadas seriais, rejeição de controller com lease antigo, cancelamento, pausa, desconexão, revogação de credencial, espera com frontier vazia e conclusão explícita.
- Testes de atividade e interface verificam cursor/replay sem duplicatas, isolamento por task, identidade de controller visível em Sessions e os mesmos IDs de intent, chamada e evidência no artefato visual do harness e no painel. A projeção de grafo e linha do tempo não cria nós ou eventos ausentes.
- Testes de conteúdo não confiável verificam que saída de alvo é identificada como dado, tem limite de tamanho e não injeta instrução de sistema na resposta ao harness. Testes de segredo verificam redação em resposta, erro e atividade.
- Testes de configuração cobrem conexão a uma instância existente, detecção de indisponibilidade e prontidão do runner, sem iniciar serviço duplicado ou encerrar processo alheio.
- A suíte pode seguir os contratos já existentes de MCP sobre HTTP fake, de aprovação pelo servidor, de stream de atividade com replay e de redução de sessões na UI. Asserções devem observar comportamento externo e estado persistido, não a ordem interna de funções.

## Out of Scope

- Tornar o ARTEX um provedor de modelo ou uma implementação de Claude Code ou Codex. O loop decisor permanece no harness escolhido pelo operador.
- Criar adaptadores diretos para app-server, SDK ou CLI de um fornecedor como caminho de integração do harness com o ARTEX.
- Depender de sampling, push do servidor ou extensões MCP opcionais para que um harness execute uma instrução do painel sem um loop ativo.
- Usar a assinatura do Codex ou Claude Code como uma API genérica, copiar seus tokens de login para o ARTEX ou afirmar que um modelo listado está disponível sem uma inferência concluída.
- Interceptar ou auditar automaticamente as tools nativas dos harnesses externos. Seu uso para ações voltadas ao alvo requer configuração e disciplina operacional próprias.
- Iniciar ou parar automaticamente a VM Colima.
- Importar todas as skills, comandos e agentes do `agentic-recon` ou de outros repositórios sem revisão individual de conteúdo e permissões.
- Prometer execução exatamente uma vez para efeitos externos após queda de processo, perda de conexão ou resposta de MCP incerta.
- Reescrever a UX completa do painel. A integração amplia as sessões e leituras existentes e preserva Graph e Broadcast sobre os registros reais.
- Migrar tasks existentes para controle externo sem uma escolha explícita do operador.

## Further Notes

- A referência operacional atual do `agentic-recon` usa Claude Code como loop decisor em um ambiente isolado; o ARTEX está pinado como submódulo, mas seus workers e painel ainda não integram esse fluxo. Esta especificação descreve a integração desejada, não uma capacidade já observada naquele projeto.
- O `artex-mcp-server` atual oferece consulta e criação de tasks, mas não sessões de worker ou chamadas unitárias de tool. Seu token Bearer é uma credencial ampla de operador. A criação atual da task também tem defaults diferentes da postura restrita exigida aqui; o modo externo deve fixar e testar seus próprios valores.
- O servidor MCP atual usa stdio, anuncia uma revisão antiga do protocolo e processa as chamadas em série. A primeira tool de consulta da fila deve responder sem espera longa; polling bloqueante exigiria despacho concorrente, cancelamento e testes de ciclo de vida. A adoção de uma revisão nova do MCP requer implementar e testar sua negociação e seus contratos completos antes de anunciá-la.
- A primeira fatia implementável deve comprovar o circuito de uma chamada com tool fake, gate e atividade compartilhada antes de ampliar o catálogo. Isso reduz o risco de abrir um caminho de execução que contorne os hooks atuais.
- O ponto de teste confirmado para esta especificação é que o harness externo deve controlar cada chamada de tool do worker, e não somente delegar intents.
- O requisito adicional confirmado é usar os modelos acessíveis ao harness do operador para o agente principal e seus workers externos. A decisão seguinte do operador é usar **MCP como único contrato com todos os harnesses**; Codex e Claude Code são exemplos de clientes, não implementações especiais. O transporte MCP pode mudar sem mudar a semântica dos handles e tools. A [especificação de transporte MCP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports) não oferece uma forma genérica de iniciar um turno de inferência em um cliente ocioso, por isso a fila depende de consulta feita por um loop ativo do harness.

# XSSHunter Go Scanner

Uma ferramenta em Go para automatizar a coleta, validação e teste de
vulnerabilidades XSS em um domínio alvo.

## Funcionalidades

-   **Coleta de URLs**: Utiliza `gau` para obter URLs conhecidas do
    domínio.
-   **Validação de URLs**: Usa `httpx` para verificar URLs ativas.
-   **Descoberta de URLs adicionais**: Executa `katana` para encontrar
    mais URLs.
-   **Conversão de Encoding**: Converte arquivos para UTF-8 usando
    `iconv`.
-   **Filtragem de URLs com parâmetros**: Filtra URLs com parâmetros
    usando `uro` e `anew`.
-   **Parâmetros refletidos**: Identifica parâmetros refletidos com
    `Gxss`.
-   **Teste de XSS**: Executa `dalfox` para testar vulnerabilidades XSS.
-   **Notificações**: Envia notificações automáticas com `notify`
    durante cada etapa do processo.
-   **Proxy/Tor**: Suporte a conexões via proxy customizado ou Tor.

## Requisitos

Certifique-se de que as seguintes ferramentas estejam instaladas e
disponíveis no PATH:

-   [gau](https://github.com/lc/gau)
-   [httpx](https://github.com/projectdiscovery/httpx)
-   [katana](https://github.com/projectdiscovery/katana)
-   [iconv](https://www.gnu.org/software/libiconv/)
-   [uro](https://github.com/s0md3v/uro)
-   [Gxss](https://github.com/KathanP19/Gxss)
-   [dalfox](https://github.com/hahwul/dalfox)
-   [anew](https://github.com/tomnomnom/anew)
-   [notify](https://github.com/projectdiscovery/notify)

## Instalação

Clone o repositório e compile o binário:

``` bash
go build -o xsshunter main.go
```

## Uso

``` bash
./xsshunter -domain exemplo.com
```

### Flags Disponíveis

  -----------------------------------------------------------------------------
  Flag         Descrição                                          Default
  ------------ -------------------------------------------------- -------------
  -domain      Domínio alvo (ex: testphp.vulnweb.com)             Obrigatório

  -delay       Delay do Dalfox em ms                              1500

  -workers     Número de workers para Dalfox                      10

  -timeout     Timeout do Dalfox em segundos                      10

  -use-tor     Usar Tor padrão socks5://127.0.0.1:9050            false

  -proxy       Proxy personalizado (se fornecido, sobrescreve     ""
               -use-tor)                                          

  -ua          User-Agent personalizado para Dalfox               Navegador
                                                                  padrão

  -out         Diretório de saída para resultados                 resultados
  -----------------------------------------------------------------------------

## Estrutura de Saída

Os resultados são organizados no diretório `resultados/<domínio>` com os
seguintes arquivos:

-   `endpoints_raw.txt` -- URLs coletadas com gau
-   `endpoints_valid.txt` -- URLs válidas com httpx
-   `endpoints_katana.txt` -- URLs adicionais com katana
-   `endpoints_params.txt` -- URLs com parâmetros filtrados
-   `refletidos.txt` -- Parâmetros refletidos encontrados pelo Gxss
-   `xss_results.txt` -- Resultados do Dalfox

## Créditos

Ferramenta criada por **lupedsagaces**.
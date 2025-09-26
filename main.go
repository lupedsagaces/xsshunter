package main

import (
	"context"       // contexto para timeouts e cancelamento
	"flag"          // parsing de flags de linha de comando
	"fmt"           // formatação de strings e prints
	"os"            // operações com o sistema de arquivos e ambiente
	"os/exec"       // execução de comandos externos
	"path/filepath" // manipulação de caminhos de arquivos
	"strings"       // utilitários de string (escape de aspas)
	"time"          // controle de timeouts
)

func printBanner() {
	banner := `
-------------------------------	                                
     _  _ |_      ._ _|_  _  ._ 
 >< _> _> | | |_| | | |_ (/_ |  
				
 		By: lupedsagaces
-------------------------------		
	`
	fmt.Println(banner)
}

/*
	main é o ponto de entrada do programa.

// Ele parseia flags, prepara diretórios, configura proxy (se aplicável) e orquestra
// as ferramentas externas (gau, httpx, katana, iconv, uro, Gxss, dalfox, anew).
*/
func main() {
	printBanner()
	// define a flag -domain para especificar o domínio alvo (ex: testphp.vulnweb.com)
	domain := flag.String("domain", "", "domínio alvo (ex: testphp.vulnweb.com)")
	// flag para usar Tor padrão
	useTor := flag.Bool("use-tor", false, "usar Tor no padrão socks5://127.0.0.1:9050")
	// proxy personalizado; se fornecido sobrescreve -use-tor
	proxy := flag.String("proxy", "", "proxy personalizado (ex: socks5://127.0.0.1:9050). Se fornecido, sobrescreve -use-tor default")
	// User-Agent para dalfox
	ua := flag.String("ua", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.5845.188 Safari/537.36", "User-Agent para dalfox")
	// diretório base de saída para resultados
	outDir := flag.String("out", "resultados", "diretório de saída")
	// efetua o parse das flags
	flag.Parse()

	// se nenhum domínio foi passado, imprime uso e encerra
	if *domain == "" {
		fmt.Println("Uso: -domain <domínio>\nEx: -domain testphp.vulnweb.com")
		os.Exit(1)
	}

	// determina proxy efetivo: usa -proxy se fornecido, senão -use-tor ativa o socks5 padrão
	effectiveProxy := ""
	if *proxy != "" {
		effectiveProxy = *proxy
	} else if *useTor {
		effectiveProxy = "socks5://127.0.0.1:9050"
	}

	// cria o diretório base de saída: resultados/<domain>
	base := filepath.Join(*outDir, *domain)
	if err := os.MkdirAll(base, 0755); err != nil {
		fatal("criar diretório", err)
	}

	// contexto raiz para os comandos
	ctx := context.Background()

	// prepara ambiente a partir do ambiente atual
	env := os.Environ()
	// se proxy efetivo definido, exporta variáveis comuns para cobrir várias ferramentas CLI
	if effectiveProxy != "" {
		env = append(env, "ALL_PROXY="+effectiveProxy)   // ALL_PROXY para ferramentas que respeitam
		env = append(env, "all_proxy="+effectiveProxy)   // all_proxy minúsculo para compatibilidade
		env = append(env, "HTTP_PROXY="+effectiveProxy)  // HTTP_PROXY
		env = append(env, "http_proxy="+effectiveProxy)  // http_proxy
		env = append(env, "HTTPS_PROXY="+effectiveProxy) // HTTPS_PROXY
		env = append(env, "https_proxy="+effectiveProxy) // https_proxy
		// informa no stdout que proxy será usado
		fmt.Printf("[i] Usando proxy: %s\n", effectiveProxy)
	} else {
		// informa no stdout que não há proxy
		fmt.Println("[i] Sem proxy — conexão direta")
	}

	// envia notificação de início, usando notify semelhante ao gobotrecon
	// mensagem de início com o domínio
	notifyMsgStart := fmt.Sprintf("xsshunter: iniciando varredura no domínio %s", *domain)
	if err := runNotifyEnv(ctx, env, notifyMsgStart); err != nil {
		// não fatal: apenas logamos o erro
		fmt.Println("[!] aviso: falha ao enviar notify de início:", err)
	}

	// imprime informação de que vamos coletar URLs com gau
	fmt.Println("[+] 1) Coletando URLs com gau...")
	// caminho para arquivo raw de endpoints
	f1 := filepath.Join(base, "endpoints_raw.txt")
	// executa gau e escreve saída em f1 (env será usado para proxy)
	if err := runCmdToFileEnv(ctx, env, f1, "gau", "--blacklist", "ttf,woff,svg,png,jpg,jpeg,gif", *domain); err != nil {
		// apenas avisamos; mantemos a lógica original
		fmt.Println("[!] aviso: gau retornou erro:", err)
	}

	// informa que vamos validar URLs com httpx
	fmt.Println("[+] 2) Validando URLs com httpx...")
	// caminho para arquivo de endpoints validados
	f2Raw := filepath.Join(base, "endpoints_valid.txt")
	// pipe do f1 para httpx: usamos a função que fornece stdin e captura stdout em arquivo
	if err := pipeFileToCmdEnv(ctx, env, f1, f2Raw, "httpx", "-silent", "-t", "200"); err != nil {
		fmt.Println("[!] aviso: httpx retornou erro:", err)
	}

	// informa que vamos executar katana para encontrar mais URLs
	fmt.Println("[+] 3) Executando katana para encontrar mais URLs... (pode demorar)")
	// arquivo onde salvar saída do katana
	f3 := filepath.Join(base, "endpoints_katana.txt")
	// roda katana consumindo f2Raw e salvando em f3
	if err := pipeFileToCmdEnv(ctx, env, f2Raw, f3, "katana", "-silent", "-d", "5", "-f", "qurl"); err != nil {
		fmt.Println("[!] aviso: katana retornou erro:", err)
	}

	// informa que vamos converter para UTF-8 para evitar problemas de encoding
	fmt.Println("[+] 4) Convertendo txts para utf8...")
	// arquivos UTF-8 resultantes
	f3utf8 := filepath.Join(base, "endpoints_katana_utf8.txt")
	f2utf8 := filepath.Join(base, "endpoints_valid_utf8.txt")
	// tenta converter com iconv; se falhar, erro é ignorado (comportamento preservado)
	_ = runCmdToFileEnv(ctx, env, f3utf8, "iconv", "-f", "ISO-8859-1", "-t", "UTF-8", f3)
	_ = runCmdToFileEnv(ctx, env, f2utf8, "iconv", "-f", "ISO-8859-1", "-t", "UTF-8", f2Raw)

	// informa que vamos filtrar URLs que possuem parâmetros e concatenar listas
	fmt.Println("[+] 5) Filtrando URLs com parâmetros e unindo listas...")
	// arquivo final com parâmetros
	fParams := filepath.Join(base, "endpoints_params.txt")
	// concatena os dois arquivos utf8, passa por uro, filtra '=' e grava com anew para evitar duplicatas
	if err := concatAndFilterParamsEnv(ctx, env, []string{f3utf8, f2utf8}, fParams); err != nil {
		fmt.Println("[!] aviso: filtro de parâmetros retornou erro:", err)
	}

	// informa que vamos procurar parâmetros refletidos com Gxss
	fmt.Println("[+] 6) Procurando parâmetros refletidos com Gxss...")
	// arquivo com os refletidos
	fRef := filepath.Join(base, "refletidos.txt")
	// executa Gxss com cat fParams | Gxss -c 100 -p XSS e manda saída para fRef
	if err := runCmdToFileEnv(ctx, env, fRef, "bash", "-lc", "cat "+fParams+" | Gxss -c 100 -p XSS"); err != nil {
		fmt.Println("[!] aviso: Gxss retornou erro:", err)
	}

	// verifica se refletidos.txt existe e tem conteúdo
	info, err := os.Stat(fRef)
	// se não existir ou estiver vazio, notifica e encerra (comportamento original mantido)
	if err != nil || info.Size() == 0 {
		// log no stdout sobre ausência de parâmetros refletidos
		fmt.Println("[-] Nenhum parâmetro refletido encontrado. Encerrando.")
		// envia notify informando que nada foi encontrado
		notifyMsgNoRef := fmt.Sprintf("xsshunter: nenhum parâmetro refletido encontrado para %s", *domain)
		if err := runNotifyEnv(ctx, env, notifyMsgNoRef); err != nil {
			fmt.Println("[!] aviso: falha ao enviar notify de nenhum refletido:", err)
		}
		// encerra programa
		os.Exit(0)
	}

	// **Aqui limpamos linhas em branco antes do Dalfox**
	_ = runCmdEnv(ctx, env, "bash", "-lc", "sed -i '/^$/d' "+fRef)

	fmt.Println("[+] 7) Testando possíveis XSS com Dalfox...")
	fResult := filepath.Join(base, "xss_results.txt")
	dalfoxArgs := []string{
		"file", fRef,
		"--skip-bav",
		"--silence",
		"--user-agent", *ua,
		"--output", fResult,
	}
	if effectiveProxy != "" {
		dalfoxArgs = append(dalfoxArgs, "--proxy", effectiveProxy)
	}
	if err := runCmdEnv(ctx, env, "dalfox", dalfoxArgs...); err != nil {
		fmt.Println("[!] aviso: dalfox retornou erro:", err)
	}

	fmt.Printf("[+] Resultados salvos em: %s\n", fResult)
	if err := runCmdEnv(ctx, env, "bash", "-lc", "grep -i \"POC\" "+fResult+" || true"); err != nil {
	}

	// imprime caminho do arquivo de resultados
	fmt.Printf("[+] Resultados salvos em: %s\n", fResult)

	// tenta imprimir linhas com POC (grep com || true para evitar exit code não-zero)
	if err := runCmdEnv(ctx, env, "bash", "-lc", "grep -i \"POC\" "+fResult+" || true"); err != nil {
		// grep com || true não falha, mas caso algo aconteça, apenas logamos
	}

	// envia notify com resumo: indica que a varredura terminou e onde está o resultado
	notifyMsgDone := fmt.Sprintf("xsshunter: varredura finalizada para %s. Resultados: %s", *domain, fResult)

	// usaremos notify com -bulk quando enviarmos um arquivo longo? Aqui só enviamos a mensagem simples.
	if err := runNotifyEnv(ctx, env, notifyMsgDone); err != nil {
		fmt.Println("[!] aviso: falha ao enviar notify de finalização:", err)
	}

	notifyMsgFinish := fmt.Sprintf("xsshunter: Segue arquivo final do domínio %s", *domain)

	if err := runNotifyEnv(ctx, env, notifyMsgFinish); err != nil {
		fmt.Println("[!] aviso: falha ao enviar notify de finalização:", err)
	}

	// 2) enviar o arquivo inteiro
	if err := runNotifyFileEnv(ctx, env, fResult); err != nil {
		fmt.Println("[!] aviso: falha ao enviar arquivo completo via notify:", err)
	}
}

/*
	runCmdToFileEnv executa um comando com timeout e redireciona stdout/stderr para um arquivo.

// ctx: contexto base para cancelamento/timeouts
// env: slice com variáveis de ambiente (será aplicado ao comando)
// outPath: caminho do arquivo de saída (será criado/truncado)
// name: nome do binário/comando (ex: "gau")
// args: argumentos do comando
*/
func runCmdToFileEnv(ctx context.Context, env []string, outPath string, name string, args ...string) error {
	// cria um contexto com timeout de 15 minutos (evita travar indefinidamente)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel() // garante cancelamento do contexto ao sair
	// cria o comando com contexto para poder matar se passar do timeout
	cmd := exec.CommandContext(ctx, name, args...)
	// aplica as variáveis de ambiente
	cmd.Env = env
	// cria/abre o arquivo de saída
	outf, err := os.Create(outPath)
	if err != nil {
		return err
	}
	// garante fechamento do arquivo ao final
	defer outf.Close()
	// redireciona stdout e stderr para o arquivo
	cmd.Stdout = outf
	cmd.Stderr = outf
	// executa o comando e retorna o erro (se houver)
	return cmd.Run()
}

/*
	runCmdEnv executa um comando e conecta stdout/stderr ao stdout/stderr do processo atual.

// ctx: contexto base para cancelamento/timeouts
// env: slice com variáveis de ambiente
// name: comando (ex: "dalfox" ou "bash")
// args: argumentos do comando
*/
func runCmdEnv(ctx context.Context, env []string, name string, args ...string) error {
	// contexto com timeout de 30 minutos para comandos mais longos
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	// cria o comando com contexto
	cmd := exec.CommandContext(ctx, name, args...)
	// aplica variáveis de ambiente
	cmd.Env = env
	// direciona a saída do comando para o stdout do programa (para visibilidade)
	cmd.Stdout = os.Stdout
	// direciona stderr também para o stderr do programa
	cmd.Stderr = os.Stderr
	// executa e retorna erro (se houver)
	return cmd.Run()
}

// envia o conteúdo inteiro do arquivo via notify (útil quando quer tudo)
func runNotifyFileEnv(ctx context.Context, env []string, filePath string) error {
	// usamos cat 'file' | notify -silent
	cmd := fmt.Sprintf("cat '%s' | notify -silent -bulk|| true", filePath)
	return runCmdEnv(ctx, env, "bash", "-lc", cmd)
}

/*
	pipeFileToCmdEnv abre um arquivo como stdin para um comando e grava stdout/stderr em outPath.

// ctx: contexto para timeout
// env: ambiente para o comando
// inPath: arquivo que será aberto e colocado em stdin do comando
// outPath: arquivo que receberá a saída do comando
// name: comando a ser executado (ex: "httpx")
// args: argumentos do comando
*/
func pipeFileToCmdEnv(ctx context.Context, env []string, inPath string, outPath string, name string, args ...string) error {
	// contexto com timeout de 15 minutos
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	// abre arquivo de entrada (para ser usado como stdin)
	inF, err := os.Open(inPath)
	if err != nil {
		return err
	}
	// garante fechamento do arquivo de entrada
	defer inF.Close()
	// cria/abre arquivo de saída
	outF, err := os.Create(outPath)
	if err != nil {
		return err
	}
	// garante fechamento do arquivo de saída
	defer outF.Close()
	// cria o comando com contexto
	cmd := exec.CommandContext(ctx, name, args...)
	// aplica ambiente
	cmd.Env = env
	// conecta stdin do comando ao arquivo de entrada
	cmd.Stdin = inF
	// direciona stdout e stderr para o arquivo de saída
	cmd.Stdout = outF
	cmd.Stderr = outF
	// executa e retorna erro (se houver)
	return cmd.Run()
}

/*
	concatAndFilterParamsEnv concatena múltiplos arquivos, processa com uro, filtra por parametros e grava com anew.

// ctx: contexto base
// env: ambiente para os comandos
// inputs: lista de arquivos de entrada para concatenar
// outPath: arquivo final de saída
*/
func concatAndFilterParamsEnv(ctx context.Context, env []string, inputs []string, outPath string) error {
	// monta uma string com os caminhos dos arquivos separados por espaço
	cmdStr := ""
	for i, p := range inputs {
		if i > 0 {
			cmdStr += " "
		}
		cmdStr += p
	}
	// comando completo que concatena, passa por uro, filtra '=' e grava com anew para evitar duplicatas
	full := fmt.Sprintf("cat %s | uro | grep \"=\" | anew %s", cmdStr, outPath)
	// executa via runCmdEnv (mantendo env)
	return runCmdEnv(ctx, env, "bash", "-lc", full)
}

/*
	fatal imprime uma mensagem de erro formatada e encerra o programa com exit code 1.

// msg: texto explicativo
// err: erro subjacente
*/
func fatal(msg string, err error) {
	// imprime em stderr e encerra
	fmt.Fprintf(os.Stderr, "FATAL - %s: %v\n", msg, err)
	os.Exit(1)
}

/*
	runNotifyEnv envia uma notificação usando o comando notify e o ambiente fornecido.

// Ele simplesmente executa: echo 'mensagem' | notify
// ctx: contexto para timeout/cancelamento
// env: ambiente (variáveis como proxy serão preservadas)
// message: mensagem a ser enviada (será escapada adequadamente)
*/
func runNotifyEnv(ctx context.Context, env []string, message string) error {
	// escapamos apóstrofos simples na mensagem para evitar quebra do literal em bash
	escaped := escapeSingleQuotes(message)
	// construímos o comando que irá rodar via bash -lc
	cmd := fmt.Sprintf("echo '%s' | notify -silent", escaped)
	// usamos runCmdEnv para executar com o mesmo env (timeout padrão dentro da função)
	return runCmdEnv(ctx, env, "bash", "-lc", cmd)
}

/*
	escapeSingleQuotes substitui ' por '"'"' para permitir inclusão segura

// de strings com apóstrofos dentro de um literal entre aspas simples em bash.
// Exemplo: don't -> don'"'"'t
*/
func escapeSingleQuotes(s string) string {
	// strings.ReplaceAll é usado para trocar cada ocorrência de ' pela sequência adequada
	return strings.ReplaceAll(s, "'", `'"'"'`)
}

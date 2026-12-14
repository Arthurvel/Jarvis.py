# Jarvis.py — Scanner Dinâmico de Segurança Web

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![Dependências](https://img.shields.io/badge/depend%C3%AAncias-requests-green)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-lightgrey)

Scanner **DAST** (*Dynamic Application Security Testing*) escrito em Python. Ele percorre uma
aplicação web **em execução**, descobre os pontos de entrada (parâmetros de URL e campos de
formulário) e testa as principais classes de vulnerabilidade, gerando um relatório por severidade
no terminal e em **JSON**.

Mantém **sessão autenticada** (login automático), funciona com uma **única dependência** (`requests`)
e, opcionalmente, integra ferramentas externas (`sqlmap`, `nuclei`, `nikto`).

> ⚠️ **Uso autorizado apenas.** Esta ferramenta envia *payloads* de ataque ao alvo. Utilize-a
> somente em sistemas de sua propriedade ou para os quais você tem **permissão explícita por
> escrito**. O uso indevido é de responsabilidade exclusiva do usuário.

---

## ✨ Funcionalidades

**Testes ativos de injeção**
- SQL Injection — *error-based*, *boolean-based* e *time-based blind* (`--time-based`)
- Cross-Site Scripting (XSS) refletido
- Path Traversal / LFI
- Injeção de comando do sistema operacional
- SSTI (*Server-Side Template Injection*)
- Open Redirect

**Verificações passivas e de configuração**
- Cabeçalhos de segurança ausentes (HSTS, CSP, X-Frame-Options, X-Content-Type-Options…)
- *Flags* de cookies (Secure, HttpOnly, SameSite) e política de CORS
- Divulgação de versão no *banner* do servidor e métodos HTTP perigosos
- Arquivos/diretórios sensíveis expostos (`.git`, `.env`, *backups*, `phpinfo`, etc.)

**Recursos**
- *Crawler* próprio (busca em largura, profundidade e limite configuráveis)
- **Login automático** com coleta de cookie de sessão e tokens CSRF
- Controles de escopo: exclusão de caminhos por regex, atraso entre requisições, limite de tempo
- Relatório em console (colorido por severidade) e em JSON
- Integração opcional com **sqlmap**, **nuclei** e **nikto**

---

## 📋 Requisitos

- **Python 3.8+**
- **`requests`** (única dependência obrigatória; traz o `urllib3`)
- *Opcional:* `sqlmap`, `nuclei`, `nikto` — só se usar as flags correspondentes

---

## 🔧 Instalação

```bash
git clone https://github.com/<usuario>/<repo>.git
cd <repo>

# (opcional) ambiente virtual
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

pip install requests
```

Ferramentas externas opcionais (Debian/Ubuntu/Kali):

```bash
sudo apt install sqlmap nikto
# nuclei: https://github.com/projectdiscovery/nuclei
```

Se uma ferramenta externa não estiver instalada, o scanner a ignora e segue.

---

## 🚀 Uso

**Varredura básica**
```bash
python3 Darvis.py https://alvo.exemplo.com
```

**Com profundidade, limite de páginas e relatório JSON**
```bash
python3 Jarvis.py https://alvo.exemplo.com -d 3 -m 100 -o relatorio.json
```

**Aplicação com login** (mantém a sessão autenticada durante toda a varredura)
```bash
python3 Jarvis.py "https://alvo.exemplo.com" -k \
  --login "https://alvo.exemplo.com/login.php|usuario=admin&senha=secreta" \
  -x "logout|excluir|deletar" \
  --max-time 1800 -o relatorio.json
```

**Com ferramentas externas**
```bash
python3 Jarvis.py https://alvo.exemplo.com --sqlmap --nuclei --nikto
```

**Modo rápido** (só testes de alto sinal, limite de 120 s)
```bash
python3 Jarvis.py https://alvo.exemplo.com --quick
```

---

## ⚙️ Opções principais

| Flag | Descrição |
|---|---|
| `-d, --depth` | Profundidade do *crawler* (padrão: 2) |
| `-m, --max-pages` | Máximo de páginas visitadas (padrão: 50) |
| `--login "URL\|campo=valor&..."` | Login automático (cookie de sessão + tokens CSRF) |
| `-c, --cookie` | Usar um cookie de sessão existente |
| `-x, --exclude` | Regex de URLs a **não** visitar (ex.: `logout`, exclusões) |
| `-k, --insecure` | Ignorar erro de certificado TLS |
| `--time-based` | Ativar SQLi baseada em tempo (mais lento) |
| `--quick` | Modo rápido (alto sinal; limite de 120 s) |
| `--max-time SEG` | Tempo total máximo da varredura |
| `--delay` | Atraso entre requisições |
| `--proxy` | Encaminhar o tráfego por um proxy (Burp/ZAP) |
| `--skip sqli xss ...` | Pular testes específicos |
| `--sqlmap / --nuclei / --nikto` | Rodar também a ferramenta externa |
| `-o, --output` | Salvar o relatório em JSON |
| `-y, --yes` | Confirmar a autorização sem perguntar |
| `-v, --verbose` | Saída detalhada |

Lista completa: `python3 Jarvis.py -h`

---

## 🔎 Como funciona

1. **Autenticação** (se `--login`) — faz login e guarda o cookie de sessão
2. **Teste de conexão** com o alvo
3. ***Crawling*** — percorre a aplicação e coleta os pontos de injeção
4. **Verificações passivas** — cabeçalhos, cookies, CORS, *banner*
5. **Arquivos sensíveis** — procura caminhos expostos por engano
6. **Testes ativos de injeção** — aplica os *payloads* a cada ponto
7. **Ferramentas externas** (se habilitadas) e **relatório final**

---

## 📄 Saída

- **Terminal:** achados coloridos por severidade (CRÍTICA, ALTA, MÉDIA, BAIXA, INFO) e um resumo.
- **JSON** (`-o`): alvo, data, páginas visitadas, resumo e lista de achados (severidade, tipo, URL,
  parâmetro, método, *payload* e evidência).
- **Código de saída:** `1` se houver achado CRÍTICO/ALTO · `0` caso contrário · `2` se o alvo ficou inacessível.

<details>
<summary>Exemplo de resumo</summary>

```
======================================================================
 RELATÓRIO FINAL - https://alvo.exemplo.com/
======================================================================
 Duração: 1311.3s | Páginas: 113 | Pontos de injeção: 84
 CRÍTICA: 0 | ALTA: 0 | MÉDIA: 1 | BAIXA: 1 | INFO: 1
```
</details>

---

## 🧰 Tecnologias

Biblioteca padrão do Python (`argparse`, `urllib.parse`, `html.parser`, `re`, `json`,
`dataclasses`, `collections`, `subprocess`) + **`requests`/`urllib3`** para o HTTP. O *crawler*
é próprio, sem dependências de parsing externas.

---

## 📚 Contexto acadêmico

Ferramenta desenvolvida como parte de um Trabalho de Conclusão de Curso sobre avaliação e
automação da análise de vulnerabilidades em aplicações web (SAST e DAST em *pipelines* CI/CD),
aplicada ao sistema livre **WeGIA**.

---

## ⚖️ Licença

Distribuído sob a licença MIT. Veja o arquivo `LICENSE`.

## 🛡️ Aviso legal

Este projeto é destinado a testes de segurança **autorizados** e a fins educacionais. Os autores
não se responsabilizam por qualquer uso indevido ou dano causado por esta ferramenta.

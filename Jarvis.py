#!/usr/bin/env python3
"""
DAST.py - Scanner dinâmico de segurança de aplicações web (DAST)

Uso:
    python3 DAST.py https://alvo.exemplo.com
    python3 DAST.py https://alvo.exemplo.com --depth 3 --max-pages 100 -o relatorio.json
    python3 DAST.py https://alvo.exemplo.com --sqlmap --nuclei --nikto

Verificações nativas:
    - SQL Injection (error-based, boolean-based e, opcionalmente, time-based)
    - XSS refletido
    - Path Traversal / LFI
    - Command Injection
    - SSTI (Server-Side Template Injection)
    - Open Redirect
    - Cabeçalhos de segurança ausentes, flags de cookies, CORS, banner do servidor
    - Arquivos/diretórios sensíveis expostos (.git, .env, backups, etc.)

Ferramentas externas (se instaladas): sqlmap, nuclei, nikto.

AVISO: use somente em sistemas para os quais você tem autorização explícita.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
import uuid
from collections import deque
from dataclasses import dataclass, field, asdict
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --------------------------------------------------------------------------- #
# Cores para o terminal
# --------------------------------------------------------------------------- #
class C:
    R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"; B = "\033[94m"
    M = "\033[95m"; CY = "\033[96m"; W = "\033[97m"; BOLD = "\033[1m"; END = "\033[0m"

SEV_COLOR = {"CRÍTICA": C.R + C.BOLD, "ALTA": C.R, "MÉDIA": C.Y, "BAIXA": C.B, "INFO": C.CY}
SEV_ORDER = ["CRÍTICA", "ALTA", "MÉDIA", "BAIXA", "INFO"]


def log(msg, color=C.W):
    print(f"{color}{msg}{C.END}", flush=True)


class TargetUnreachable(Exception):
    pass


class TimeBudgetExceeded(Exception):
    pass


# --------------------------------------------------------------------------- #
# Modelos
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    severity: str
    vuln: str
    url: str
    param: str = ""
    method: str = "GET"
    payload: str = ""
    evidence: str = ""


@dataclass
class InjectionPoint:
    """Um ponto onde podemos injetar: parâmetro de URL ou campo de formulário."""
    url: str
    method: str                     # GET ou POST
    params: dict = field(default_factory=dict)
    source: str = "query"           # query | form

    def key(self):
        return (self.url, self.method, tuple(sorted(self.params)))


# --------------------------------------------------------------------------- #
# Parser HTML (sem dependências externas)
# --------------------------------------------------------------------------- #
class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = set()
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("a", "link", "area") and a.get("href"):
            self.links.add(a["href"])
        elif tag in ("script", "iframe", "frame") and a.get("src"):
            self.links.add(a["src"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""),
                          "method": (a.get("method") or "GET").upper(),
                          "inputs": {}}
        elif tag in ("input", "textarea", "select") and self._form is not None:
            name = a.get("name")
            if name:
                itype = (a.get("type") or "text").lower()
                if itype in ("submit", "button", "image", "reset", "file"):
                    value = a.get("value", "")
                else:
                    value = a.get("value") or "test"
                self._form["inputs"][name] = value

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


# --------------------------------------------------------------------------- #
# Payloads e assinaturas
# --------------------------------------------------------------------------- #
SQL_ERRORS = [
    r"SQL syntax.*MySQL", r"Warning.*mysql_", r"MySqlException", r"valid MySQL result",
    r"check the manual that corresponds to your (MySQL|MariaDB) server version",
    r"PostgreSQL.*ERROR", r"Warning.*\Wpg_", r"valid PostgreSQL result", r"Npgsql\.",
    r"PG::SyntaxError", r"org\.postgresql\.util\.PSQLException",
    r"Driver.* SQL[\-\_\ ]*Server", r"OLE DB.* SQL Server", r"\bSQL Server[^&<]+Driver",
    r"Unclosed quotation mark after the character string", r"Microsoft SQL Native Client",
    r"\bORA-\d{5}", r"Oracle error", r"Oracle.*Driver", r"quoted string not properly terminated",
    r"SQLite/JDBCDriver", r"SQLite\.Exception", r"System\.Data\.SQLite\.SQLiteException",
    r"sqlite3\.OperationalError", r"SQLITE_ERROR", r"near \".*\": syntax error",
    r"unrecognized token:", r"SQLSTATE\[", r"java\.sql\.SQLException",
    r"You have an error in your SQL syntax", r"supplied argument is not a valid",
]
SQL_ERROR_RE = re.compile("|".join(SQL_ERRORS), re.IGNORECASE)

SQLI_ERROR_PAYLOADS = ["'", "\"", "')", "';", "\\", "' OR '1", "1'\""]

SQLI_BOOLEAN_PAIRS = [
    ("' AND '1'='1", "' AND '1'='2"),
    (" AND 1=1", " AND 1=2"),
    ("\" AND \"1\"=\"1", "\" AND \"1\"=\"2"),
    ("' AND 1=1-- -", "' AND 1=2-- -"),
]

SQLI_TIME_PAYLOADS = [
    "' AND SLEEP({t})-- -", "\" AND SLEEP({t})-- -", " AND SLEEP({t})",
    "'; WAITFOR DELAY '0:0:{t}'--", "' AND pg_sleep({t})-- -", "'||pg_sleep({t})-- -",
]

XSS_TEMPLATES = [
    "<script>alert('{m}')</script>",
    "\"><svg/onload=alert('{m}')>",
    "'><img src=x onerror=alert('{m}')>",
    "javascript:alert('{m}')",
    "\" autofocus onfocus=alert('{m}') x=\"",
]

TRAVERSAL_PAYLOADS = [
    "../../../../../../../../etc/passwd",
    "....//....//....//....//....//....//etc/passwd",
    "..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/etc/passwd",
    "..\\..\\..\\..\\..\\..\\windows\\win.ini",
    "php://filter/convert.base64-encode/resource=index.php",
]
TRAVERSAL_RE = re.compile(r"root:[x*]?:0:0:|\[fonts\]|\[extensions\]|^PD9waH", re.MULTILINE)

CMDI_PAYLOADS = [";id", "|id", "`id`", "$(id)", "&& id", "\nid", "| type C:\\windows\\win.ini"]
CMDI_RE = re.compile(r"uid=\d+\(\w+\)\s+gid=\d+|\[fonts\]")

SSTI_PAYLOADS = ["{{7191*7}}", "${7191*7}", "<%= 7191*7 %>", "#{7191*7}", "{{7191*'7'}}"]
SSTI_EXPECTED = "50337"

REDIRECT_PARAMS = {"url", "next", "redirect", "redirect_uri", "redirect_url", "return",
                   "returnurl", "return_url", "returnto", "goto", "dest", "destination",
                   "continue", "target", "redir", "r", "u", "link", "forward", "out", "view"}
REDIRECT_TARGET = "https://example.org/dast-redirect-check"

SECURITY_HEADERS = {
    "Content-Security-Policy": ("MÉDIA", "Ausência de CSP facilita exploração de XSS"),
    "Strict-Transport-Security": ("MÉDIA", "Sem HSTS: possível downgrade para HTTP"),
    "X-Frame-Options": ("BAIXA", "Sem proteção contra clickjacking"),
    "X-Content-Type-Options": ("BAIXA", "Sem 'nosniff': MIME sniffing permitido"),
    "Referrer-Policy": ("INFO", "Referrer-Policy não definido"),
    "Permissions-Policy": ("INFO", "Permissions-Policy não definido"),
}

SENSITIVE_PATHS = [
    (".git/HEAD", r"ref: refs/", "ALTA"),
    (".git/config", r"\[core\]", "ALTA"),
    (".env", r"(?i)(APP_KEY|DB_PASSWORD|SECRET|API_KEY|DATABASE_URL)\s*=", "CRÍTICA"),
    (".svn/entries", r"^\d+\s*$|dir", "ALTA"),
    (".hg/hgrc", r"\[paths\]", "ALTA"),
    (".DS_Store", r"Bud1", "BAIXA"),
    ("wp-config.php.bak", r"DB_PASSWORD", "CRÍTICA"),
    ("config.php.bak", r"(?i)password", "CRÍTICA"),
    ("backup.sql", r"(?i)(CREATE TABLE|INSERT INTO)", "CRÍTICA"),
    ("dump.sql", r"(?i)(CREATE TABLE|INSERT INTO)", "CRÍTICA"),
    ("database.sql", r"(?i)(CREATE TABLE|INSERT INTO)", "CRÍTICA"),
    ("phpinfo.php", r"PHP Version", "MÉDIA"),
    ("info.php", r"PHP Version", "MÉDIA"),
    ("server-status", r"Apache Server Status", "MÉDIA"),
    ("server-info", r"Apache Server Information", "MÉDIA"),
    (".htaccess", r"(?i)(RewriteEngine|Deny from|Require)", "BAIXA"),
    (".htpasswd", r"^\w+:\$?", "ALTA"),
    ("web.config", r"<configuration", "MÉDIA"),
    ("composer.json", r"\"require\"", "INFO"),
    ("package.json", r"\"dependencies\"", "INFO"),
    ("docker-compose.yml", r"(?i)services:", "MÉDIA"),
    ("actuator/env", r"propertySources|activeProfiles", "ALTA"),
    ("actuator/heapdump", None, "CRÍTICA"),
    ("swagger.json", r"\"swagger\"|\"openapi\"", "INFO"),
    ("api-docs", r"\"swagger\"|\"openapi\"", "INFO"),
    ("graphql", r"(?i)graphql|\"errors\"", "INFO"),
    ("adminer.php", r"(?i)adminer", "MÉDIA"),
    ("phpmyadmin/", r"(?i)phpmyadmin", "MÉDIA"),
    ("robots.txt", r"(?i)disallow", "INFO"),
    ("crossdomain.xml", r"allow-access-from domain=\"\*\"", "BAIXA"),
]


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #
class DASTScanner:
    def __init__(self, target, args):
        self.target = target.rstrip("/") + "/" if urlparse(target).path in ("", "/") else target
        self.base = urlparse(target)
        self.args = args
        self.findings = []
        self._seen_findings = set()
        self.visited = set()
        self.points = {}
        self.errors = 0
        pattern = "|".join(["logout|logoff|signout|sair"] + (args.exclude or []))
        self.exclude_re = re.compile(pattern, re.IGNORECASE)
        self.consecutive_errors = 0
        self.deadline = None

        self.s = requests.Session()
        self.s.verify = not args.insecure
        self.s.headers.update({"User-Agent": args.user_agent})
        for h in args.header or []:
            k, _, v = h.partition(":")
            self.s.headers[k.strip()] = v.strip()
        if args.cookie:
            self.s.headers["Cookie"] = args.cookie
        if args.proxy:
            self.s.proxies = {"http": args.proxy, "https": args.proxy}

    # ------------------------------ util ----------------------------------- #
    def req(self, method, url, params=None, data=None, allow_redirects=True, timeout=None):
        if self.deadline and time.time() > self.deadline:
            raise TimeBudgetExceeded()
        if self.args.delay:
            time.sleep(self.args.delay)
        try:
            resp = self.s.request(method, url, params=params, data=data,
                                  timeout=timeout or self.args.timeout,
                                  allow_redirects=allow_redirects)
        except requests.RequestException as e:
            self.errors += 1
            self.consecutive_errors += 1
            log(f"   [!] falha em {method} {url}: {type(e).__name__}", C.Y)
            if self.consecutive_errors >= self.args.max_errors:
                raise TargetUnreachable(
                    f"{self.consecutive_errors} falhas de conexão seguidas - o alvo parou de responder "
                    f"(último erro: {e})")
            return None
        else:
            self.consecutive_errors = 0
            return resp

    def send(self, point, param, value, **kw):
        """Envia o ponto de injeção substituindo `param` por `value`."""
        params = dict(point.params)
        params[param] = value
        if point.method == "GET":
            return self.req("GET", point.url, params=params, **kw)
        return self.req("POST", point.url, data=params, **kw)

    def add(self, f: Finding):
        k = (f.vuln, f.url, f.param, f.method)
        if k in self._seen_findings:
            return
        self._seen_findings.add(k)
        self.findings.append(f)
        col = SEV_COLOR.get(f.severity, C.W)
        where = f" [{f.method} {f.param}]" if f.param else ""
        log(f"   {col}[{f.severity}]{C.END} {f.vuln} -> {f.url}{where}")
        if f.payload:
            log(f"        payload : {f.payload}", C.M)
        if f.evidence:
            log(f"        evidência: {f.evidence[:160]}", C.M)

    def in_scope(self, url):
        p = urlparse(url)
        if p.scheme not in ("http", "https") or p.netloc != self.base.netloc:
            return False
        return not (self.exclude_re and self.exclude_re.search(url))

    # ------------------------------ crawler -------------------------------- #
    def crawl(self):
        log(f"\n{C.BOLD}[1] Crawling (profundidade {self.args.depth}, máx {self.args.max_pages} páginas){C.END}", C.G)
        queue = deque([(self.target, 0)])
        static = re.compile(r"\.(png|jpe?g|gif|svg|ico|css|js|mjs|map|woff2?|ttf|eot|pdf|zip|gz|mp4|mp3|webp)$", re.I)

        while queue and len(self.visited) < self.args.max_pages:
            url, depth = queue.popleft()
            url = url.split("#")[0]
            if url in self.visited or not self.in_scope(url) or static.search(urlparse(url).path):
                continue
            self.visited.add(url)
            r = self.req("GET", url)
            if r is None:
                continue
            log(f"   [{len(self.visited)}/{self.args.max_pages}] {r.status_code} {url}", C.CY)

            self._register_query_point(url)
            if r.url != url and self.in_scope(r.url):
                self._register_query_point(r.url)

            if "html" not in r.headers.get("Content-Type", ""):
                continue
            parser = PageParser()
            try:
                parser.feed(r.text)
            except Exception:
                continue

            for form in parser.forms:
                action = urljoin(r.url, form["action"]) if form["action"] else r.url
                if not self.in_scope(action) or not form["inputs"]:
                    continue
                action_clean = action.split("?")[0]
                params = dict(form["inputs"])
                if form["method"] == "GET":
                    params.update({k: v[0] for k, v in parse_qs(urlparse(action).query).items()})
                pt = InjectionPoint(action_clean if form["method"] == "GET" else action,
                                    form["method"], params, "form")
                self.points.setdefault(pt.key(), pt)

            if depth < self.args.depth:
                for link in parser.links:
                    full = urljoin(r.url, link).split("#")[0]
                    if self.in_scope(full) and full not in self.visited:
                        queue.append((full, depth + 1))

        log(f"   Páginas visitadas: {len(self.visited)} | Pontos de injeção: {len(self.points)}", C.G)
        for pt in self.points.values():
            log(f"     - {pt.method} {pt.url}  params={list(pt.params)}", C.CY)

        login_only = all(re.search(r"login|signin|entrar|auth", pt.url, re.I) for pt in self.points.values())
        if self.points and login_only and not self.args.cookie:
            log("   AVISO: só encontrei formulário(s) de login. A aplicação exige autenticação.", C.Y)
            log("          Faça login, copie o cookie de sessão e rode de novo com -c \"PHPSESSID=...\".", C.Y)

    def _register_query_point(self, url):
        p = urlparse(url)
        if not p.query:
            return
        params = {k: v[0] for k, v in parse_qs(p.query, keep_blank_values=True).items()}
        base = urlunparse((p.scheme, p.netloc, p.path, "", "", ""))
        pt = InjectionPoint(base, "GET", params, "query")
        self.points.setdefault(pt.key(), pt)

    # --------------------------- checagens passivas ------------------------ #
    def passive_checks(self):
        log(f"\n{C.BOLD}[2] Verificações passivas (headers, cookies, TLS, CORS){C.END}", C.G)
        r = self.req("GET", self.target)
        if r is None:
            log("   Alvo inacessível.", C.R)
            return
        h = {k.lower(): v for k, v in r.headers.items()}

        for name, (sev, desc) in SECURITY_HEADERS.items():
            if name == "Strict-Transport-Security" and self.base.scheme != "https":
                continue
            if name.lower() not in h:
                self.add(Finding(sev, f"Header ausente: {name}", r.url, evidence=desc))

        for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
            if name in h and re.search(r"\d", h[name]):
                self.add(Finding("BAIXA", "Divulgação de versão no banner", r.url,
                                 evidence=f"{name}: {h[name]}"))

        if self.base.scheme == "http":
            self.add(Finding("MÉDIA", "Site servido sem HTTPS", r.url))

        for c in r.cookies:
            problems = []
            if not c.secure and self.base.scheme == "https":
                problems.append("sem Secure")
            if not c.has_nonstandard_attr("HttpOnly") and not c.has_nonstandard_attr("httponly"):
                problems.append("sem HttpOnly")
            raw = ",".join(r.raw.headers.getlist("Set-Cookie")) if hasattr(r.raw.headers, "getlist") else ""
            if "samesite" not in raw.lower():
                problems.append("sem SameSite")
            if problems:
                self.add(Finding("BAIXA", "Cookie com flags inseguras", r.url, param=c.name,
                                 evidence=", ".join(problems)))

        # CORS
        evil = "https://evil-dast-check.example"
        try:
            rc = self.s.get(self.target, headers={"Origin": evil}, timeout=self.args.timeout)
        except requests.RequestException:
            rc = None
        if rc is not None:
            acao = rc.headers.get("Access-Control-Allow-Origin", "")
            acac = rc.headers.get("Access-Control-Allow-Credentials", "").lower()
            if acao == evil:
                sev = "ALTA" if acac == "true" else "MÉDIA"
                self.add(Finding(sev, "CORS reflete Origin arbitrária", rc.url,
                                 evidence=f"ACAO: {acao} | ACAC: {acac or 'n/a'}"))
            elif acao == "*":
                self.add(Finding("BAIXA", "CORS com wildcard (*)", rc.url, evidence="ACAO: *"))

        # Métodos HTTP perigosos
        ro = self.req("OPTIONS", self.target)
        if ro is not None:
            allow = ro.headers.get("Allow", "") + ro.headers.get("Access-Control-Allow-Methods", "")
            risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT") if m in allow.upper()]
            if risky:
                self.add(Finding("BAIXA", "Métodos HTTP potencialmente perigosos habilitados",
                                 self.target, evidence=f"Allow: {allow}"))

    # ------------------------- arquivos sensíveis -------------------------- #
    def sensitive_files(self):
        log(f"\n{C.BOLD}[3] Procurando arquivos/diretórios sensíveis{C.END}", C.G)
        root = f"{self.base.scheme}://{self.base.netloc}/"
        # baseline para detectar "soft 404"
        rnd = self.req("GET", urljoin(root, f"dast-{uuid.uuid4().hex}.txt"))
        soft404_len = len(rnd.content) if rnd is not None and rnd.status_code == 200 else None

        for path, pattern, sev in SENSITIVE_PATHS:
            url = urljoin(root, path)
            r = self.req("GET", url, allow_redirects=False)
            if r is None or r.status_code != 200:
                continue
            if soft404_len is not None and abs(len(r.content) - soft404_len) < 50:
                continue
            if pattern is None:
                if len(r.content) > 1000:
                    self.add(Finding(sev, "Arquivo sensível exposto", url,
                                     evidence=f"{len(r.content)} bytes"))
                continue
            m = re.search(pattern, r.text[:20000], re.MULTILINE)
            if m:
                self.add(Finding(sev, "Arquivo sensível exposto", url, evidence=m.group(0)))

    # ------------------------------ SQLi ----------------------------------- #
    def check_sqli(self, pt, param):
        orig = pt.params.get(param, "")
        base = self.send(pt, param, orig)
        if base is None:
            return
        base_err = bool(SQL_ERROR_RE.search(base.text))

        # 1) Error-based
        for p in SQLI_ERROR_PAYLOADS:
            r = self.send(pt, param, f"{orig}{p}")
            if r is None:
                continue
            m = SQL_ERROR_RE.search(r.text)
            if m and not base_err:
                self.add(Finding("CRÍTICA", "SQL Injection (error-based)", pt.url, param,
                                 pt.method, f"{orig}{p}", m.group(0)))
                return

        if self.args.quick:
            return  # modo rápido: só error-based

        # 2) Boolean-based
        def norm(t):
            return re.sub(r"\s+", " ", t.replace(orig, "")) if orig else t

        base_n = norm(base.text)
        for true_p, false_p in SQLI_BOOLEAN_PAIRS:
            rt = self.send(pt, param, f"{orig}{true_p}")
            rf = self.send(pt, param, f"{orig}{false_p}")
            if rt is None or rf is None:
                continue
            t_n, f_n = norm(rt.text).replace(true_p, ""), norm(rf.text).replace(false_p, "")
            same_as_base = abs(len(t_n) - len(base_n)) <= max(10, len(base_n) * 0.02)
            differs = abs(len(t_n) - len(f_n)) > max(20, len(t_n) * 0.05) or rt.status_code != rf.status_code
            if same_as_base and differs:
                # confirma repetindo
                rt2 = self.send(pt, param, f"{orig}{true_p}")
                rf2 = self.send(pt, param, f"{orig}{false_p}")
                if rt2 is not None and rf2 is not None and \
                        abs(len(rt2.text) - len(rt.text)) < 10 and abs(len(rf2.text) - len(rf.text)) < 10:
                    self.add(Finding("CRÍTICA", "SQL Injection (boolean-based)", pt.url, param,
                                     pt.method, f"{true_p}  vs  {false_p}",
                                     f"tamanho TRUE={len(rt.text)} FALSE={len(rf.text)} BASE={len(base.text)}"))
                    return

        # 3) Time-based (opcional, mais lento)
        if self.args.time_based:
            t = self.args.sleep
            t0 = time.time(); self.send(pt, param, orig); baseline = time.time() - t0
            for p in SQLI_TIME_PAYLOADS:
                payload = orig + p.format(t=t)
                t0 = time.time()
                r = self.send(pt, param, payload, timeout=self.args.timeout + t + 5)
                elapsed = time.time() - t0
                if r is not None and elapsed >= t + baseline * 0.8 and elapsed >= t:
                    # confirma com sleep 0
                    t0 = time.time(); self.send(pt, param, orig + p.format(t=0)); e0 = time.time() - t0
                    if e0 < t:
                        self.add(Finding("CRÍTICA", "SQL Injection (time-based blind)", pt.url, param,
                                         pt.method, payload, f"atraso {elapsed:.1f}s vs {e0:.1f}s"))
                        return

    # ------------------------------ XSS ------------------------------------ #
    def check_xss(self, pt, param):
        for tpl in XSS_TEMPLATES:
            marker = "dast" + uuid.uuid4().hex[:8]
            payload = tpl.format(m=marker)
            r = self.send(pt, param, payload)
            if r is None:
                continue
            ctype = r.headers.get("Content-Type", "")
            if payload in r.text and ("html" in ctype or not ctype):
                self.add(Finding("ALTA", "Cross-Site Scripting (XSS refletido)", pt.url, param,
                                 pt.method, payload, "payload refletido sem codificação"))
                return
        # reflexão parcial: caracteres especiais não escapados
        marker = "dast" + uuid.uuid4().hex[:8]
        r = self.send(pt, param, f"{marker}<\"'>")
        if r is not None and f"{marker}<\"'>" in r.text and "html" in r.headers.get("Content-Type", ""):
            self.add(Finding("MÉDIA", "Possível XSS (caracteres < \" ' > refletidos sem escape)",
                             pt.url, param, pt.method, f"{marker}<\"'>"))

    # -------------------------- Path traversal ----------------------------- #
    def check_traversal(self, pt, param):
        for p in TRAVERSAL_PAYLOADS:
            r = self.send(pt, param, p)
            if r is None:
                continue
            m = TRAVERSAL_RE.search(r.text)
            if m:
                self.add(Finding("CRÍTICA", "Path Traversal / LFI", pt.url, param, pt.method, p, m.group(0)))
                return

    # -------------------------- Command injection -------------------------- #
    def check_cmdi(self, pt, param):
        orig = pt.params.get(param, "")
        base = self.send(pt, param, orig)
        if base is not None and CMDI_RE.search(base.text):
            return
        for p in CMDI_PAYLOADS:
            r = self.send(pt, param, orig + p)
            if r is None:
                continue
            m = CMDI_RE.search(r.text)
            if m:
                self.add(Finding("CRÍTICA", "Command Injection (OS)", pt.url, param, pt.method,
                                 orig + p, m.group(0)))
                return

    # ------------------------------ SSTI ----------------------------------- #
    def check_ssti(self, pt, param):
        base = self.send(pt, param, "abc")
        if base is not None and SSTI_EXPECTED in base.text:
            return
        for p in SSTI_PAYLOADS:
            r = self.send(pt, param, p)
            if r is not None and SSTI_EXPECTED in r.text and p not in r.text:
                self.add(Finding("CRÍTICA", "Server-Side Template Injection (SSTI)", pt.url, param,
                                 pt.method, p, f"expressão avaliada -> {SSTI_EXPECTED}"))
                return

    # --------------------------- Open redirect ----------------------------- #
    def check_redirect(self, pt, param):
        if param.lower() not in REDIRECT_PARAMS and not re.match(r"https?://", str(pt.params.get(param, ""))):
            return
        for p in (REDIRECT_TARGET, "//example.org/dast-redirect-check", "/\\example.org/dast-redirect-check"):
            r = self.send(pt, param, p, allow_redirects=False)
            if r is None:
                continue
            loc = r.headers.get("Location", "")
            if r.status_code in (301, 302, 303, 307, 308) and "example.org" in urlparse(urljoin(pt.url, loc)).netloc:
                self.add(Finding("MÉDIA", "Open Redirect", pt.url, param, pt.method, p, f"Location: {loc}"))
                return

    # ---------------------------- orquestração ----------------------------- #
    def active_checks(self):
        log(f"\n{C.BOLD}[4] Testes ativos de injeção{C.END}", C.G)
        if not self.points:
            log("   Nenhum parâmetro/formulário encontrado. Dica: passe uma URL com parâmetros, "
                "ex: https://alvo/pagina?id=1", C.Y)
            return
        checks = {
            "sqli": self.check_sqli, "xss": self.check_xss, "lfi": self.check_traversal,
            "cmdi": self.check_cmdi, "ssti": self.check_ssti, "redirect": self.check_redirect,
        }
        if self.args.quick:
            # modo rápido: só os testes de alto sinal e baixo custo
            fast = {"sqli", "xss", "lfi", "redirect"}
            checks = {k: v for k, v in checks.items() if k in fast}
        enabled = {k: v for k, v in checks.items() if k not in (self.args.skip or [])}
        points = list(self.points.values())
        if self.args.quick and self.args.max_points:
            if len(points) > self.args.max_points:
                log(f"   (modo rápido) testando {self.args.max_points} de {len(points)} pontos", C.Y)
                points = points[:self.args.max_points]
        for pt in points:
            for param in pt.params:
                log(f"   -> {pt.method} {pt.url} :: {param}", C.CY)
                for name, fn in enabled.items():
                    try:
                        fn(pt, param)
                    except TimeBudgetExceeded:
                        raise
                    except Exception as e:
                        if self.args.verbose:
                            log(f"      [!] {name} falhou: {e}", C.Y)

    # ------------------------- ferramentas externas ------------------------ #
    def run_external(self):
        tools = []
        if self.args.sqlmap:
            tools.append(("sqlmap", ["sqlmap", "-u", self.target, "--batch", "--crawl=2", "--forms",
                                     "--level=2", "--risk=1", "--smart", "--random-agent"]
                          + (["--cookie", self.args.cookie] if self.args.cookie else [])))
        if self.args.nuclei:
            tools.append(("nuclei", ["nuclei", "-u", self.target, "-severity", "low,medium,high,critical",
                                     "-silent"]))
        if self.args.nikto:
            tools.append(("nikto", ["nikto", "-h", self.target, "-nointeractive"]))
        if not tools:
            return
        log(f"\n{C.BOLD}[5] Ferramentas externas{C.END}", C.G)
        for name, cmd in tools:
            if not shutil.which(cmd[0]):
                log(f"   {name} não está instalado - pulando (instale para usar).", C.Y)
                continue
            log(f"   Executando: {' '.join(cmd)}", C.CY)
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.args.tool_timeout)
                out = proc.stdout
                print(out[-6000:])
                if name == "sqlmap" and re.search(r"is vulnerable|Parameter: .+ \(", out):
                    self.add(Finding("CRÍTICA", "SQL Injection confirmada pelo sqlmap", self.target,
                                     evidence="ver saída do sqlmap acima"))
                elif name == "nuclei":
                    for line in out.splitlines():
                        m = re.search(r"\[(critical|high|medium|low)\]", line, re.I)
                        if m:
                            sev = {"critical": "CRÍTICA", "high": "ALTA", "medium": "MÉDIA",
                                   "low": "BAIXA"}[m.group(1).lower()]
                            self.add(Finding(sev, f"nuclei: {line.strip()[:120]}", self.target))
            except subprocess.TimeoutExpired:
                log(f"   {name} excedeu o tempo limite ({self.args.tool_timeout}s).", C.Y)

    # ------------------------------ relatório ------------------------------ #
    def report(self, started):
        log(f"\n{C.BOLD}{'=' * 70}\n RELATÓRIO FINAL - {self.target}\n{'=' * 70}{C.END}")
        counts = {s: 0 for s in SEV_ORDER}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        log(f" Duração: {time.time() - started:.1f}s | Páginas: {len(self.visited)} | "
            f"Pontos de injeção: {len(self.points)}")
        log(" " + " | ".join(f"{SEV_COLOR[s]}{s}: {counts[s]}{C.END}" for s in SEV_ORDER))
        for sev in SEV_ORDER:
            for f in [x for x in self.findings if x.severity == sev]:
                where = f" [{f.method} {f.param}]" if f.param else ""
                log(f"  {SEV_COLOR[sev]}[{sev}]{C.END} {f.vuln}: {f.url}{where}")
        if not self.findings:
            log(" Nenhuma vulnerabilidade encontrada pelas verificações executadas.", C.G)

        if self.args.output:
            data = {"target": self.target, "date": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "pages": sorted(self.visited), "summary": counts,
                    "findings": [asdict(f) for f in self.findings]}
            with open(self.args.output, "w", encoding="utf-8") as fp:
                json.dump(data, fp, ensure_ascii=False, indent=2)
            log(f"\n Relatório JSON salvo em: {self.args.output}", C.G)

    def login(self):
        """Autentica na aplicação via formulário e guarda o cookie de sessão.

        Formato: --login "URL|campo_user=valor&campo_senha=valor"
        Ex.: --login "https://alvo/html/login.php|cpf=admin&pwd=wegia"
        Coleta automaticamente tokens CSRF ocultos presentes no formulário de login.
        """
        spec = self.args.login
        if "|" not in spec:
            raise TargetUnreachable("formato de --login inválido. Use: URL|campo=valor&campo=valor")
        login_url, creds = spec.split("|", 1)
        login_url = urljoin(self.target, login_url.strip())
        data = {k: v[0] for k, v in parse_qs(creds, keep_blank_values=True).items()}

        log(f"\n{C.BOLD}[A] Autenticando em {login_url}{C.END}", C.G)
        # 1) GET para pegar cookies iniciais e tokens CSRF ocultos
        try:
            r = self.s.get(login_url, timeout=self.args.timeout)
        except requests.RequestException as e:
            raise TargetUnreachable(f"não consegui abrir a página de login: {e}")
        parser = PageParser()
        try:
            parser.feed(r.text)
        except Exception:
            pass
        for form in parser.forms:
            if "login" in (form["action"] or login_url).lower() or any(
                    re.search(r"pass|senha|pwd", k, re.I) for k in form["inputs"]):
                for k, v in form["inputs"].items():
                    if k not in data and re.search(r"token|csrf|_token|authenticity", k, re.I):
                        data[k] = v
        # 2) POST das credenciais
        try:
            rp = self.s.post(login_url, data=data, timeout=self.args.timeout)
        except requests.RequestException as e:
            raise TargetUnreachable(f"falha ao enviar login: {e}")

        sess = "; ".join(f"{c.name}={c.value}" for c in self.s.cookies)
        if sess:
            self.s.headers["Cookie"] = sess
        # 3) valida: se a resposta ainda mostra campo de senha, o login falhou
        logged = not re.search(r"name=['\"]?(pwd|senha|password)['\"]?", rp.text, re.I) \
            or "login" not in urlparse(rp.url).path.lower()
        if logged and self.s.cookies:
            log(f"   OK - autenticado. Sessão: {sess[:60]}...", C.G)
        else:
            raise TargetUnreachable("login falhou - verifique usuário/senha e os nomes dos campos")

    def preflight(self):
        """Testa a conexão com o alvo antes de iniciar a varredura."""
        log(f"\n{C.BOLD}[0] Testando conexão com {self.base.netloc}...{C.END}", C.G)
        t0 = time.time()
        try:
            r = self.s.get(self.target, timeout=self.args.timeout)
        except requests.exceptions.ConnectTimeout:
            raise TargetUnreachable("tempo esgotado ao conectar (firewall, proxy ou site fora do ar?)")
        except requests.exceptions.ReadTimeout:
            raise TargetUnreachable(f"o servidor não respondeu em {self.args.timeout}s "
                                    "(tente aumentar com -t 30)")
        except requests.exceptions.SSLError as e:
            raise TargetUnreachable(f"erro de certificado TLS: {e} (use -k para ignorar)")
        except requests.exceptions.ConnectionError as e:
            msg = str(e)
            if "Name or service not known" in msg or "getaddrinfo" in msg or "NameResolution" in msg:
                raise TargetUnreachable("não foi possível resolver o DNS do domínio")
            raise TargetUnreachable(f"erro de conexão: {msg[:200]}")
        if self.args.cookie and re.search(r"login|signin|entrar", urlparse(r.url).path, re.I):
            log(f"   AVISO: fui redirecionado para {r.url} - o cookie de sessão pode ter expirado.", C.Y)
        log(f"   OK - HTTP {r.status_code} em {time.time() - t0:.1f}s "
            f"({len(r.content)} bytes, servidor: {r.headers.get('Server', '?')})", C.G)

    def run(self):
        started = time.time()
        log(f"{C.BOLD}{C.M}DAST Scanner -> {self.target}{C.END}")
        if self.args.max_time:
            self.deadline = started + self.args.max_time
            log(f"   Limite de tempo: {self.args.max_time}s "
                f"(para automaticamente e gera o relatório parcial)", C.Y)
        try:
            if self.args.login:
                self.login()
            self.preflight()
            self.crawl()
            self.passive_checks()
            if not self.args.no_files:
                self.sensitive_files()
            self.active_checks()
            self.run_external()
        except TargetUnreachable as e:
            log(f"\n[ERRO] Alvo inacessível: {e}", C.R + C.BOLD)
            log("   Verifique: curl -I " + self.target, C.Y)
            if not self.findings:
                return 2
            log("   Exibindo resultados parciais...", C.Y)
        except TimeBudgetExceeded:
            log(f"\n[!] Limite de {self.args.max_time}s atingido - "
                f"encerrando e gerando relatório com o que foi encontrado.", C.Y)
        self.report(started)
        return 1 if any(f.severity in ("CRÍTICA", "ALTA") for f in self.findings) else 0


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def parse_args():
    ap = argparse.ArgumentParser(
        description="Scanner DAST: SQLi, XSS, LFI, Command Injection, SSTI, Open Redirect, headers e mais.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Exemplos:\n"
               "  python3 DAST.py http://localhost:8080\n"
               "  python3 DAST.py 'http://testphp.vulnweb.com/listproducts.php?cat=1' -o rel.json\n"
               "  python3 DAST.py https://alvo --time-based --sqlmap --nuclei\n")
    ap.add_argument("url", nargs="?", help="URL alvo (se omitida, será solicitada)")
    ap.add_argument("-d", "--depth", type=int, default=2, help="Profundidade do crawler (padrão 2)")
    ap.add_argument("-m", "--max-pages", type=int, default=50, help="Máximo de páginas (padrão 50)")
    ap.add_argument("-t", "--timeout", type=float, default=10, help="Timeout das requisições (s)")
    ap.add_argument("--delay", type=float, default=0, help="Atraso entre requisições (s)")
    ap.add_argument("-c", "--cookie", help="Cookie de sessão, ex: 'PHPSESSID=abc; token=xyz'")
    ap.add_argument("-H", "--header", action="append", help="Header extra 'Nome: valor' (repetível)")
    ap.add_argument("--proxy", help="Proxy, ex: http://127.0.0.1:8080 (Burp/ZAP)")
    ap.add_argument("--user-agent", default="Mozilla/5.0 (DAST-Scanner)", help="User-Agent")
    ap.add_argument("-k", "--insecure", action="store_true", help="Não validar certificado TLS")
    ap.add_argument("--time-based", action="store_true", help="Habilita SQLi time-based (mais lento)")
    ap.add_argument("--sleep", type=int, default=5, help="Segundos para payloads time-based")
    ap.add_argument("--skip", nargs="+", choices=["sqli", "xss", "lfi", "cmdi", "ssti", "redirect"],
                    help="Pular testes específicos")
    ap.add_argument("-x", "--exclude", action="append",
                    help="Regex de URLs a NÃO visitar/testar (repetível). 'logout' já é excluído")
    ap.add_argument("--login", metavar="SPEC",
                    help="Login automático: 'URL|campo=valor&campo=valor'. "
                         "Ex: 'https://alvo/html/login.php|cpf=admin&pwd=wegia'")
    ap.add_argument("--quick", action="store_true",
                    help="Modo rápido: só testes de alto sinal (SQLi error-based, XSS, LFI, redirect). "
                         "Assume limite de 120s se --max-time não for informado")
    ap.add_argument("--max-time", type=int, default=0, metavar="SEG",
                    help="Tempo máximo total de análise em segundos (0 = sem limite)")
    ap.add_argument("--max-points", type=int, default=25,
                    help="No modo rápido, máx. de pontos de injeção testados (padrão 25)")
    ap.add_argument("--no-files", action="store_true", help="Não procurar arquivos sensíveis")
    ap.add_argument("--sqlmap", action="store_true", help="Rodar sqlmap também")
    ap.add_argument("--nuclei", action="store_true", help="Rodar nuclei também")
    ap.add_argument("--nikto", action="store_true", help="Rodar nikto também")
    ap.add_argument("--tool-timeout", type=int, default=900, help="Timeout das ferramentas externas (s)")
    ap.add_argument("-o", "--output", help="Salvar relatório em JSON")
    ap.add_argument("-y", "--yes", action="store_true", help="Confirma autorização sem perguntar")
    ap.add_argument("--max-errors", type=int, default=5,
                    help="Aborta após N falhas de conexão seguidas (padrão 5)")
    ap.add_argument("-v", "--verbose", action="store_true", help="Saída detalhada")
    return ap.parse_args()


def main():
    args = parse_args()
    if args.quick and not args.max_time:
        args.max_time = 120
    url = args.url or input("Informe a URL alvo: ").strip()
    if not url:
        sys.exit("URL não informada.")
    if not re.match(r"^https?://", url, re.I):
        url = "http://" + url
    if not urlparse(url).netloc:
        sys.exit("URL inválida.")

    if not args.yes:
        log("ATENÇÃO: este scanner envia payloads de ataque ao alvo.", C.Y)
        ans = input(f"Você tem autorização para testar {urlparse(url).netloc}? [s/N] ").strip().lower()
        if ans not in ("s", "sim", "y", "yes"):
            sys.exit("Abortado.")

    try:
        sys.exit(DASTScanner(url, args).run())
    except KeyboardInterrupt:
        log("\nInterrompido pelo usuário.", C.Y)
        sys.exit(130)


if __name__ == "__main__":
    main()

# Web attack detection

OWASP Juice Shop v20.3.0 (pinned) runs behind nginx 1.31.7 (pinned). Juice Shop sits alone with
nginx on `vigil-soc-web` (172.30.1.0/24, internal), so its server-side request forgery and XXE
challenges cannot reach the manager, indexer or endpoints on the main lab network. Both containers
drop all capabilities (nginx adds back only the four it needs to bind port 80 and switch users) and
run with `no-new-privileges`. Only nginx is published, on `127.0.0.1:8080`, with `server_tokens off`.
`python web-lab/check_isolation.py` probes the manager, indexer and web01 at their live addresses, from
the lab network as a control and from the web network; the result is in
`artifacts/web/isolation-check.txt`.

nginx writes its access log in combined format to a volume the Wazuh manager reads
(`/var/log/nginx-lab/lab-access.log`, added by `tools/configure_ingestion.py`); Wazuh's built-in web
access log decoder parses it. The log is not rotated.

## Rules

The lab rules chain from every built-in access log rule that can end up as the match (31100, 31101,
31103 to 31106, 31120, 31122), so a built-in match does not hide them. Each maps to T1190 Exploit
Public-Facing Application. Separators can be a space, `+`, `%20`, `%0a` or `%09`.

| Rule | Level | URL pattern |
| --- | --- | --- |
| 100120 | 10 | SQL injection: `UNION [ALL] SELECT` (also with `/* comments */` between the words); a quote (`'` or `%27`) then `OR` or `AND` and a comparison (`' OR 'a'='a`, `' or 1=1`); numeric `1 OR 1=1`; `sleep(`, `benchmark(` or `pg_sleep(` |
| 100121 | 8 | XSS: `<` (plain or `%3C`) before `script`, `img`, `svg` or `iframe`; `javascript:`; `onerror=`, `onload=`, `onmouseover=`, `onfocus=`, `onclick=` or `ontoggle=` |
| 100122 | 9 | Path traversal: two dots then a slash or backslash, where each character may be plain, percent-encoded or double encoded (`../`, `..%2F`, `.%2e/`, `%252e%252e%252f`) |

Wazuh reads rule files without decoding XML entities, so the patterns use `\x3c` for `<` and avoid
lookbehind (`(?<!...)` would need a raw `<`).

Gaps: payloads in POST bodies and JSON API calls never reach the access log. Encodings beyond double
encoding, comments that contain `*`, and SQL keywords without these shapes are not covered.
The rules drop the earlier `SELECT ... FROM` pattern because plain search text such as
`select apples from the orchard` matched it.

Wazuh's built-in common attack rule 31104 (`ruleset/rules/0245-web_rules.xml`) looks for `../..`
and `%2E%2E` but not `..%2F`, so the request `/ftp/..%2F..%2F..%2Fetc%2Fpasswd` needs rule 100122.

## Recorded requests

`python web-lab/replay_attacks.py --counts` sends 11 attack requests and 3 benign ones from a
short-lived container at 172.30.0.57 on the lab network to `http://vigil-nginx`, saves the logged
lines to `artifacts/web/attack-requests.log`, then saves the indexer's alerts for that address to
`artifacts/web/attack-requests-indexer-counts.json` (query included).

Result of the run at 2026-11-16 11:14 UTC:

| Requests | Live Wazuh alert |
| --- | --- |
| 5 SQL injection (`%27))%20UNION%20SELECT`, `' OR 'a'='a`, `1 OR 1=1`, `UNION/**/SELECT`, `sleep(5)`) | 100120 on each |
| 3 XSS (`<script>`, `<img onerror=>`, `" onmouseover=`) | 100121 on each |
| 3 traversal (`..%2F`, `.%2E/`, `%252e%252e%252f`) | 100122 on each |
| `q=apple`, `q=onion` | none (rule 31100, level 0) |
| `q=select apples from the orchard` | 31106 (built-in, level 6); no lab rule |

`tests/test_rules.py` runs every logged line through logtest and checks that it picks the rule the
live manager raised, or no alert for the benign lines.

## ZAP scans

`python web-lab/zap_scan.py baseline` and `python web-lab/zap_scan.py active` run ZAP (pinned) in a
container on the internal lab network. The script refuses every target except `http://vigil-nginx`.
Both scans ran before the network split and `server_tokens off`, against the same Juice Shop.

| Scan | Window (UTC) | Requests logged | ZAP alert types |
| --- | --- | --- | --- |
| Baseline | 10:37:42 to 10:39:31 | 95 | CSP header not set, cross-domain misconfiguration, server version leak, modern web application (`artifacts/web/zap-baseline.json`) |
| Active | 10:39:41 to 10:51:19 | 2465 | The same four types (`artifacts/web/zap-active.json`) |

Request counts come from `python web-lab/zap_log_counts.py`
(`artifacts/web/zap-access-log-counts.json`), which counts the access log lines in each window and
how many contain a quote, an angle bracket, two dots or the words `union` or `select`. During the
active scan none contained a quote, an angle bracket or two dots; one contained `select`, in the
path `/WEB-INF/classes/document/querySelectorAll.class`.

Wazuh alerts from the access log during the active scan: 31110 (PHP CGI probe) 242, 31120 (HTTP 5xx)
147, 31101 (HTTP 400) 31, 31516 9, 31151 1 (`artifacts/web/indexer-counts.json`). The lab rules did
not fire because no logged request line carried an injection, XSS or traversal marker. ZAP's
injection probes against this single-page app went into request bodies and API calls the access log
does not record. Detecting those needs a web application firewall or application logs.

# 2026-06-29 burp-mcp-full full test and fixes

## Scenario classification
BurpSuite extension development/testing

## Target overview
Performed a full runtime availability test of the burp-mcp-full extension (Burp Suite Professional MCP Full Control, 63 tools), found and fixed 3 bugs + 1 bridge-layer race condition.

## Complete execution chain

1. Static verification: checked the consistency of all 63 tools across three places: the Java dispatch table / getToolList() / bridge buildToolDefinitions
2. Build: build.bat automated fat-jar packaging (JDK 21, montoya-api 2025.5, gson 2.11.0, nanohttpd 2.3.1)
3. Load: loaded the extension in Burp Suite Professional 2026.4.2, confirmed [MCP] Server started
4. Runtime testing: 5 batches calling 127.0.0.1:9876 directly via a node http client:
   - Batch 1: 30 read-only/codec/query tools (zero side effects)
   - Batch 2: network send types (send_request / repeater / intruder, target scanme.nmap.org)
   - Batch 3: 7 Intruder variants (attack/async/wordlist/pitchfork/cluster_bomb/battering_ram/with_options, small-range enumeration)
   - Batch 4: Scope/config/rules/handler/add_issue/compare
   - Batch 5: crawl + proxy_clear
5. Found and fixed 3 bugs; regression verification passed

## Pitfalls

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| `scan()` request_count always 0 | AuditConfiguration does not accept seed URLs; the code omitted addRequest | Parse host/port/path from the url, build a GET HttpRequest and feed it to activeAudit.addRequest() | 2h (including verification) |
| `send_to_intruder()` reports HttpRequest must have an HttpService | Used the HttpRequest.httpRequest(raw) overload without service | Added buildRequestWithService(): regex-parse host/port/https from the Host header → HttpService, use the httpRequest(HttpService, raw) overload | 20min |
| `set_upstream_proxy()` null pointer NPE when a parameter is missing | params.get("proxy_host") returns null → .getAsString() NPE | Added a null check: if (!params.has("proxy_host")) return a clear error | 5min |
| mcp-bridge.js API async race condition: the 4th of 4 rapid requests loses its response | process.exit(0) on stdin close kills unfinished HTTP requests | pending counter + stdinClosed flag → exit only after all requests complete | 1h (including mock tests) |
| curl HTTP_CODE=000 cannot probe ports | curl is blocked by the sandbox on this machine | Switched to the node http module for probing | 5min |
| Wrong guess of Montoya API Audit package path | Inferred from the online javadoc that Audit was under the scanner package | Decompiled the actual montoya-api-2025.5.jar with javap; confirmed it is under the scanner.audit package | 30min |
| File encoding issue caused Edit tool match failures | UTF-8 with BOM Chinese content displayed with broken encoding in the terminal | Used Python for replacements, specifying utf-8-sig | 10min |

## Toolchain findings

- In montoya-api 2025.5, Audit is at `burp.api.montoya.scanner.audit.Audit` (not scanner.Audit)
- The AuditConfiguration factory method does not accept seed URLs; seeds must be fed in via Audit.addRequest(HttpRequest)
- The HttpRequest.httpRequest(raw) overload without service is enough for Repeater, but Intruder requires an HttpService
- Burp Suite Intruder.sendToIntruder(HttpRequest) requires the request to have a service attached
- api.burpSuite().version() major()/minor()/build() moved from deprecation→removal in 2025.5; use buildNumber()/edition()/toString() instead
- send_request goes through http.sendRequest() and does not enter proxy history
- Local curl is sandboxed out; use node http for probing
- The IDA MCP port is not fixed at 13337 (increments between instances), but the Burp MCP port is configurable via system property/env and stays fixed

## Key code/commands

### Full test script pattern
```javascript
const http = require('http');
function call(tool, params={}, timeoutMs=30000) {
  return new Promise((resolve) => {
    const body = JSON.stringify({tool, params});
    const req = http.request({hostname:'127.0.0.1',port:9876,path:'/',method:'POST',
      headers:{'Content-Type':'application/json','Content-Length':Buffer.byteLength(body)}}, (res)=>{
      let d=''; res.on('data',c=>d+=c); res.on('end',()=>{ try{resolve(JSON.parse(d));}catch(e){resolve({__raw:d.slice(0,200)});} });
    });
    req.on('error', e => resolve({__err: e.message}));
    req.on('timeout', () => { req.destroy(); resolve({__timeout:true}); });
    req.setTimeout(timeoutMs);
    req.write(body); req.end();
  });
}
```

### buildRequestWithService (core fix)
```java
private HttpRequest buildRequestWithService(String rawRequest) {
    java.util.regex.Matcher m = java.util.regex.Pattern.compile(
            "(?im)^Host:\\s*([^:\\r\\n]+)(?::(\\d+))?\\s*$").matcher(rawRequest);
    if (!m.find()) return HttpRequest.httpRequest(rawRequest);
    String host = m.group(1).trim();
    boolean isHttps = rawRequest.contains("https://") || rawRequest.contains(":443");
    int port = m.group(2) != null ? Integer.parseInt(m.group(2))
              : (isHttps ? 443 : 80);
    HttpService svc = HttpService.httpService(host, port, isHttps);
    return HttpRequest.httpRequest(svc, rawRequest);
}
```

### Bridge-layer race condition fix (mcp-bridge.js)
```javascript
let pending = 0;
let stdinClosed = false;
rl.on('line', async (line) => { ... pending++; ... finally { pending--; if (stdinClosed && pending === 0) process.exit(0); } });
rl.on('close', () => { stdinClosed = true; if (pending === 0) process.exit(0); });
```

### scan() seed fix
```java
// build a GET seed request from the URL, then feed it to the audit
java.net.URL u = new java.net.URL(url);
String host = u.getHost();
boolean isHttps = "https".equalsIgnoreCase(u.getProtocol());
int port = u.getPort() > 0 ? u.getPort() : (isHttps ? 443 : 80);
String path = (u.getPath() == null || u.getPath().isEmpty()) ? "/" : u.getPath();
String pathQuery = u.getQuery() != null ? path + "?" + u.getQuery() : path;
HttpService svc = HttpService.httpService(host, port, isHttps);
HttpRequest seedReq = HttpRequest.httpRequest(svc,
    "GET " + pathQuery + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
activeAudit.addRequest(seedReq);
```

## Improvement suggestions for this package

- The routing matrix already covers BurpSuite MCP; no change needed
- `burpsuite-mcp-guide.md` has been appended with a changelog (3 fixes + bridge layer + full verification results)
- The tool table has been updated for Scanner (scan gained a mode parameter) and Intruder (send_to_intruder Host header requirement)
- No new bootstrap entry needed (the build script build.bat is self-contained)
- The IDA MCP port is not fixed; suggested to note this in the MCP service management table

## Reusable patterns/script snippets

- The 63-tool full availability test script pattern (see Key code above). Applicable to regression testing of any HTTP-based MCP extension.
- The buildRequestWithService pattern: parse HttpService from the Host header. Applicable to all Montoya API scenarios that need to construct HttpRequest + HttpService from a raw request.

## Evolution actions
- [x] Updated the routing matrix (routing already covered it; no change needed)
- [ ] Updated tool-index (uses .template; no change needed)
- [ ] Updated bootstrap-manifest (no new tools)
- [x] Updated sub-skill documentation (burpsuite-mcp-guide.md appended with a changelog)
- [x] Added a pitfall record (this entry)
- [ ] No update needed

## Environment information
- OS: Windows 11 Pro for Workstations 10.0.26200
- Tool versions: JDK 21.0.11+10 / Burp Suite Professional 2026.4.2 (20260402000047704)
- Target platform: montoya-api 2025.5 / gson 2.11.0 / nanohttpd 2.3.1
- Test target: scanme.nmap.org (authorized test site)

## Redaction requirements
The test target is the public test site scanme.nmap.org; no redaction needed. Contains no real domain/IP/Token/username.

## Index synchronization (last step before submission)

After writing this journal, `_index.md` MUST be updated in sync:

1. Add a row to the corresponding subsection under "By scenario classification" (including date and keywords)
2. Update the counts in "Cumulative statistics" and the "last updated" date

---
<!-- [community contribution] After completion, ask the user whether to PR to the main repository. See CONTRIBUTE-BACK.md for the process -->
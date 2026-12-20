# [Seed] JS Signature Reverse Engineering (Webpack + AES + Timestamp)

## Scenario category
JS signature

## Objective overview
Reconstruct the algorithm that generates the `sign` parameter of a web application's API, and reproduce it locally.

## Full execution chain

1. Capture traffic in the browser → find POST requests carrying `sign` and `timestamp` parameters
2. Search the JS source for "sign" → locate the webpack-bundled chunk file
3. Set a breakpoint where sign is assigned → hit it, inspect the call stack
4. Walk back up the call stack → find the signature function (inside some webpack module)
5. Analyze the signature logic: `sign = HmacSHA256(sorted_params + timestamp, secret_key)`
6. Key source: hardcoded in another webpack module
7. Reproduce in Node.js locally → the generated sign matches the browser
8. Verify: request the API with the reproduced sign → normal data is returned

## Pitfalls encountered

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| Too many results when searching for "sign" | variable names are minified after webpack bundling | search for `sign=` instead, or find the request in the Network panel and trace back via initiator | 15min |
| Breakpoint hit but the code is unreadable | webpack minification + variable-name obfuscation | format with Chrome's Pretty Print, then use the SourceMap (if available) | 10min |
| Local reproduction gives inconsistent results | the parameter sorting order is wrong | study the sort logic in the source carefully (alphabetical by key + special-character handling) | 30min |
| timestamp precision is wrong | the server uses seconds, I used milliseconds | `Math.floor(Date.now() / 1000)` | 5min |
| Cannot find the key | the key is pulled in from another chunk file via require | print the key variable with console.log at the breakpoint | 10min |

## Toolchain findings

- Chrome DevTools' initiator column locates the signature function faster than searching the source
- For webpack-bundled code, Pretty Print + breakpoints are more efficient than reading it raw
- If a SourceMap (.map file) is available, restore the original code directly
- Node.js's `crypto` module can directly reproduce most signature algorithms

## Key code/commands

```javascript
// Node.js reproduction
const crypto = require('crypto');

function generateSign(params, timestamp, secretKey) {
    // 1. Sort parameters alphabetically by key
    const sorted = Object.keys(params).sort().map(k => `${k}=${params[k]}`).join('&');
    // 2. Append the timestamp
    const message = sorted + '&timestamp=' + timestamp;
    // 3. HMAC-SHA256
    return crypto.createHmac('sha256', secretKey).update(message).digest('hex');
}

const params = { user_id: '123', action: 'query' };
const timestamp = Math.floor(Date.now() / 1000);
const secretKey = 'hardcoded_key_from_webpack';
console.log(generateSign(params, timestamp, secretKey));
```

## Improvement suggestions for this package

- js-reverse's env-patching.md should add "how to handle dependencies between webpack chunks"
- Recommend adding a quick reference for "recognizing common signature algorithms" (HMAC-SHA256 vs MD5 vs custom)

## Reusable patterns/script snippets

**Standard JS signature reverse engineering workflow**:
```text
1. Capture traffic and find the request carrying the signature
2. Locate the signature function via initiator/call stack
3. Analyze the signature logic (parameter sorting + concatenation + encryption)
4. Find the key source (hardcoded/returned by an API/derived from time)
5. Reproduce in Node.js
6. Compare and verify
```

**Common signature patterns**:
```text
- HmacSHA256(sorted_params, key) → most common
- MD5(params + salt + timestamp) → older systems
- AES(JSON.stringify(params), key) → encryption rather than signing
- RSA sign → rare, usually in finance
```

## Evolution actions
- [ ] No need to update the routing matrix
- [ ] No need to update bootstrap-manifest
- [ ] No need to update the sub-skill documentation

## Environment info
- OS: Windows
- Tool versions: Chrome DevTools, Node.js 20+
- Target platform: Web (Webpack-bundled SPA)

## Redaction requirements
This entry is seed data, written based on public technical patterns, and does not involve any real target.

---
<!-- [Community contribution] Seed data, no PR required -->

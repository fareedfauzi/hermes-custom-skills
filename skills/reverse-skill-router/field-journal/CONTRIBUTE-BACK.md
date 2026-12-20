# Community evolution: contributing experience back to the main repository

## How the mechanism works

Every time you finish a project and generate a field-journal entry, the AI asks:

```
✅ Experience recorded in field-journal/

📤 Would you like to contribute this experience to the community main repository?
- Data has been sanitized per the template requirements (domains/IPs/Tokens/PII replaced)
- Only new files under the field-journal/ directory will be submitted
- Your private files such as tool-index, scope, findings will not be submitted
- Other users can reuse your experience after the contribution

Reply "yes" to submit, reply "no" to skip.
```

## Contribution workflow

```text
1. AI generates the field-journal entry (already sanitized)
2. AI asks the user whether to contribute
3. User agrees → AI performs the following steps:
   a. Verify that sanitization is complete (second check for real domains/IPs/Tokens)
   b. Check whether it duplicates an existing entry in the main repository (read-only _index.md, ~200 tokens)
   c. If not a duplicate → create a PR to the main repository
   d. PR title format: [field-journal] YYYY-MM-DD scenario type - keywords
4. GitHub Actions auto-review:
   - ✓ only field-journal/*.md modified
   - ✓ no prompt injection characteristics
   - ✓ no unsanitized API key/token
   - ✓ no executable code
   - ✓ file size < 50KB
5. Review passes → auto-merge (no manual action by the repository maintainer needed)
6. Review fails → automatic comment explaining the reason; the PR stays open awaiting a fix
```

### Safety guarantees

| Threat | Protection |
|------|------|
| Modifying non-journal files | Actions checks the changed files against a whitelist |
| Prompt injection | Regex detection of features like "ignore previous"/"you are now" |
| Disguised malicious code | Detects `#!/`, `import`, `exec(`, `eval(` etc. |
| Unsanitized token | Regex detection of AWS key/npm token/GitHub token patterns |
| Junk data | 50KB per-file cap |
| Mass junk PRs | GitHub's built-in rate limit + optional CODEOWNERS review |

## Technical implementation

### Option 1: GitHub CLI (recommended)

```bash
# 1. Fork the main repository (if you have not forked yet)
gh repo fork &lt;your GitHub username&gt;/&lt;repo name&gt; --clone=false

# 2. Create the contribution branch locally
git checkout -b contribute/journal-YYYY-MM-DD-keyword

# 3. Add only field-journal files
git add skills/field-journal/YYYY-MM-DD_*.md
git add skills/field-journal/_index.md

# 4. Commit
git commit -m "[field-journal] scenario type: keyword summary"

# 5. Push to the fork
git push origin contribute/journal-YYYY-MM-DD-keyword

# 6. Create the PR
gh pr create --repo &lt;your GitHub username&gt;/&lt;repo name&gt; \
  --title "[field-journal] YYYY-MM-DD scenario type - keywords" \
  --body "## Contribution contents\n- Scenario: xxx\n- Keywords: xxx\n- Sanitization confirmed: ✓\n\n## Data safety statement\nThis entry has been sanitized per the template requirements and contains no real target information."
```

### Option 2: Direct push (if the user has write access to the main repository)

```bash
git checkout -b contribute/journal-YYYY-MM-DD-keyword
git add skills/field-journal/YYYY-MM-DD_*.md
git add skills/field-journal/_index.md
git commit -m "[field-journal] scenario type: keyword summary"
git push origin contribute/journal-YYYY-MM-DD-keyword
gh pr create --repo &lt;your GitHub username&gt;/&lt;repo name&gt; \
  --title "[field-journal] YYYY-MM-DD scenario type - keywords" \
  --body "Sanitization confirmed: ✓"
```

## Deduplication rules (low token consumption)

Before submitting, the AI **only needs to read a single file, `_index.md`**, for deduplication; it does not need to read the full content of every journal entry.

### Deduplication flow

```text
1. Read field-journal/_index.md from the main repository (usually only a few dozen lines)
2. Extract for this entry: scenario category + keyword list
3. Search _index.md for existing entries in the same scenario category
4. Keyword matching:
   - overlap ≥ 3 keywords → treat as duplicate, do not submit
   - overlap 1-2 keywords → possibly a variant, may submit
   - no overlap → brand-new scenario, submit directly
```

### Why this is sufficient

- The `_index.md` format is fixed: `- [date] short name — keywords: k1, k2, k3`
- Each entry is only one line; 100 entries are only 100 lines
- The AI only needs to do string matching, not understand the full content
- Token consumption: reading _index.md ≈ 200-500 tokens (vs reading all journals ≈ 10000+ tokens)

### If _index.md is unavailable

If the main repository's _index.md cannot be fetched (network problems etc.), submit directly and let the main repository maintainer deduplicate manually.

## Files allowed for submission

**Whitelist** (only these files may appear in the PR):
- `skills/field-journal/YYYY-MM-DD_*.md` (new experience entries)
- `skills/field-journal/_index.md` (index update)

**Blacklist** (must never appear in the PR):
- `tool-index.*` (contains the user's local paths)
- `pentest-tools/templates/scope.md` (contains target information)
- `pentest-tools/templates/findings.md` (contains vulnerability details)
- `pentest-tools/templates/progress.md` (contains operation records)
- `.claude/` (user configuration)
- `.kiro/` (user configuration)
- any `.env`, `*.key`, `*.pem` file

## Second sanitization check

Before submitting, the AI MUST scan the files to be submitted and confirm they contain none of:

- [ ] Real domains (other than `example.com`/`target.example.com`)
- [ ] Real IPs (other than `10.x.x.x`/`192.168.x.x`)
- [ ] Token/Cookie/API Key in plaintext
- [ ] Phone number/email/username in plaintext
- [ ] Company name/product name (if it is a SRC target)

If any item is found unsanitized, stop the submission and prompt the user to fix it.

## Value to the user

- The experience you contribute helps other users avoid the same pitfalls
- The richer the main repository's field-journal, the smarter every user's AI becomes
- Your contribution is retained in _index.md (anonymously, only scenario and keywords)

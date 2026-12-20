# Code Audit Checklist (streamlined)

- [ ] List of all external input entry points
- [ ] Authorization/authorization middleware coverage
- [ ] Whether multi-tenant IDs are bound to the session
- [ ] Deserialization / pickle / YAML load
- [ ] SSRF outbound network and protocol restrictions
- [ ] Key and token storage
- [ ] File upload paths and types
- [ ] Dangerous exec/system/Runtime
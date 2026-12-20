# Cloud / K8s Checklist (streamlined)

## IMDS
- [ ] Whether SSRF can reach 169.254.169.254
- [ ] Whether IMDSv2 is enforced
- [ ] The permission surface of the returned IAM role

## High-risk K8s
- [ ] Too many cluster-admin bindings
- [ ] secrets in plaintext environment variables
- [ ] privileged + hostPID/hostPath combinations
- [ ] anonymous auth / insecure apiserver port

## Containers
- [ ] Running as root
- [ ] Kernel modules can be loaded / docker.sock mounted
# Environment Reconstruction Rules

- Only shim objects that the page evidence has already proven are needed
- Shims one minimal causal unit at a time
- First shim the value, then the function shell, then the returned-object contract
- Every patch must be re-executed, and you must record whether the first divergence moved earlier

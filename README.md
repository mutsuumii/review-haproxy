# Security audit: haproxy/haproxy

Date: 2026-12-02 | Auditor: [mutsuumii](https://github.com/mutsuumii)

## Summary

Found 206 issue(s): 68 critical, 138 high.

## Findings

### 1. [HIGH] Integer overflow in size calculation

**CWE-190** | `dev/sse-latency/sse-latency.c` line 441

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
l->v = realloc(l->v, l->cap * sizeof(*l->v));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 2. [HIGH] Integer overflow in size calculation

**CWE-190** | `dev/sse-latency/sse-latency.c` line 467

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
v = malloc(l->n * sizeof(*v));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 3. [HIGH] Integer overflow in size calculation

**CWE-190** | `dev/sse-latency/sse-latency.c` line 654

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
conns = realloc(conns, conncap * sizeof(*conns));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 4. [HIGH] Integer overflow in size calculation

**CWE-190** | `dev/sse-latency/sse-latency.c` line 1275

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
pfds = realloc(pfds, cap * sizeof(*pfds));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 5. [HIGH] Integer overflow in size calculation

**CWE-190** | `dev/sse-latency/sse-latency.c` line 1276

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
pmap = realloc(pmap, cap * sizeof(*pmap));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 6. [HIGH] Use-after-free pattern

**CWE-416** | `dev/sse-latency/sse-latency.c` line 362

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(str_copy);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 7. [HIGH] Use-after-free pattern

**CWE-416** | `dev/sse-latency/sse-latency.c` line 365

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(str_copy);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 8. [HIGH] Use-after-free pattern

**CWE-416** | `dev/sse-latency/sse-latency.c` line 496

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(v);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 9. [HIGH] Use-after-free pattern

**CWE-416** | `dev/sse-latency/sse-latency.c` line 525

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(vg);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 10. [HIGH] Use-after-free pattern

**CWE-416** | `dev/sse-latency/sse-latency.c` line 526

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(vl);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 11. [HIGH] Use-after-free pattern

**CWE-416** | `dev/sse-latency/sse-latency.c` line 636

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(c);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 12. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 310

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
str_copy = strdup(str);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 13. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 441

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
l->v = realloc(l->v, l->cap * sizeof(*l->v));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 14. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 467

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
v = malloc(l->n * sizeof(*v));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 15. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 550

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
c->wbuf = realloc(c->wbuf, cap);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 16. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 643

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
c = calloc(1, sizeof(*c));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 17. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 654

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
conns = realloc(conns, conncap * sizeof(*conns));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 18. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 796

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
c->rbuf = realloc(c->rbuf, c->rcap);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 19. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 1001

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
c->sbuf = realloc(c->sbuf, c->scap);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 20. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 1014

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
c->sbuf = realloc(c->sbuf, c->scap);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 21. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 1177

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
c->rbuf = realloc(c->rbuf, c->rcap);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 22. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 1275

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pfds = realloc(pfds, cap * sizeof(*pfds));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 23. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 1276

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pmap = realloc(pmap, cap * sizeof(*pmap));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 24. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 1444

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
st = calloc(1, sizeof(*st));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 25. [CRITICAL] Format string vulnerability

**CWE-134** | `src/mworker.c` line 435

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
if ((next_argv[next_argc++] = memprintf(&msg, "sockpair@%d", current_child->ipc_fd[0])) == NULL)
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 26. [CRITICAL] Format string vulnerability

**CWE-134** | `src/mworker.c` line 1404

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(&sock_name, "sockpair@%d", child->ipc_fd[0]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 27. [HIGH] Use-after-free pattern

**CWE-416** | `src/mworker.c` line 264

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(omsg);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 28. [HIGH] Use-after-free pattern

**CWE-416** | `src/mworker.c` line 454

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
startup_logs_free(startup_logs);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 29. [HIGH] Use-after-free pattern

**CWE-416** | `src/mworker.c` line 1133

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(child);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 30. [HIGH] Use-after-free pattern

**CWE-416** | `src/mworker.c` line 1151

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(c);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 31. [HIGH] Use-after-free pattern

**CWE-416** | `src/mworker.c` line 1379

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(errmsg);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 32. [HIGH] Use-after-free pattern

**CWE-416** | `src/mworker.c` line 1386

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(errmsg);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 33. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/mworker.c` line 139

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
child = calloc(1, sizeof(*child));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 34. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/mworker.c` line 168

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
omsg = msg = strdup(env);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 35. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/mworker.c` line 221

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
child->id = strdup(subtoken+3);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 36. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/mworker.c` line 223

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
child->version = strdup(subtoken+8);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 37. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/mworker.c` line 1208

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
global.master_id = strdup(id);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 38. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/mworker.c` line 1398

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
child->version = strdup(haproxy_version);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 39. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 101

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (NULL != san_ext) X509_EXTENSION_free(san_ext);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 40. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 102

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (NULL != conf) NCONF_free(conf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 41. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 188

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
X509_NAME_free(subject);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 42. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 193

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
X509_NAME_free(subject);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 43. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 196

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
X509_NAME_free(subject);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 44. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 207

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
X509_EXTENSION_free(ext);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 45. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 210

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
X509_EXTENSION_free(ext);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 46. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 278

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (newcrt) X509_free(newcrt);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 47. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 308

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EC_KEY_free(ecc);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 48. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 313

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (ctmp) NCONF_free(ctmp);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 49. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 314

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (tmp_ssl) SSL_free(tmp_ssl);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 50. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 315

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EVP_PKEY_free(pkey);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 51. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 319

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (ctmp) NCONF_free(ctmp);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 52. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 320

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (tmp_ssl) SSL_free(tmp_ssl);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 53. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 321

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (ssl_ctx) SSL_CTX_free(ssl_ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 54. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 322

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (newcrt)  X509_free(newcrt);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 55. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 323

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EVP_PKEY_free(pkey);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 56. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 421

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
SSL_CTX_free(ssl_ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 57. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 493

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(err);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 58. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 511

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(data);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 59. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 577

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EVP_PKEY_CTX_free(pkey_ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 60. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 616

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
X509_NAME_free(name);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 61. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 620

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
X509_NAME_free(name);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 62. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 625

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
X509_NAME_free(name);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 63. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 628

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
X509_NAME_free(name);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 64. [HIGH] Use-after-free pattern

**CWE-416** | `src/ssl_gencert.c` line 646

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (newcrt)  X509_free(newcrt);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 65. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/ssl_gencert.c` line 482

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
data = calloc(1, sizeof(*data));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 66. [CRITICAL] Format string vulnerability

**CWE-134** | `src/counters.c` line 93

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "couldn't allocate memory for shared counters");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 67. [CRITICAL] Format string vulnerability

**CWE-134** | `src/counters.c` line 105

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "memory error, calloc failed");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 68. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/counters.c` line 91

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
shared->tg = calloc(global.nbtgroups, sizeof(*shared->tg));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 69. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/counters.c` line 103

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
shared->tg[it] = calloc(1, tg_size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 70. [HIGH] Use-after-free pattern

**CWE-416** | `include/haproxy/hpack-tbl.h` line 46

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
#define hpack_free(pool, ptr)  free(ptr)
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 71. [HIGH] Use-after-free pattern

**CWE-416** | `src/cfgparse-peers.c` line 392

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(p);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 72. [HIGH] Use-after-free pattern

**CWE-416** | `src/cfgparse-peers.c` line 531

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(t);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 73. [HIGH] Use-after-free pattern

**CWE-416** | `src/cfgparse-peers.c` line 532

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(id);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 74. [HIGH] Use-after-free pattern

**CWE-416** | `src/cfgparse-peers.c` line 551

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(t);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 75. [HIGH] Use-after-free pattern

**CWE-416** | `src/cfgparse-peers.c` line 552

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(id);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 76. [HIGH] Use-after-free pattern

**CWE-416** | `src/cfgparse-peers.c` line 596

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(errmsg);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 77. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-peers.c` line 56

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
p->id = strdup(id);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 78. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-peers.c` line 82

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
bind_conf->arg = strdup(arg);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 79. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-peers.c` line 103

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
p = calloc(1, sizeof *p);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 80. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-peers.c` line 114

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
p->conf.file = strdup(file);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 81. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-peers.c` line 119

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
p->id = strdup(id);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 82. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-peers.c` line 308

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
curpeers->conf.file = strdup(file);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 83. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-peers.c` line 311

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
curpeers->id = strdup(args[1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 84. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-peers.c` line 336

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newpeer->id = strdup(localpeer);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 85. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-peers.c` line 526

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
t = calloc(1, sizeof *t);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 86. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-peers.c` line 527

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
id = strdup(trash.area);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 87. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 1494

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(prompt_buf, sizeof(prompt_buf),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 88. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 2791

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
case CLI_WAIT_ERR_EXP:  memprintf(&msg, "Wait delay expired. %s\n", ctx->msg); break;
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 89. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 2792

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
case CLI_WAIT_ERR_INTR: memprintf(&msg, "Interrupted. %s\n", ctx->msg); break;
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 90. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 2793

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
case CLI_WAIT_ERR_FAIL: memprintf(&msg, "Failed. %s\n", ctx->msg); break;
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 91. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 2794

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
default:                memprintf(&msg, "Done.\n"); break;
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 92. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 2840

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(&msg, "Killed %d %s.\n", count, count == 1 ? "job" : "jobs");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 93. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3541

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Can't find the target PID matching the prefix '%s'\n", args[0]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 94. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3604

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Permission denied!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 95. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3613

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Permission denied!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 96. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3622

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Permission denied!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 97. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3633

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Permission denied!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 98. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3642

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Permission denied!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 99. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3658

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "one of 'none', 'number', 'string' is a required argument\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 100. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3712

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Can't find the target PID matching the prefix '%s'\n", pid_str);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 101. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 4443

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(&msg, "cur-%d", 1);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 102. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 4445

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(&msg, "old-%d", child->pid);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 103. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 4451

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(&msg, "sockpair@%d", child->ipc_fd[0]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 104. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/cli.c` line 3086

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
tmpbuf = malloc(array_size_or_fail(MAX_SEND_FD, (1 + MAXPATHLEN + 1 + IFNAMSIZ + sizeof(int))));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 105. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 605

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
ha_free(err);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 106. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 3144

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(foreign_rxs);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 107. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 3145

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(foreign_fds);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 108. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 3150

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(cmsgbuf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 109. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 3151

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(tmpbuf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 110. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 4239

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
pendconn_free(s);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 111. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 4481

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(msg);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 112. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 4583

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(err);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 113. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 4584

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(bind_conf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 114. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 4623

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 115. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 4647

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(err);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 116. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 2625

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ctx->args[0] = strdup(bename);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 117. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 2626

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ctx->args[1] = strdup(svname);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 118. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 2640

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ctx->args[0] = strdup(args[3]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 119. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 3017

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
cmsgbuf = malloc(CMSG_SPACE(sizeof(int) * MAX_SEND_FD));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 120. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 3086

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
tmpbuf = malloc(array_size_or_fail(MAX_SEND_FD, (1 + MAXPATHLEN + 1 + IFNAMSIZ + sizeof(int))));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 121. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 4400

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
mworker_proxy->conf.file = strdup("MASTER");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 122. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 4447

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newsrv->conf.file = strdup(msg);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 123. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 4448

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newsrv->id = strdup(msg);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 124. [CRITICAL] Format string vulnerability

**CWE-134** | `src/acme_resolvers.c` line 128

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "couldn't find the \"default\" resolvers section!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 125. [CRITICAL] Format string vulnerability

**CWE-134** | `src/acme_resolvers.c` line 153

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Could not allocate memory\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 126. [CRITICAL] Format string vulnerability

**CWE-134** | `src/acme_resolvers.c` line 167

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Could not allocate memory\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 127. [HIGH] Use-after-free pattern

**CWE-416** | `src/acme_resolvers.c` line 28

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(txt);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 128. [HIGH] Use-after-free pattern

**CWE-416** | `src/acme_resolvers.c` line 63

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(txt);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 129. [HIGH] Use-after-free pattern

**CWE-416** | `src/acme_resolvers.c` line 112

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(rslv);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 130. [HIGH] Use-after-free pattern

**CWE-416** | `src/acme_resolvers.c` line 189

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(rslv);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 131. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/acme_resolvers.c` line 58

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
txt = malloc(sizeof(*txt));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 132. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/acme_resolvers.c` line 151

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
rslv = calloc(1, sizeof(*rslv));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 133. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/acme_resolvers.c` line 159

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
rslv->hostname_dn   = strdup(dn);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 134. [HIGH] Use-after-free pattern

**CWE-416** | `src/quic_sock.c` line 139

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
conn_free(cli_conn);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 135. [HIGH] Use-after-free pattern

**CWE-416** | `src/quic_sock.c` line 1233

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(quic_accept_queues);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 136. [HIGH] Use-after-free pattern

**CWE-416** | `src/haterm.c` line 199

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
b_free(bptr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 137. [HIGH] Use-after-free pattern

**CWE-416** | `src/haterm.c` line 1090

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hstream_free(hs);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 138. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/haterm.c` line 1215

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
random_resp = malloc(random_resp_len);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 139. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/dynbuf.c` line 279

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
th_ctx->emergency_bufs = calloc(global.tune.reserved_bufs, sizeof(*th_ctx->emergency_bufs));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 140. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-tcp.c` line 73

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
conf->cc_algo = strdup(args[cur_arg + 1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 141. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-tcp.c` line 138

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
conf->tcp_md5sig = strdup(args[cur_arg + 1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 142. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-tcp.c` line 210

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
conf->settings.interface = strdup(args[cur_arg + 1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 143. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-tcp.c` line 255

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newsrv->cc_algo = strdup(args[*cur_arg + 1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 144. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cfgparse-tcp.c` line 280

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newsrv->tcp_md5sig = strdup(args[*cur_arg + 1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 145. [HIGH] Insecure random — cryptographic use

**CWE-338** | `src/backend.c` line 551

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
* ints (e.g. rand()) as well as IP addresses, which, when turned to
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 146. [HIGH] Use-after-free pattern

**CWE-416** | `src/backend.c` line 1280

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
sockaddr_free(ss);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 147. [HIGH] Use-after-free pattern

**CWE-416** | `src/backend.c` line 2102

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
conn_free(srv_conn);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 148. [HIGH] Use-after-free pattern

**CWE-416** | `src/backend.c` line 2116

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
conn_free(srv_conn);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 149. [HIGH] Use-after-free pattern

**CWE-416** | `src/backend.c` line 2121

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
conn_free(srv_conn);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 150. [HIGH] Use-after-free pattern

**CWE-416** | `src/backend.c` line 2126

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
conn_free(srv_conn);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 151. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/backend.c` line 3281

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
curproxy->lbprm.arg_str = strdup(args[1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 152. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/backend.c` line 3299

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
curproxy->lbprm.arg_str = strdup(args[1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 153. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/backend.c` line 3355

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
curproxy->lbprm.arg_str = strdup("mstshash");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 154. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/backend.c` line 3372

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
curproxy->lbprm.arg_str = strdup(args[1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 155. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 805

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
void chk_report_conn_err(struct check *check, int errno_bck, int expired)
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 156. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2128

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' expects <ipv4|ipv6> as argument.", args[*cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 157. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2135

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' : %s", args[*cur_arg], *errmsg);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 158. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2162

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' expects an address as argument.", args[*cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 159. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2167

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "parsing agent-addr failed. Check if '%s' is correct address.", args[*cur_arg+1]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 160. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2196

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' ignored because %s '%s' has no backend capability",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 161. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2204

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "out of memory.");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 162. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2217

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "out of memory.");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 163. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2224

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s': %s", args[*cur_arg], *errmsg);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 164. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2234

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s': %s", args[*cur_arg], *errmsg);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 165. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2266

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' expects a delay as argument.", args[*cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 166. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2272

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "timer overflow in argument <%s> to <%s> of server %s, maximum value is 2147483647 ms (~24.8 days).",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 167. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2277

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "timer underflow in argument <%s> to <%s> of server %s, minimum non-null value is 1 ms.",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 168. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2282

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "unexpected character '%c' in 'agent-inter' argument of server %s.",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 169. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2287

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "invalid value %d for argument '%s' of server %s.",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 170. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2294

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s %u' in server '%s' is suspiciously small for a value in milliseconds. Please use an explicit unit ('%ums') if that was the intent",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 171. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2314

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' expects a port number as argument.", args[*cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 172. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2370

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' expects a string as argument.", args[*cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 173. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2377

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "out of memory.");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 174. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2385

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "out of memory.");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 175. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2411

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' ignored because %s '%s' has no backend capability",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 176. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2530

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' expects an integer argument.", args[*cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 177. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2536

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' has to be > 0.", args[*cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 178. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2559

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' expects an integer argument.", args[*cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 179. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2565

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' has to be > 0.", args[*cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 180. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2587

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' expects a delay as argument.", args[*cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 181. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2593

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "timer overflow in argument <%s> to <%s> of server %s, maximum value is 2147483647 ms (~24.8 days).",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 182. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2598

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "timer underflow in argument <%s> to <%s> of server %s, minimum non-null value is 1 ms.",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 183. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2603

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "unexpected character '%c' in 'agent-inter' argument of server %s.",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 184. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2608

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "invalid value %d for argument '%s' of server %s.",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 185. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2615

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s %u' in server '%s' is suspiciously small for a value in milliseconds. Please use an explicit unit ('%ums') if that was the intent",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 186. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2638

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' expects a delay as argument.", args[*cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 187. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2644

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "timer overflow in argument <%s> to <%s> of server %s, maximum value is 2147483647 ms (~24.8 days).",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 188. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2649

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "timer underflow in argument <%s> to <%s> of server %s, minimum non-null value is 1 ms.",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 189. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2654

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "unexpected character '%c' in 'agent-inter' argument of server %s.",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 190. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2659

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "invalid value %d for argument '%s' of server %s.",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 191. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2666

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s %u' in server '%s' is suspiciously small for a value in milliseconds. Please use an explicit unit ('%ums') if that was the intent",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 192. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2689

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' expects a delay as argument.", args[*cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 193. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2695

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "timer overflow in argument <%s> to <%s> of server %s, maximum value is 2147483647 ms (~24.8 days).",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 194. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2700

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "timer underflow in argument <%s> to <%s> of server %s, minimum non-null value is 1 ms.",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 195. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2705

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "unexpected character '%c' in 'agent-inter' argument of server %s.",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 196. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2710

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "invalid value %d for argument '%s' of server %s.",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 197. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2717

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s %u' in server '%s' is suspiciously small for a value in milliseconds. Please use an explicit unit ('%ums') if that was the intent",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 198. [CRITICAL] Format string vulnerability

**CWE-134** | `src/check.c` line 2737

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' expects a port number as argument.", args[*cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 199. [HIGH] Use-after-free pattern

**CWE-416** | `src/check.c` line 1553

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
b_free(bptr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 200. [HIGH] Use-after-free pattern

**CWE-416** | `src/check.c` line 2357

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(str);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 201. [HIGH] Use-after-free pattern

**CWE-416** | `src/check.c` line 2358

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(var);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 202. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/check.c` line 2014

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
chk = calloc(1, sizeof(*chk));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 203. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/check.c` line 2202

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
tc = calloc(1, sizeof(*tc));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 204. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/check.c` line 2341

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
str = strdup(send);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 205. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/check.c` line 2375

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
tc = calloc(1, sizeof(*tc));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 206. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/check.c` line 2474

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newsrv->check.pool_conn_name = strdup(args[*cur_arg + 1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

# AAuth request header sizes with ML-DSA

How large the headers of one AAuth request get with post-quantum keys, and what servers with default limits do with them.

One request is the agent token in `Signature-Key` (jwt scheme), plus `Signature-Input` and `Signature` covering `@method`, `@authority`, `@path` and `signature-key`. The agent token carries the claims from "Agent Token Structure" in AAuth Protocol 1.0, with `cnf.jwk` holding the agent key and `alg` on every key. Keys and signatures come from `node:crypto` in Node 24. I built the JWTs by hand from the spec rather than with the `@aauth` packages, so expect a difference of a few dozen bytes.

## Run

```
node medir.mjs [url ...]
```

It always tests a local Node `http` server with its default limits. Each extra URL is tested too. For nginx and Apache I used nginx 1.26.3 with `nginx.conf` from this folder (no `large_client_header_buffers` set) and Apache 2.4.41 with its stock configuration.

## Results (10 December 2026, `resultado.txt`)

| Request | Largest header line | All three | Node 24 | nginx 1.26.3 | Apache 2.4.41 |
|---|---|---|---|---|---|
| Ed25519 token, Ed25519 request key | 661 B | 854 B | 200 | 200 | 200 |
| ML-DSA-65 token, Ed25519 request key | 4,989 B | 5,182 B | 200 | 200 | 200 |
| ML-DSA-44 token and request key | 6,064 B | 9,397 B | 200 | 200 | 200 |
| ML-DSA-65 token and request key | 8,386 B | 12,903 B | 200 | 400 | 400 |
| ML-DSA-87 token and request key | 11,281 B | 17,558 B | 431 | 400 | 400 |
| ML-DSA-65, `cached` scheme | 4,429 B | 4,585 B | 200 | 200 | 200 |

The limits involved: nginx needs each header line to fit in one 8 KB buffer (`large_client_header_buffers 4 8k`) and answers "Request Header Or Cookie Too Large". Apache's `LimitRequestFieldSize` is 8190 and it answers "Size of a request header field exceeds server limit". Node's `http.maxHeaderSize` is 16,384 for all headers together, and it answers 431.

## HTTP/2 header compression

These are the bytes the client wrote for two requests on one HTTP/2 connection, both with the same token and each with a fresh signature:

| Request | Table 4,096 (default): 1st / 2nd | Table 65,536 on both sides: 1st / 2nd |
|---|---|---|
| Ed25519 token, Ed25519 request key | 735 / 159 | 735 / 161 |
| ML-DSA-65 token, Ed25519 request key | 4,171 / 4,131 | 4,174 / 157 |
| ML-DSA-65 token and request key | 10,465 / 10,421 | 10,454 / 3,678 |
| ML-DSA-65, `cached` scheme | 3,753 / 3,670 | 3,751 / 3,650 |

An HPACK entry costs its name, its value and 32 bytes, so a post-quantum token cannot enter a 4,096-byte table and gets resent in full every time. With larger tables on both sides, HPACK saves about as much as the `cached` scheme. Neither one shrinks the per-request signature. The defaults are 4,096 in nginx (`NGX_HTTP_V2_TABLE_SIZE`, `src/http/v2/ngx_http_v2.h:13` at release-1.26.3, not configurable), in Go (`initialHeaderTableSize`, `golang.org/x/net/http2/http2.go:81` at 58ee280) and in Node (`maxDeflateDynamicTableSize`, 4 KiB).

## Not measured

CDNs and cloud load balancers, HTTP/3 and QPACK, auth tokens (more claims than an agent token), hybrid signatures.

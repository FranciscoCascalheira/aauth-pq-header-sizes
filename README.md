# AAuth request header sizes with ML-DSA

How large the headers of one AAuth request get with post-quantum keys, and what servers with default limits do with them.

One request is the agent token in `Signature-Key` (jwt scheme), plus `Signature-Input` and `Signature` covering `@method`, `@authority`, `@path` and `signature-key`. The script tries every token algorithm against three request keys: Ed25519, RS256 and the token's own algorithm. The request key is the one the token confirms in `cnf.jwk`.

Since 7adf07a (8 December 2026), `aauth-dev/packages-js` confirms a new 2048-bit RS256 key in every agent token (`local-keys/src/agent-token.ts:14-26` at cddec4a). Its comment gives the reason: an ML-DSA-65 `cnf` key "would put about 13 KB of signature headers on every request". So the RS256 rows are what those packages send, and the ML-DSA-65 row below measures that figure at 12,903 B.

The JWT header and claims are the ones `signAgentToken` builds in that file. I assembled the JWTs by hand with `node:crypto` (Node 24) instead of calling the packages, so sizes move with the length of the URLs and identifiers.

## Run

```
node medir.mjs [label=url ...]
```

It always tests a local Node `http` server with its default limits, and each URL you pass. I ran nginx 1.26.3 (Debian package) with `nginx.conf` from this folder, which sets no `large_client_header_buffers`, and Apache 2.4.41 (Ubuntu package) with its stock configuration, both in local containers:

```
node medir.mjs "nginx 1.26.3 default=http://127.0.0.1:8081/" "Apache 2.4.41 default=http://127.0.0.1:8082/"
```

## Results (10 December 2026, `resultado.txt`)

Sizes are header lines as `Name: value`, without the line ending. `Signature-Input` is 88 B in every row.

| Request | `Signature-Key` | `Signature` | All three | Node 24 | nginx 1.26.3 | Apache 2.4.41 |
|---|---|---|---|---|---|---|
| Ed25519 token, Ed25519 request key | 661 B | 105 B | 854 B | 200 | 200 | 200 |
| Ed25519 token, RS256 request key | 1,050 B | 361 B | 1,499 B | 200 | 200 | 200 |
| ML-DSA-44 token, Ed25519 request key | 3,804 B | 105 B | 3,997 B | 200 | 200 | 200 |
| ML-DSA-44 token, RS256 request key | 4,193 B | 361 B | 4,642 B | 200 | 200 | 200 |
| ML-DSA-44 token, ML-DSA-44 request key | 6,064 B | 3,245 B | 9,397 B | 200 | 200 | 200 |
| ML-DSA-65 token, Ed25519 request key | 4,989 B | 105 B | 5,182 B | 200 | 200 | 200 |
| ML-DSA-65 token, RS256 request key | 5,378 B | 361 B | 5,827 B | 200 | 200 | 200 |
| ML-DSA-65 token, ML-DSA-65 request key | 8,386 B | 4,429 B | 12,903 B | 200 | 400 | 400 |
| ML-DSA-87 token, Ed25519 request key | 6,747 B | 105 B | 6,940 B | 200 | 200 | 200 |
| ML-DSA-87 token, RS256 request key | 7,136 B | 361 B | 7,585 B | 200 | 200 | 200 |
| ML-DSA-87 token, ML-DSA-87 request key | 11,281 B | 6,189 B | 17,558 B | 431 | 400 | 400 |
| cached scheme, RS256 request key | 68 B | 361 B | 517 B | 200 | 200 | 200 |
| cached scheme, ML-DSA-65 request key | 68 B | 4,429 B | 4,585 B | 200 | 200 | 200 |

The limits involved:

- nginx: a header line has to fit in one buffer of `large_client_header_buffers`, 8,192 bytes by default (`src/http/ngx_http_core_module.c:3493-3495` at release-1.26.3). It answers "400 Request Header Or Cookie Too Large".
- Apache: `LimitRequestFieldSize` defaults to 8,190 (`include/httpd.h:198` on the 2.4.x branch). It answers 400, "Size of a request header field exceeds server limit".
- Node: `http.maxHeaderSize` is 16,384 for all headers together. It answers 431.

## HTTP/2 header compression

Bytes the client wrote for two requests on one HTTP/2 connection, both with the same token and each with a new signature. Client and server are Node, whose HPACK encoder is nghttp2.

| Request | Table 4,096 (default): 1st / 2nd | Table 65,536 on both sides: 1st / 2nd |
|---|---|---|
| Ed25519 token, Ed25519 request key | 734 / 159 | 736 / 160 |
| Ed25519 token, RS256 request key | 1,257 / 369 | 1,252 / 368 |
| ML-DSA-44 token, Ed25519 request key | 3,240 / 3,199 | 3,243 / 158 |
| ML-DSA-44 token, RS256 request key | 3,759 / 3,722 | 3,760 / 367 |
| ML-DSA-44 token, ML-DSA-44 request key | 7,608 / 7,569 | 7,609 / 2,702 |
| ML-DSA-65 token, Ed25519 request key | 4,196 / 4,154 | 4,200 / 159 |
| ML-DSA-65 token, RS256 request key | 4,714 / 4,671 | 4,709 / 369 |
| ML-DSA-65 token, ML-DSA-65 request key | 10,467 / 10,431 | 10,460 / 3,668 |
| ML-DSA-87 token, Ed25519 request key | 5,591 / 5,549 | 5,596 / 157 |
| ML-DSA-87 token, RS256 request key | 6,102 / 6,058 | 6,104 / 368 |
| ML-DSA-87 token, ML-DSA-87 request key | 14,221 / 14,167 | 14,220 / 5,083 |
| cached scheme, RS256 request key | 460 / 370 | 460 / 367 |
| cached scheme, ML-DSA-65 request key | 3,759 / 3,675 | 3,758 / 3,648 |

With the default table, no post-quantum token was indexed, so the second request cost as much as the first. An HPACK entry costs its name, its value and 32 bytes (RFC 7541, section 4.1), and a token over 4 KB cannot enter a 4,096-byte table. The ML-DSA-44 token with an Ed25519 key would fit by that count (3,834), but nghttp2 does not index an entry larger than three quarters of the table (`lib/nghttp2_hd.c:1372` at fd17d89), and the second request still took 3,199 B.

With 65,536-byte tables on both sides, the token goes once per connection. With an RS256 request key the second request then takes 369 B, against 370 B with the `cached` scheme. With an ML-DSA-65 request key it takes 3,668 B against 3,675 B, because neither HPACK nor the `cached` scheme shrinks the per-request signature.

The default table is 4,096 bytes in nginx (`NGX_HTTP_V2_TABLE_SIZE`, `src/http/v2/ngx_http_v2_table.c:13` at release-1.26.3; no directive changes it), in Go (`initialHeaderTableSize`, `http2/http2.go:81` in golang/net at 58ee280) and in Node (`maxDeflateDynamicTableSize`, 4 KiB).

HTTP/2 counts move by a few bytes between runs, because Huffman coding depends on the random keys. The output of the first run is in commit 63769a5.

## Not measured

Requests produced by the `@aauth` packages themselves, CDNs and cloud load balancers, HTTP/3 and QPACK, auth tokens (more claims than an agent token), hybrid signatures.

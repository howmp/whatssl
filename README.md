# whatssl

识别客户端是否使用OpenSSL,检测网站 <https://whatssl.guage.cool/> 

由于Python,PHP等都使用OpenSSL，也会这可以成为反爬的一个特征

## 部署形态

对外只有 **443** 一个端口。服务器上的 Caddy 用 layer4 插件按 SNI 分流：

- SNI == `whatssl.guage.cool` 的连接**原样 TCP 透传**给 `127.0.0.1:8443` 的本进程，Caddy 不终结这段 TLS；
- 其余 SNI 交回 Caddy 自己终结并按站点路由。

**Caddy 绝不能先终结 TLS 再转发过来**：一旦解密，密文 Finished 记录就不存在了，检测必然失效。
因此本服务对外的 443 也只支持 TLS 1.2，且不宣告 ALPN（只 `http/1.1`）；
Caddy 侧同时用 `protocols h1 h2` 关掉了 HTTP/3 —— QUIC 走 UDP/443、只支持 TLS 1.3，
无论 Caddy 什么版本都不会经过本进程，关掉 `alt-svc` 是为了让浏览器别绕开检测。

证书由 Caddy 通过 ACME 自动签发续期，本进程只读它写下的文件（`certs/` 是指向 Caddy
存储目录的软链），并按内容摘要在运行期热加载，不需要重启。

## 原理

当tls密钥协商结束(ChangeCipherSpec)，开始进入加密通信后

如果使用 AES-GCM（TLS 1.2），nonce 由两段拼成：

```
nonce = salt(4B, 握手派生) || explicit_nonce(8B, 记录里明文携带)
```

关键点：**这 8 字节 explicit_nonce 由发送方自己选**。RFC 5288 只要求它在同一密钥下不重复，
并没有要求它等于序列号；而 RFC 5246 里“序列号必须从 0 开始”说的是**隐式序列号**（只进 AAD），
与记录里这 8 字节是两个不同的字段，两条规定不冲突。

各家实现的选择不同，本机实测：

| 客户端 | explicit_nonce（首条加密记录） |
|---|---|
| OpenSSL（python / curl） | **随机 8 字节**，每次连接都不同 |
| Go crypto/tls | **等于序列号** → `0000000000000000` |

于是“首条加密记录的前 8 字节是否全零”就成了一个稳定判据：OpenSSL 走随机，
几乎必然非零（漏判概率 2⁻⁶⁴）；Go/Chrome 走序列号，首条恒为零。

> 早期版本把原因写成“OpenSSL 的 sequence number 没有从 0 开始”，这个描述不准确：
> OpenSSL 并没有违反 RFC 5246，它只是没有把序列号用作 explicit_nonce。

<https://www.rfc-editor.org/rfc/rfc5246#page-19>

### 适用范围（重要）

这个判据只对 **TLS 1.2 + AES-GCM** 成立：

- TLS 1.3 的 nonce 由 `IV XOR seq` 派生、不随记录发送（RFC 8446 §5.3）；
- TLS 1.2 的 **ChaCha20-Poly1305（RFC 7905）同样没有显式 nonce**，记录前 8 字节直接就是密文。

早期实现没有区分这两点：ChaCha20 连接的前 8 字节是随机密文，几乎必然非零，会被误判成 OpenSSL。
现在按**协商版本 + 协商套件**判定，不适用时输出「无法判定」，不猜。

> Each connection state contains a sequence number, which is
> maintained separately for read and write states.  The sequence
> number MUST be set to zero whenever a connection state is made the
> active state.  Sequence numbers are of type uint64 and may not
> exceed 2^64-1.  Sequence numbers do not wrap.  If a TLS
> implementation would need to wrap a sequence number, it must
> renegotiate instead.  A sequence number is incremented after each
> record: specifically, the first record transmitted under a
> particular connection state MUST use sequence number 0.

## TLS 1.3 与 GREASE

上面的判据依赖 TLS 1.2 的**显式 nonce**。TLS 1.3 的 per-record nonce 由
HKDF 派生的 IV 与序列号异或得到、**不随记录发送**（RFC 8446 §5.3），且所有
加密记录外层统一是 `application_data`，密文侧没有任何可判定字段。

因此 1.3 下改看 ClientHello 明文，只保留一条判据：**GREASE**。
浏览器（Chrome / Edge / Firefox / Safari）都会发 GREASE；curl(OpenSSL)、Go、
Java 都不发——一个比特就能分出"像不像浏览器"。

```
$ curl -sk https://whatssl.guage.cool/
==================================================
  检测结果: 非 OpenSSL
==================================================
...
--------------------------------------------------
  TLS 版本: 13    GREASE: 无
  判定: 非浏览器（curl / 脚本 / Go / Java）
```

同时支持 TLS 1.2 与 TLS 1.3，没有开关：1.2 走显式 nonce 判据（能说出具体 TLS 库），
1.3 走 GREASE（只能说"像不像浏览器"）。想拿到精确结论的客户端可以用 `--tls-max 1.2` 连接。
GREASE 直接写在响应里，不需要额外参数。

实测同一服务的三种栈（均为 TLS 1.3）：

| 客户端 | GREASE |
|---|---|
| Windows curl (Schannel) | 无 |
| Python (OpenSSL 3.5) | 无 |
| Go crypto/tls | 无 |

精度差别：1.2 能说"这是 OpenSSL"，1.3 只能说"这不像浏览器"。



## 测试

| Name       | OpenSSL | Note      |
|------------|---------|-----------|
| chrome     | N       | boringssl |
| powershell | N       | schannel? |
| Java       | N       | JSSE      |
| python     | Y       | OpenSSL   |
| php        | Y       | OpenSSL   |
| curl       | Y       | OpenSSL   |


### powershell

```ps
Invoke-WebRequest https://whatssl.guage.cool/ | Select -ExpandProperty Content
```

### python

```sh
python -c "print(__import__('requests').get('https://whatssl.guage.cool/').text)"
```

### php

```php
<?php
echo file_get_contents("https://whatssl.guage.cool/");
```

### curl

```sh
curl https://whatssl.guage.cool/
```
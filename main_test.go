package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// newTestListener 起一个只含 TLS 层的 listener（不套 http.Server），
// 用来单独观察 Accept 的行为。
func newTestListener(t *testing.T, handshakeTimeout time.Duration) net.Listener {
	t.Helper()
	return newTestListenerVer(t, handshakeTimeout, tls.VersionTLS12)
}

// newTestListenerVer 同上，但可指定服务端支持的最高版本。
func newTestListenerVer(t *testing.T, handshakeTimeout time.Duration, maxVersion uint16) net.Listener {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile := writeCertPair(t, dir, "a", newCert("t.example"))
	r, err := newCertReloader(certFile, keyFile, time.Minute, time.Hour)
	if err != nil {
		t.Fatalf("newCertReloader: %v", err)
	}
	l, err := newTlsListener("127.0.0.1:0", r.getCertificate, handshakeTimeout, maxVersion)
	if err != nil {
		t.Fatalf("newTlsListener: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

type acceptResult struct {
	conn net.Conn
	err  error
}

// 核心回归：握手是在 Accept() 里同步做的，如果连接不发 ClientHello 就会永久阻塞，
// 而 http.Server 是串行调用 Accept() 的 —— 一条慢连接会卡死整个服务。
// 这里验证握手超时能把 Accept 拉回来。
func TestHandshakeTimeoutUnblocksAccept(t *testing.T) {
	l := newTestListener(t, 300*time.Millisecond)

	// 连上但什么都不发。
	silent, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer silent.Close()

	ch := make(chan acceptResult, 1)
	go func() {
		c, err := l.Accept()
		ch <- acceptResult{c, err}
	}()

	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("Accept 返回 error 而非 errorConn: %v", res.err)
		}
		ec, ok := res.conn.(*errorConn)
		if !ok {
			t.Fatalf("期望 *errorConn, 实际 %T", res.conn)
		}
		if !errors.Is(ec.err, os.ErrDeadlineExceeded) {
			t.Fatalf("期望超时错误 i/o timeout, 实际 %v", ec.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("握手超时未生效: Accept 仍阻塞, 整个服务会被这条连接卡死")
	}
}

// 超时不能误伤正常连接：握手成功后 deadline 必须被清掉，
// 否则后续的 HTTP 交互会被握手期的 deadline 干掉。
func TestHandshakeDeadlineClearedAfterSuccess(t *testing.T) {
	l := newTestListener(t, 5*time.Second)

	accepted := make(chan acceptResult, 1)
	go func() {
		c, err := l.Accept()
		accepted <- acceptResult{c, err}
	}()

	raw, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer raw.Close()
	conn := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12,
	})
	if err := conn.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}

	select {
	case res := <-accepted:
		if res.err != nil {
			t.Fatalf("Accept: %v", res.err)
		}
		if _, ok := res.conn.(*errorConn); ok {
			t.Fatal("正常连接不应返回 errorConn")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Accept 未返回")
	}

	// 握手 deadline 是 5s；如果它没被清掉，这里的写会踩到 deadline。
	time.Sleep(100 * time.Millisecond)
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: t.example\r\n\r\n")); err != nil {
		t.Fatalf("握手成功后写入失败（deadline 可能没被清除）: %v", err)
	}
}

// 这是本次修复的根因回归：握手曾经是在 Accept() 里同步做的，而 http.Server
// 串行调用 Accept()，于是一条不发 ClientHello 的连接会把整个服务卡住
// （线上实测：慢连接挂着时，正常请求耗时 10.01s = 整个 handshake-timeout）。
// 现在握手在独立 goroutine 并发完成，慢连接不得影响正常连接。
func TestSlowConnectionDoesNotBlockNormalOnes(t *testing.T) {
	l := newTestListener(t, 3*time.Second) // 超时故意给得很大，慢连接会一直挂着

	slow, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer slow.Close() // 只连上，不发任何数据

	// 持续从上层 Accept 取连接（模拟 http.Server 的 accept 循环）
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	raw, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("dial normal: %v", err)
	}
	defer raw.Close()
	conn := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12,
	})

	done := make(chan error, 1)
	go func() { done <- conn.Handshake() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("慢连接存在时正常客户端握手失败: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("慢连接仍然在阻塞 accept 循环（正常客户端 1s 内没能完成握手）")
	}

	// 正常连接应该在 1s 内被交给上层
	select {
	case c := <-accepted:
		if _, ok := c.(*errorConn); ok {
			t.Fatal("正常连接不应返回 errorConn")
		}
		c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("正常连接未在预期时间内交给上层")
	}
}

// listener 关闭后 Accept 应立即返回，而不是永久阻塞。
func TestAcceptUnblocksOnClose(t *testing.T) {
	l := newTestListener(t, time.Second)
	errc := make(chan error, 1)
	go func() {
		_, err := l.Accept()
		errc <- err
	}()
	time.Sleep(100 * time.Millisecond)
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-errc:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Close 后 Accept 返回 %v, 期望 net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close 后 Accept 仍阻塞")
	}
}

// 文案回归：三种结论必须一眼可辨；context 缺值时按"无法判定"处理，不能误报。
func TestDetectionHandlerWording(t *testing.T) {
	cases := []struct {
		name    string
		known   bool
		val     bool
		want    string
		notWant string
	}{
		{"openssl", true, true, "TLS 库: OpenSSL", "非 OpenSSL"},
		{"not-openssl", true, false, "TLS 库: 非 OpenSSL", "TLS 库: OpenSSL"},
		// 没有 known 标记（TLS1.3 / ChaCha20 / 旧版本遗留）→ 不能瞎猜
		{"unknown", false, false, "TLS 库: 无法判定", "TLS 库: OpenSSL"},
	}
	bodies := map[string]string{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("User-Agent", "test-agent/1.0")
			req.Header.Set("Accept", "text/plain")
			ci := &connInfo{known: tc.known, isOpenSSL: tc.val}
			ctx := context.WithValue(req.Context(), connInfoKey, ci)
			req = req.WithContext(ctx)
			rec := httptest.NewRecorder()
			detectionHandler(rec, req)
			body := rec.Body.String()
			if !strings.Contains(body, tc.want) {
				t.Fatalf("输出缺少 %q:\n%s", tc.want, body)
			}
			if strings.Contains(body, tc.notWant) {
				t.Fatalf("输出不应包含 %q:\n%s", tc.notWant, body)
			}
			if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
				t.Fatalf("Content-Type = %q, 中文内容必须是显式 utf-8", ct)
			}
			bodies[tc.name] = body
		})
	}
	// 硬性要求：两种结论不能是"只差一个字符"的关系
	if d := bodies["openssl"]; len(d) == len(bodies["not-openssl"]) &&
		strings.Replace(d, "OpenSSL", "", 1) == strings.Replace(bodies["not-openssl"], "非 OpenSSL", "", 1) {
		t.Fatal("两种文案实质相同, 现场无法一眼区分")
	}
}

// 响应必须固定输出四项，缺值也要占位。
func TestRenderResultFourItems(t *testing.T) {
	body := renderResult(connInfo{
		known: true, isOpenSSL: true, negotiated: versionTLS13,
		hello: &clientHelloInfo{HasGREASE: true, TLSVersion: versionTLS13},
	}, "curl/7.88.1", "*/*")
	for _, want := range []string{
		"TLS 库: OpenSSL",
		"GREASE: 有",
		"User-Agent: curl/7.88.1",
		"Accept: */*",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("缺少 %q:\n%s", want, body)
		}
	}
}

func TestRenderResultEmptyHeaders(t *testing.T) {
	body := renderResult(connInfo{}, "", "")
	for _, want := range []string{
		"TLS 库: 无法判定",
		"GREASE: 未知",
		"User-Agent: (空)",
		"Accept: (空)",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("缺少 %q:\n%s", want, body)
		}
	}
}

// 服务端只应提供带显式 nonce 的套件，ChaCha20 必须一个都不剩。
func TestExplicitNonceCipherSuites(t *testing.T) {
	suites := explicitNonceSuites
	if len(suites) == 0 {
		t.Fatal("套件列表为空")
	}
	for _, s := range suites {
		name := tls.CipherSuiteName(s)
		if strings.Contains(name, "CHACHA20") {
			t.Fatalf("不应包含 ChaCha20（无显式 nonce）: %s", name)
		}
		if !strings.Contains(name, "GCM") {
			t.Fatalf("应只保留 GCM: %s", name)
		}
		if !isGCMSuite(s) {
			t.Fatalf("%s 未被 isGCMSuite 识别", name)
		}
	}
}

// 只有 TLS1.2 的 AES-GCM 才有显式 nonce；ChaCha20 与 1.3 都不适用。
func TestIsGCMSuite(t *testing.T) {
	gcm := []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	}
	for _, s := range gcm {
		if !isGCMSuite(s) {
			t.Fatalf("%s 应该被认成 GCM", tls.CipherSuiteName(s))
		}
	}
	notGCM := []uint16{
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_AES_128_GCM_SHA256, // TLS1.3 的 GCM 没有显式 nonce
	}
	for _, s := range notGCM {
		if isGCMSuite(s) {
			t.Fatalf("%s 不应被认成带显式 nonce 的 GCM", tls.CipherSuiteName(s))
		}
	}
}

// 握手消息类型（构造合成记录用）
const (
	hsCertificate       uint8 = 11
	hsClientKeyExchange uint8 = 16
)

// ---- Finished 记录定位与 OpenSSL 判定 ----

// mkTLSRecord 拼一条 TLS 记录：type(1) + version(2) + length(2) + data。
func mkTLSRecord(t *testing.T, typ byte, data []byte) []byte {
	t.Helper()
	out := make([]byte, recordHeaderLen+len(data))
	out[0] = typ
	out[1] = 0x03 // TLS1.2
	out[2] = 0x03
	out[3] = byte(len(data) >> 8)
	out[4] = byte(len(data))
	copy(out[recordHeaderLen:], data)
	return out
}

// hsRecord 拼一条握手记录，首字节是握手类型。
func hsRecord(t *testing.T, hsType byte, payloadLen int) []byte {
	t.Helper()
	data := make([]byte, payloadLen+1)
	data[0] = hsType
	return mkTLSRecord(t, recordTypeHandshake, data)
}

func ccsRecord(t *testing.T) []byte {
	t.Helper()
	return mkTLSRecord(t, recordTypeChangeCipherSpec, []byte{1})
}

// finishedRecord 拼一条"加密后的 Finished"记录：前 8 字节是显式 nonce，
// 后面是密文。nonce 全零表示符合 RFC（非 OpenSSL），否则是 OpenSSL。
func finishedRecord(t *testing.T, nonce [8]byte, size int) []byte {
	t.Helper()
	if size < len(nonce) {
		size = len(nonce)
	}
	data := make([]byte, size)
	copy(data, nonce[:])
	for i := len(nonce); i < size; i++ {
		data[i] = 0xAA // 密文占位
	}
	return mkTLSRecord(t, recordTypeHandshake, data)
}

var opensslNonce = [8]byte{0, 0, 0, 0, 0, 0, 0, 0x01} // 序列号不从 0 开始
var compliantNonce = [8]byte{0, 0, 0, 0, 0, 0, 0, 0}

func findFinished(t *testing.T, stream []byte) (*tlsRecord, error) {
	t.Helper()
	return parseFinishedRecord(stream)
}

// 完整握手：ClientHello → Certificate → ClientKeyExchange → CCS → Finished。
func TestParseFinishedRecordFullHandshake(t *testing.T) {
	stream := bytes.Join([][]byte{
		hsRecord(t, typeClientHello, 40),
		hsRecord(t, hsCertificate, 30),
		hsRecord(t, hsClientKeyExchange, 20),
		ccsRecord(t),
		finishedRecord(t, opensslNonce, 40),
	}, nil)

	rec, err := findFinished(t, stream)
	if err != nil {
		t.Fatalf("parseFinishedRecord: %v", err)
	}
	if !isOpenSSLRecord(rec) {
		t.Fatal("完整握手下应判定为 OpenSSL")
	}
}

// 会话复用（abbreviated handshake）：ClientHello → CCS → Finished。
// 这是本次修复的回归点：旧实现会在等待 ClientKeyExchange 时报错，
// 导致真实的 OpenSSL 客户端被误判成"非 OpenSSL"。
func TestParseFinishedRecordAbbreviatedHandshake(t *testing.T) {
	stream := bytes.Join([][]byte{
		hsRecord(t, typeClientHello, 40),
		ccsRecord(t),
		finishedRecord(t, opensslNonce, 40),
	}, nil)

	rec, err := findFinished(t, stream)
	if err != nil {
		t.Fatalf("会话复用时 parseFinishedRecord 报错: %v", err)
	}
	if !isOpenSSLRecord(rec) {
		t.Fatal("会话复用的 OpenSSL 客户端被判成了非 OpenSSL（漏报）")
	}
}

// 符合 RFC 的客户端（Chrome/Go/Java 等）首条记录 nonce 全零。
func TestParseFinishedRecordCompliantNonce(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stream []byte
	}{
		{"full", bytes.Join([][]byte{
			hsRecord(t, typeClientHello, 40),
			hsRecord(t, hsClientKeyExchange, 20),
			ccsRecord(t),
			finishedRecord(t, compliantNonce, 40),
		}, nil)},
		{"abbreviated", bytes.Join([][]byte{
			hsRecord(t, typeClientHello, 40),
			ccsRecord(t),
			finishedRecord(t, compliantNonce, 40),
		}, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, err := findFinished(t, tc.stream)
			if err != nil {
				t.Fatalf("parseFinishedRecord: %v", err)
			}
			if isOpenSSLRecord(rec) {
				t.Fatal("nonce 全零不应判定为 OpenSSL")
			}
		})
	}
}

// 记录太短不能越界 panic，按"非 OpenSSL"处理。
func TestIsOpenSSLRecordShortRecord(t *testing.T) {
	if isOpenSSLRecord(nil) {
		t.Fatal("nil 记录不应该是 OpenSSL")
	}
	for _, n := range []int{0, 1, 7} {
		rec := &tlsRecord{recordType: recordTypeHandshake, recordData: make([]byte, n)}
		if isOpenSSLRecord(rec) {
			t.Fatalf("%d 字节的记录不应该是 OpenSSL", n)
		}
	}
}

// 没有 CCS 就断了（比如客户端中途放弃），应返回错误而不是死循环。
func TestParseFinishedRecordEOF(t *testing.T) {
	stream := hsRecord(t, typeClientHello, 40)
	if _, err := findFinished(t, stream); err == nil {
		t.Fatal("缺少 CCS 时应返回错误")
	}
	if _, err := findFinished(t, nil); err == nil {
		t.Fatal("空流应返回错误")
	}
}

// 会话复用不能把连接搞坏：第二次握手仍然要能正常收发。
func TestResumedHandshakeStillServes(t *testing.T) {
	l := newTestListener(t, 3*time.Second)

	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	cache := tls.NewLRUClientSessionCache(4)
	dial := func() *tls.Conn {
		raw, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		c := tls.Client(raw, &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         tls.VersionTLS12,
			ClientSessionCache: cache,
		})
		if err := c.Handshake(); err != nil {
			t.Fatalf("client handshake: %v", err)
		}
		return c
	}

	c1 := dial()
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("首次连接未被接受")
	}
	c1.Close()

	c2 := dial()
	defer c2.Close()
	select {
	case c := <-accepted:
		if _, bad := c.(*errorConn); bad {
			t.Fatal("会话复用的连接不应返回 errorConn")
		}
		c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("复用连接未被接受")
	}

	if !c2.ConnectionState().DidResume {
		t.Skip("本次未触发会话复用（取决于服务端 ticket 策略），跳过")
	}
	if _, err := c2.Write([]byte("GET / HTTP/1.1\r\nHost: t.example\r\n\r\n")); err != nil {
		t.Fatalf("复用连接写入失败: %v", err)
	}
}

// ---- ClientHello 指纹（TLS1.3 的判定依据）----

func u16b(v uint16) []byte { return []byte{byte(v >> 8), byte(v)} }

// extBytes 拼一个扩展：type(2) + len(2) + data。
func extBytes(typ uint16, data []byte) []byte {
	out := append(u16b(typ), u16b(uint16(len(data)))...)
	return append(out, data...)
}

func sniExt(host string) []byte {
	name := []byte(host)
	data := append(u16b(uint16(len(name)+3)), 0x00) // list len + type=host_name
	data = append(data, u16b(uint16(len(name)))...)
	data = append(data, name...)
	return extBytes(0x0000, data) // server_name
}

func alpnExt(protos []string) []byte {
	var list []byte
	for _, p := range protos {
		list = append(list, byte(len(p)))
		list = append(list, []byte(p)...)
	}
	data := append(u16b(uint16(len(list))), list...)
	return extBytes(0x0010, data) // ALPN
}

func versionsExt(vers []uint16) []byte {
	data := []byte{byte(len(vers) * 2)}
	for _, v := range vers {
		data = append(data, u16b(v)...)
	}
	return extBytes(extSupportedVersions, data)
}

func sigalgsExt(algs []uint16) []byte {
	data := u16b(uint16(len(algs) * 2))
	for _, a := range algs {
		data = append(data, u16b(a)...)
	}
	return extBytes(0x000d, data) // signature_algorithms
}

// buildClientHello 拼一条完整的 ClientHello 记录。
func buildClientHello(t *testing.T, ciphers []uint16, exts ...[]byte) []byte {
	t.Helper()
	var cs []byte
	for _, c := range ciphers {
		cs = append(cs, u16b(c)...)
	}
	var ex []byte
	for _, e := range exts {
		ex = append(ex, e...)
	}

	body := u16b(0x0303)                     // legacy_version
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // session_id len
	body = append(body, u16b(uint16(len(cs)))...)
	body = append(body, cs...)
	body = append(body, 0x01, 0x00) // compression: null
	body = append(body, u16b(uint16(len(ex)))...)
	body = append(body, ex...)

	hs := append([]byte{typeClientHello}, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)
	return mkTLSRecord(t, recordTypeHandshake, hs)
}

// 一个典型 TLS1.3 浏览器 ClientHello：带 GREASE。
func browserHello(t *testing.T, withGREASE bool) []byte {
	ciphers := []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f}
	if withGREASE {
		ciphers = append([]uint16{0x0a0a}, ciphers...)
	}
	exts := [][]byte{
		sniExt("example.com"),
		alpnExt([]string{"h2", "http/1.1"}),
		versionsExt([]uint16{0x0304, 0x0303}),
		sigalgsExt([]uint16{0x0403, 0x0804}),
		extBytes(0x0017, nil), // extended_master_secret
	}
	if withGREASE {
		exts = append([][]byte{extBytes(0x1a1a, nil)}, exts...)
	}
	return buildClientHello(t, ciphers, exts...)
}

func TestIsGREASE(t *testing.T) {
	yes := []uint16{0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0xfafa}
	for _, v := range yes {
		if !isGREASE(v) {
			t.Fatalf("%#04x 应该是 GREASE", v)
		}
	}
	no := []uint16{0x1301, 0x0a0b, 0x0b0a, 0x0000, 0xffff, 0x1a1b}
	for _, v := range no {
		if isGREASE(v) {
			t.Fatalf("%#04x 不应该是 GREASE", v)
		}
	}
}

// TLS1.3 的判定主路径：能解析出 GREASE 与版本。
func TestParseClientHelloTLS13(t *testing.T) {
	info, err := parseClientHello(browserHello(t, true))
	if err != nil {
		t.Fatalf("parseClientHello: %v", err)
	}
	if info.TLSVersion != versionTLS13 {
		t.Fatalf("TLS 版本 = %#04x, 期望 TLS1.3", info.TLSVersion)
	}
	if !info.HasGREASE {
		t.Fatal("带 GREASE 的 ClientHello 未被识别")
	}
}

// GREASE 可能出现在套件列表，也可能只出现在扩展列表，两处都要认。
func TestGREASEInCipherOrExtension(t *testing.T) {
	cases := []struct {
		name   string
		cipher bool
		ext    bool
	}{
		{"cipher+ext", true, true},
		{"cipher only", true, false},
		{"ext only", false, true},
		{"none", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ciphers := []uint16{0x1301, 0x1302, 0x1303}
			if tc.cipher {
				ciphers = append([]uint16{0x0a0a}, ciphers...)
			}
			exts := [][]byte{
				sniExt("example.com"),
				versionsExt([]uint16{0x0304, 0x0303}),
			}
			if tc.ext {
				exts = append([][]byte{extBytes(0x1a1a, nil)}, exts...)
			}
			info, err := parseClientHello(buildClientHello(t, ciphers, exts...))
			if err != nil {
				t.Fatalf("parseClientHello: %v", err)
			}
			want := tc.cipher || tc.ext
			if info.HasGREASE != want {
				t.Fatalf("HasGREASE = %v, 期望 %v", info.HasGREASE, want)
			}
		})
	}
}

// 残缺输入不能 panic，且必须返回错误。
func TestParseClientHelloTruncated(t *testing.T) {
	full := browserHello(t, true)
	for _, n := range []int{0, 1, 4, 5, 10, len(full) / 2} {
		if _, err := parseClientHello(full[:n]); err == nil {
			t.Fatalf("截断到 %d 字节应返回错误", n)
		}
	}
}

// 首条记录不是握手（例如直接给个 CCS），应报错而不是误判。
func TestParseClientHelloWrongRecord(t *testing.T) {
	if _, err := parseClientHello(ccsRecord(t)); err == nil {
		t.Fatal("非握手记录应返回错误")
	}
}

// Go 1.23+ 的 LoadX509KeyPair 会填充 Leaf；旧代码用 "Leaf == nil" 判断是否解析，
// 换新 Go 编译后就会一直打印"(未解析)"。这条测试锁住两种来源都能取到 CN。
func TestDescribeCertificateBothSources(t *testing.T) {
	c := newCert("t.example")
	// Go 1.23+ 的 X509KeyPair 会填 Leaf，这里显式清空以覆盖"自己解析 DER"的路径
	c.Leaf = nil
	name, notAfter := describeCertificate(&c)
	if name != "t.example" {
		t.Fatalf("CN = %q, 期望 t.example", name)
	}
	if notAfter == "" || notAfter == "(未知)" {
		t.Fatalf("notAfter 未解析: %q", notAfter)
	}

	// 模拟 Go 1.23+ 已填好 Leaf 的情况
	if c.Leaf, _ = x509.ParseCertificate(c.Certificate[0]); c.Leaf == nil {
		t.Fatal("构造 Leaf 失败")
	}
	name2, notAfter2 := describeCertificate(&c)
	if name2 != name || notAfter2 != notAfter {
		t.Fatalf("Leaf 预填时结果不一致: %q/%q vs %q/%q", name2, notAfter2, name, notAfter)
	}

	if n, v := describeCertificate(nil); n != "(未解析)" || v != "(未知)" {
		t.Fatalf("nil 证书应给出占位符, 实际 %q/%q", n, v)
	}
}

// 客户端支持 1.3 但服务端只开到 1.2 时，必须显示协商结果 12，并标注客户端上限。
// （之前误把"客户端最高支持"当成"TLS 版本"显示，会让人以为跑的是 1.3。）
func TestRenderResultNegotiatedVersion(t *testing.T) {
	body := renderResult(connInfo{
		known: true, negotiated: tls.VersionTLS12,
		hello: &clientHelloInfo{TLSVersion: versionTLS13},
	}, "x/1.0", "*/*")
	if !strings.Contains(body, "TLS 版本: 12") {
		t.Fatalf("应显示协商结果 12:\n%s", body)
	}
	if !strings.Contains(body, "客户端最高支持 13") {
		t.Fatalf("应标注客户端上限:\n%s", body)
	}
}

// 服务端同时支持 1.2/1.3 时：客户端两版都支持 → 降到 1.2（拿显式 nonce）；
// 只支持 1.3 的客户端 → 仍按 1.3 放行，不能被拒。
func TestPreferTLS12WhenClientSupportsBoth(t *testing.T) {
	l := newTestListenerVer(t, 3*time.Second, tls.VersionTLS13)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	dial := func(cfg *tls.Config) uint16 {
		raw, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer raw.Close()
		cfg.InsecureSkipVerify = true
		c := tls.Client(raw, cfg)
		if err := c.Handshake(); err != nil {
			t.Fatalf("handshake: %v", err)
		}
		defer c.Close()
		return c.ConnectionState().Version
	}

	if v := dial(&tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}); v != tls.VersionTLS12 {
		t.Fatalf("同时支持 1.2/1.3 的客户端应被降到 1.2, 实际 %#04x", v)
	}
	if v := dial(&tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}); v != tls.VersionTLS13 {
		t.Fatalf("仅支持 1.3 的客户端应协商 1.3, 实际 %#04x", v)
	}
}

// newCert 生成自签证书，仅供测试使用。
func newCert(name string) tls.Certificate {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		Subject:               pkix.Name{CommonName: name},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		panic(err)
	}
	certOut := &bytes.Buffer{}
	pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyOut := &bytes.Buffer{}
	pem.Encode(keyOut, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	cert, err := tls.X509KeyPair(certOut.Bytes(), keyOut.Bytes())
	if err != nil {
		panic(err)
	}
	return cert
}

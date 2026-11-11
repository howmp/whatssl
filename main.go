package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os/signal"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type contextKey string

// connInfoKey 存放握手阶段收集的信息，供 detectionHandler 取用。
const connInfoKey contextKey = "connInfo"

// connInfo 汇总一条连接的全部检测输入。
// 放在一个结构体里，比在 context 上挂四五个 key 更好读，也少四次类型断言。
type connInfo struct {
	known      bool             // nonce 判据是否适用（仅 TLS1.2 + AES-GCM）
	isOpenSSL  bool             // 仅当 known 为真时有意义
	negotiated uint16           // 协商结果；不是客户端支持的最高版本
	hello      *clientHelloInfo // ClientHello 解析失败时为 nil
}

func main() {
	addr := flag.String("addr", "0.0.0.0:8443", "监听地址")
	certFile := flag.String("cert", "./certs/whatssl.guage.cool.crt", "证书文件")
	keyFile := flag.String("key", "./certs/whatssl.guage.cool.key", "私钥文件")
	// 证书由 caddy 续期后只写磁盘，这里轮询检测变化并热加载，
	// 不再依赖 cron 每天重启进程。
	certInterval := flag.Duration("cert-reload-interval", time.Minute, "证书文件检查间隔")
	certWarnBefore := flag.Duration("cert-warn-before", 14*24*time.Hour, "证书剩余有效期低于该值时告警")
	// 握手是在 Accept() 里同步完成的，而 http.Server 串行调用 Accept()。
	// 也就是说：一个“连上但不发 ClientHello”的连接会把整个服务的 accept 循环卡死，
	// 后面的正常请求全部排队等它。所以握手必须有时间上限。
	handshakeTimeout := flag.Duration("handshake-timeout", 10*time.Second, "TLS 握手超时")
	flag.Parse()

	reloader, err := newCertReloader(*certFile, *keyFile, *certInterval, *certWarnBefore)
	if err != nil {
		log.Fatalf("初始证书载入失败: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go reloader.run(ctx)
	go warnLoop(ctx, reloader)

	// 固定同时支持 TLS1.2 / TLS1.3，不再提供开关。
	// 1.2 走显式 nonce 判据（能说出具体 TLS 库），1.3 走 GREASE（只能说像不像浏览器）。
	l, err := newTlsListener(*addr, reloader.getCertificate, *handshakeTimeout, tls.VersionTLS13)
	if err != nil {
		log.Fatal(err)
	}
	httpServer := http.Server{
		Addr:              *addr,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       60 * time.Second,
		Handler:           http.HandlerFunc(detectionHandler),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			ci := &connInfo{}
			if tlsConn, ok := c.(*tls.Conn); ok {
				ci.negotiated = tlsConn.ConnectionState().Version
				if fConn, ok := tlsConn.NetConn().(*filterConn); ok {
					ci.known = fConn.opensslKnown
					ci.isOpenSSL = fConn.isOpenSSL
					ci.hello = fConn.hello
				}
			}
			return context.WithValue(ctx, connInfoKey, ci)
		},
	}
	log.Println("listening on", *addr)
	go func() {
		<-ctx.Done()
		log.Println("收到退出信号, 关闭中")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()
	// 之前这里是 panic(httpServer.Serve(l))：任何 accept 错误（fd 耗尽、临时网络错误）
	// 都会让进程直接退出。现在退出码正常交给 systemd，配合 unit 里的 Restart=always 拉起。
	if err := httpServer.Serve(l); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

// detectionHandler 输出四项检测结果：TLS 库、GREASE、User-Agent、Accept。
// 文案差异要一眼可辨：旧版 “you are using OpenSSL” 和 “you are't using OpenSSL”
// 只差一个 't'，肉眼扫过去极易看错，而这个页面的全部意义就是让人一眼看出结论。
func detectionHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")

	ci, _ := r.Context().Value(connInfoKey).(*connInfo)
	if ci == nil {
		ci = &connInfo{}
	}
	fmt.Fprint(w, renderResult(*ci, r.Header.Get("User-Agent"), r.Header.Get("Accept")))
}

// renderResult 拼响应正文。四项固定输出，缺值写"(空)/(未知)"，不省略行，
// 这样一眼能看出"客户端没发这个头"和"发了但没显示"的区别。
func renderResult(ci connInfo, ua, accept string) string {
	tlsLib := "无法判定"
	switch {
	case !ci.known:
		// TLS1.3 与 ChaCha20 都没有显式 nonce，保持原样
	case ci.isOpenSSL:
		tlsLib = "OpenSSL"
	default:
		tlsLib = "非 OpenSSL"
	}

	grease := "未知"
	if ci.hello != nil {
		grease = "无"
		if ci.hello.HasGREASE {
			grease = "有"
		}
	}
	if ua == "" {
		ua = "(空)"
	}
	if accept == "" {
		accept = "(空)"
	}

	// 显示的是**协商结果**，不是客户端支持的最高版本——两者常被搞混：
	// 客户端可能支持 1.3，但服务端只开到 1.2，实际跑的是 1.2。
	ver := "-"
	if ci.negotiated != 0 {
		ver = versionTag(ci.negotiated)
		if ci.hello != nil && ci.hello.TLSVersion > ci.negotiated {
			ver += fmt.Sprintf("（客户端最高支持 %s）", versionTag(ci.hello.TLSVersion))
		}
	}

	var verdict, note string
	switch {
	case ci.hello == nil:
		verdict = "未知"
		note = "ClientHello 解析失败或非 TLS 连接"
	case ci.hello.HasGREASE:
		verdict = "疑似浏览器"
		note = "携带 GREASE：Chrome / Edge / Firefox / Safari"
	case !ci.known:
		verdict = "非浏览器"
		note = "无 GREASE；TLS1.3 没有显式 nonce，TLS 库不可判定"
	case ci.isOpenSSL:
		verdict = "自动化工具"
		note = "OpenSSL + 无 GREASE，典型: curl / python requests / PHP"
	default:
		verdict = "非浏览器"
		note = "非 OpenSSL + 无 GREASE，典型: Go / Java / Windows Schannel / 脚本"
	}

	return fmt.Sprintf(`==================================================
  检测结果
==================================================
TLS 库: %s
GREASE: %s
User-Agent: %s
Accept: %s

TLS 版本: %s
判定: %s（%s）
`, tlsLib, grease, ua, accept, ver, verdict, note)
}

// filterConn 在握手期间把客户端发来的字节抄一份，供事后解析。
// 握手一旦完成就置 done，后续应用数据不再缓存。
type filterConn struct {
	net.Conn
	buf          *bytes.Buffer
	done         *atomic.Bool
	isOpenSSL    bool
	opensslKnown bool // nonce 判据是否适用（仅 TLS1.2 + AES-GCM）
	hello        *clientHelloInfo
}

func (c *filterConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if !c.done.Load() {
		c.buf.Write(b[:n])
	}
	return n, err
}

// tlsListener 只向上层交付"已完成 TLS 握手"的连接。
//
// ⚠ 握手不能在 Accept() 里同步做：上层 http.Server 是串行调用 Accept() 的，
// 一条"连上不发 ClientHello"的慢连接会把整个 accept 循环卡住，期间所有新连接
// 都得排队（实测卡满整整一个 handshake-timeout：正常请求耗时 10.01s）。
// 所以这里自己起后台循环 accept，用独立 goroutine 并发完成握手，
// 握手好的连接排进 conns 交给上层；慢连接只占用它自己的 goroutine。
type tlsListener struct {
	ln       net.Listener
	config   *tls.Config
	timeout  time.Duration
	conns    chan net.Conn // 已握手完成、等待上层取用
	closed   chan struct{} // 关闭后唤醒所有阻塞在 Accept 上的调用
	closeOne sync.Once
}

// handshakeConcurrency 限制同时进行中的握手数量。
// 达到上限后 acceptLoop 会自然暂停 accept（背压），
// 避免大量半开连接把内存/goroutine 吃光。
const handshakeConcurrency = 256

// newTlsListener 启动监听并返回一个只交付已握手连接的 listener。
// getCertificate 由 certReloader 提供，握手热路径不读磁盘。
// handshakeTimeout 是 TLS 握手阶段的时间上限，<=0 表示不限制（不推荐）。
func newTlsListener(addr string, getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error), handshakeTimeout time.Duration, maxVersion uint16) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if maxVersion == 0 {
		maxVersion = tls.VersionTLS12
	}
	config := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		MaxVersion:     maxVersion,
		GetCertificate: getCertificate,
		// 显式只宣告 http/1.1。whatssl 只回一个纯文本响应，没有任何 HTTP/2 framing，
		// 一旦有人误加 h2，客户端协商成功后拿到的是无法解析的流。
		// 注意这只管 TCP；HTTP/3(QUIC) 在 UDP 上，根本不会经过这个进程，
		// 需要在 caddy 侧用 servers :443 { protocols h1 h2 } 关掉。
		NextProtos:   []string{"http/1.1"},
		CipherSuites: explicitNonceSuites,
	}
	// 同时支持 1.3 时，对"也支持 1.2"的客户端主动降到 1.2。
	//
	// 原因：TLS1.2 记录里有明文显式 nonce，能判出具体 TLS 库（OpenSSL / 非 OpenSSL）；
	// 1.3 把这个字段取消成派生值，只能看 GREASE。既然多数客户端同时支持两版，
	// 服务端选低版本就能拿到更多信息——这不是降级攻击，服务端本来就有选择权。
	// 只支持 1.3 的客户端返回 nil，仍按 1.3 放行，不会被拒。
	if maxVersion >= tls.VersionTLS13 {
		config.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			if !slices.Contains(chi.SupportedVersions, tls.VersionTLS12) {
				return nil, nil // 只会 1.3，用原配置
			}
			downgraded := config.Clone()
			// 清掉回调：HelloRetryRequest 会再走一次 ClientHello 解析，避免重复进入
			downgraded.GetConfigForClient = nil
			downgraded.MaxVersion = tls.VersionTLS12
			return downgraded, nil
		}
	}
	l := &tlsListener{
		ln:      ln,
		config:  config,
		timeout: handshakeTimeout,
		conns:   make(chan net.Conn, handshakeConcurrency),
		closed:  make(chan struct{}),
	}
	go l.acceptLoop()
	return l, nil
}

func (l *tlsListener) Addr() net.Addr { return l.ln.Addr() }

// acceptLoop 串行 accept 原始连接，每条连接交给独立 goroutine 完成握手。
func (l *tlsListener) acceptLoop() {
	sem := make(chan struct{}, handshakeConcurrency)
	for {
		raw, err := l.ln.Accept()
		if err != nil {
			return // 底层 listener 已关闭
		}
		select {
		case sem <- struct{}{}: // 拿一个并发握手许可，拿不到就自然背压
		case <-l.closed:
			raw.Close()
			return
		}
		go func(c net.Conn) {
			defer func() { <-sem }()
			l.conns <- l.handshake(c)
		}(raw)
	}
}

// handshake 完成单条连接的 TLS 握手，并在此确定检测结果。
func (l *tlsListener) handshake(raw net.Conn) net.Conn {
	// 先给握手整个一个 deadline，握手成功后清掉；
	// 否则一条"连上不发 ClientHello"的连接会一直占着 goroutine。
	if l.timeout > 0 {
		_ = raw.SetDeadline(time.Now().Add(l.timeout))
	}
	fc := &filterConn{Conn: raw, buf: &bytes.Buffer{}, done: &atomic.Bool{}}
	tlsConn := tls.Server(fc, l.config)
	if err := tlsConn.Handshake(); err != nil {
		// 握手失败（含超时）时把错误包成 conn 返回：上层 http.Server 会把它当作
		// 读错误立即关闭这条连接。
		return &errorConn{tlsConn, err}
	}
	// 握手已完成，握手期的 deadline 完成使命，撤掉，否则正常的慢速 HTTP
	// 交互会被它误杀（HTTP 阶段改由 http.Server 的 ReadHeaderTimeout / IdleTimeout 负责）。
	_ = fc.SetDeadline(time.Time{})
	fc.done.Store(true)

	// ClientHello 是明文，TLS1.2/1.3 都在，先取它。
	// 解析失败不影响连接本身，只是没有指纹可用。
	// 注意 hello.TLSVersion 是客户端支持的**最高**版本，不代表协商结果。
	st := tlsConn.ConnectionState()
	if hello, err := parseClientHello(fc.buf.Bytes()); err == nil {
		fc.hello = hello
		log.Printf("clienthello grease=%v client_max=%s negotiated=%s",
			hello.HasGREASE, versionTag(hello.TLSVersion), versionTag(st.Version))
	}

	// nonce 判据只在 TLS1.2 + AES-GCM 下成立：
	//   - TLS1.3 的 nonce = IV XOR seq，不随记录发送；
	//   - TLS1.2 的 ChaCha20（RFC7905）也没有显式 nonce。
	// 这两种情况下记录前 8 字节是密文，照旧比对会必然误判成 OpenSSL。
	if st.Version == tls.VersionTLS12 && isGCMSuite(st.CipherSuite) {
		if record, err := parseFinishedRecord(fc.buf.Bytes()); err == nil {
			fc.isOpenSSL = isOpenSSLRecord(record)
			fc.opensslKnown = true
		}
	}
	return tlsConn
}

// 只提供 TLS1.2 中"带显式 nonce"的 AES-GCM 套件。
//
// 为什么要限定：ChaCha20-Poly1305（RFC 7905）在 TLS1.2 里没有显式 nonce，
// 记录前 8 字节直接是密文，拿它比对会把任何客户端都误判成 OpenSSL。
// 既然判据依赖这个字段，就只保留真正带它的套件。
var explicitNonceSuites = []uint16{
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
}

// isGCMSuite 判断是否为使用显式 nonce 的 AES-GCM 套件（仅 TLS1.2 有意义）。
func isGCMSuite(s uint16) bool { return slices.Contains(explicitNonceSuites, s) }

// Accept 交给上层（http.Server）一条已握手完成的连接。
func (l *tlsListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *tlsListener) Close() error {
	l.closeOne.Do(func() { close(l.closed) })
	return l.ln.Close()
}

type errorConn struct {
	net.Conn
	err error
}

func (c *errorConn) Read(b []byte) (int, error) {
	return 0, c.err
}

func (c *errorConn) Write(b []byte) (int, error) {
	return 0, c.err
}

const recordHeaderLen = 5

const (
	recordTypeChangeCipherSpec = 20
	recordTypeHandshake        = 22

	typeClientHello uint8 = 1
)

type tlsRecord struct {
	recordType uint8
	recordData []byte
}

// nextRecord 从字节流里切出第一条 TLS 记录，返回记录与剩余字节。
// 握手字节本来就整段缓存在 filterConn.buf 里，所以按切片走比 io.Reader 更直接。
func nextRecord(b []byte) (tlsRecord, []byte, error) {
	if len(b) < recordHeaderLen {
		return tlsRecord{}, nil, fmt.Errorf("记录头不足 %d 字节", recordHeaderLen)
	}
	n := int(b[3])<<8 | int(b[4])
	if len(b) < recordHeaderLen+n {
		return tlsRecord{}, nil, fmt.Errorf("记录体不足: 需要 %d, 实际 %d", n, len(b)-recordHeaderLen)
	}
	return tlsRecord{
		recordType: b[0],
		recordData: b[recordHeaderLen : recordHeaderLen+n],
	}, b[recordHeaderLen+n:], nil
}

// isOpenSSLRecord 判断一条加密的 Finished 记录是否来自 OpenSSL。
//
// TLS1.2 + AES-GCM 下，加密记录的前 8 字节是发送方自选的显式 nonce
// （RFC 5288 §3）。OpenSSL 把它填成"随机起点 + 每条递增"，Go 则直接填序列号，
// 于是首条记录是否全零就成了稳定判据。注意这与隐式序列号是两回事，
// 后者按 RFC 5246 必须从 0 开始，OpenSSL 并没有违反。
func isOpenSSLRecord(rec *tlsRecord) bool {
	// 记录短于 8 字节时无法判定，按"非 OpenSSL"处理，避免越界 panic。
	if rec == nil || len(rec.recordData) < 8 {
		return false
	}
	return !bytes.Equal(rec.recordData[:8], []byte{0, 0, 0, 0, 0, 0, 0, 0})
}

// parseFinishedRecord 返回 ChangeCipherSpec 之后的第一条 handshake 记录，
// 也就是加密的 Finished。
//
// 不校验 ClientHello → [Certificate] → ClientKeyExchange → [CertificateVerify]
// → CCS → Finished 的顺序，原因有两点：
//
//  1. 握手完整性已由 tls.Conn.Handshake() 保证，这里只需定位那条加密记录；
//  2. 会话复用（abbreviated handshake）时客户端只发 ClientHello → CCS →
//     Finished，没有 Certificate 也没有 ClientKeyExchange。严格校验会在等
//     ClientKeyExchange 时读到 CCS 而报错，导致真实的 OpenSSL 客户端被判成
//     "非 OpenSSL"。
func parseFinishedRecord(stream []byte) (*tlsRecord, error) {
	sawCCS := false
	for len(stream) > 0 {
		record, rest, err := nextRecord(stream)
		if err != nil {
			return nil, err
		}
		switch {
		case record.recordType == recordTypeChangeCipherSpec:
			sawCCS = true
		case sawCCS && record.recordType == recordTypeHandshake:
			return &record, nil
		}
		stream = rest
	}
	return nil, fmt.Errorf("没有找到 CCS 之后的加密记录")
}

package main

import "fmt"

// 本文件从 ClientHello 里取 GREASE 标志，用于 TLS 1.3 下的判定。
//
// 为什么需要它：§2 的"Finished 记录前 8 字节"依赖 TLS 1.2 的显式 nonce。
// TLS 1.3 的 per-record nonce 由 HKDF 派生的 IV 与序列号异或得到，不随记录
// 发送（RFC8446 §5.3），且所有加密记录（含 Finished）外层都是
// application_data，服务端看不到可判定的字段。因此 1.3 只能看握手明文。
//
// 只保留一条判据：GREASE。Chrome / Edge / Firefox / Safari 都发 GREASE，
// curl(OpenSSL)、Go、Java 都不发——一个比特就能分出"像不像浏览器"。

const (
	extSupportedVersions uint16 = 0x002b

	versionTLS13 uint16 = 0x0304
)

// clientHelloInfo 是服务端从 ClientHello 里取到的判定信息。
type clientHelloInfo struct {
	HasGREASE  bool   // 是否携带 GREASE 值
	TLSVersion uint16 // 支持的最高版本（取自 supported_versions）
}

// isGREASE 判断一个 16 位值是否是 GREASE（RFC 8701）。
// GREASE 取值形如 0x0a0a、0x1a1a … 0xfafa：高低字节相同，且低半字节为 0xa。
func isGREASE(v uint16) bool {
	hi, lo := byte(v>>8), byte(v)
	return hi == lo && hi&0x0f == 0x0a
}

// parseClientHello 从握手记录流里解析 ClientHello。
// 只接受"第一条记录就是 ClientHello"的常规情形；不完整或不合法一律返回错误，
// 调用方按"无信息"处理，不能因此影响连接本身。
func parseClientHello(stream []byte) (*clientHelloInfo, error) {
	rec, rest, err := nextRecord(stream)
	if err != nil {
		return nil, err
	}
	if rec.recordType != recordTypeHandshake {
		return nil, fmt.Errorf("首条记录不是握手记录: type=%d", rec.recordType)
	}
	data := rec.recordData
	if len(data) < 4 {
		return nil, fmt.Errorf("握手头不完整: %d 字节", len(data))
	}
	if data[0] != typeClientHello {
		return nil, fmt.Errorf("首条握手消息不是 ClientHello: type=%d", data[0])
	}
	// ClientHello 可能被拆到多条记录里，按握手长度把后续记录拼上。
	hsLen := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	body := data[4:]
	for len(body) < hsLen && len(rest) > 0 {
		next, tail, err := nextRecord(rest)
		if err != nil {
			break
		}
		body = append(body, next.recordData...)
		rest = tail
	}
	if len(body) < hsLen {
		return nil, fmt.Errorf("ClientHello 不完整: 需要 %d, 实际 %d", hsLen, len(body))
	}
	return parseClientHelloBody(body[:hsLen])
}

type cursor struct {
	b   []byte
	pos int
}

func (c *cursor) take(n int) ([]byte, error) {
	if n < 0 || c.pos+n > len(c.b) {
		return nil, fmt.Errorf("越界: pos=%d n=%d len=%d", c.pos, n, len(c.b))
	}
	out := c.b[c.pos : c.pos+n]
	c.pos += n
	return out, nil
}

func (c *cursor) u8() (int, error) {
	b, err := c.take(1)
	if err != nil {
		return 0, err
	}
	return int(b[0]), nil
}

func (c *cursor) u16() (uint16, error) {
	b, err := c.take(2)
	if err != nil {
		return 0, err
	}
	return uint16(b[0])<<8 | uint16(b[1]), nil
}

func parseClientHelloBody(body []byte) (*clientHelloInfo, error) {
	c := &cursor{b: body}
	info := &clientHelloInfo{}

	legacyVer, err := c.u16()
	if err != nil {
		return nil, err
	}
	info.TLSVersion = legacyVer

	if _, err := c.take(32); err != nil { // random
		return nil, err
	}
	sidLen, err := c.u8()
	if err != nil {
		return nil, err
	}
	if _, err := c.take(sidLen); err != nil {
		return nil, err
	}
	csLen, err := c.u16()
	if err != nil {
		return nil, err
	}
	csBytes, err := c.take(int(csLen))
	if err != nil {
		return nil, err
	}
	if len(csBytes)%2 != 0 {
		return nil, fmt.Errorf("套件列表长度不是偶数: %d", len(csBytes))
	}
	for i := 0; i < len(csBytes); i += 2 {
		if isGREASE(uint16(csBytes[i])<<8 | uint16(csBytes[i+1])) {
			info.HasGREASE = true
		}
	}

	compLen, err := c.u8()
	if err != nil {
		return nil, err
	}
	if _, err := c.take(compLen); err != nil {
		return nil, err
	}

	if c.pos < len(c.b) { // extensions 可缺省
		extLen, err := c.u16()
		if err != nil {
			return nil, err
		}
		extBytes, err := c.take(int(extLen))
		if err != nil {
			return nil, err
		}
		ec := &cursor{b: extBytes}
		for ec.pos < len(ec.b) {
			id, err := ec.u16()
			if err != nil {
				return nil, err
			}
			l, err := ec.u16()
			if err != nil {
				return nil, err
			}
			data, err := ec.take(int(l))
			if err != nil {
				return nil, err
			}
			if isGREASE(id) {
				info.HasGREASE = true
				continue
			}
			if id == extSupportedVersions {
				if v := parseSupportedVersions(data); v > 0 {
					info.TLSVersion = v
				}
			}
		}
	}
	return info, nil
}

// parseSupportedVersions 返回列表里最高的版本（GREASE 已跳过）。
func parseSupportedVersions(b []byte) uint16 {
	if len(b) < 1 {
		return 0
	}
	n := int(b[0])
	b = b[1:]
	if n > len(b) {
		n = len(b)
	}
	var best uint16
	for i := 0; i+1 < n; i += 2 {
		v := uint16(b[i])<<8 | uint16(b[i+1])
		if isGREASE(v) {
			continue
		}
		if v > best {
			best = v
		}
	}
	return best
}

// versionTag 把协商版本转成可读标签，供日志与页面展示。
func versionTag(v uint16) string {
	switch v {
	case versionTLS13:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	}
	return "00"
}

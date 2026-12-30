// tlsprobe: отправляет готовый ClientHello (.bin или hex-дамп) на указанные IP
// и показывает, что ответил сервер: ServerHello, TLS-алерт, RST, тишина и т.д.
//
// Использование:
//
//	tlsprobe hello.bin 143.204.238.52
//	tlsprobe hello.bin 52.3.186.231 44.213.139.148:8443 -timeout 3s
//	tlsprobe pubg.bin wt.bin 143.204.238.52         (матрица: каждый файл на каждый IP)
//	tlsprobe -bin hello.bin -ip 1.2.3.4,5.6.7.8 -port 443
//
// Аргументы без флагов: всё, что похоже на IP/хост, считается целью,
// всё остальное считается файлом с hello.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"
)

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

type hello struct {
	path string
	data []byte
	sni  string
}

type result struct {
	hello   *hello
	target  string
	verdict string
	detail  string
	took    time.Duration
}

func main() {
	var bins, ips listFlag
	port := flag.Int("port", 443, "порт по умолчанию, если у цели он не указан")
	dialTO := flag.Duration("timeout", 3*time.Second, "таймаут подключения (SYN)")
	readTO := flag.Duration("read", 3*time.Second, "сколько ждать ответ после отправки hello")
	conc := flag.Int("c", 4, "сколько целей проверять параллельно")
	showHex := flag.Bool("hex", false, "показывать первые байты ответа")
	flag.Var(&bins, "bin", "файл с ClientHello (можно несколько, через запятую или повторять флаг)")
	flag.Var(&ips, "ip", "IP или host[:port] (можно несколько)")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Использование: tlsprobe [флаги] hello.bin IP [IP ...]\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	for _, a := range flag.Args() {
		if looksLikeTarget(a) {
			ips = append(ips, a)
		} else {
			bins = append(bins, a)
		}
	}
	if len(bins) == 0 || len(ips) == 0 {
		flag.Usage()
		os.Exit(2)
	}

	var hellos []*hello
	for _, p := range bins {
		h, err := loadHello(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ошибка: %s: %v\n", p, err)
			os.Exit(2)
		}
		hellos = append(hellos, h)
	}

	type job struct {
		idx    int
		h      *hello
		target string
	}
	var jobs []job
	for _, h := range hellos {
		for _, ip := range ips {
			jobs = append(jobs, job{len(jobs), h, withPort(ip, *port)})
		}
	}
	results := make([]result, len(jobs))
	if *conc < 1 {
		*conc = 1
	}
	sem := make(chan struct{}, *conc)
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(j job) {
			defer wg.Done()
			defer func() { <-sem }()
			results[j.idx] = probe(j.h, j.target, *dialTO, *readTO, *showHex)
		}(j)
	}
	wg.Wait()

	for _, h := range hellos {
		fmt.Printf("hello: %s  (%d bytes, SNI: %s)\n", h.path, len(h.data), orDash(h.sni))
	}
	fmt.Println()
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	multi := len(hellos) > 1
	if multi {
		fmt.Fprintln(tw, "HELLO\tTARGET\tRESULT\tDETAIL\tTIME")
	} else {
		fmt.Fprintln(tw, "TARGET\tRESULT\tDETAIL\tTIME")
	}
	for _, r := range results {
		t := r.took.Round(time.Millisecond).String()
		if multi {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", baseName(r.hello.path), r.target, r.verdict, r.detail, t)
		} else {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.target, r.verdict, r.detail, t)
		}
	}
	tw.Flush()

	counts := map[string]int{}
	for _, r := range results {
		counts[r.verdict]++
	}
	var keys []string
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, counts[k]))
	}
	fmt.Printf("\n%s\n", strings.Join(parts, "  "))
}

// ---------- подключение и разбор ответа ----------

func probe(h *hello, target string, dialTO, readTO time.Duration, showHex bool) result {
	r := result{hello: h, target: target}
	start := time.Now()
	defer func() { r.took = time.Since(start) }()

	conn, err := net.DialTimeout("tcp", target, dialTO)
	if err != nil {
		r.verdict, r.detail = classifyNetErr(err, true)
		r.took = time.Since(start)
		return r
	}
	defer conn.Close()

	_ = conn.SetWriteDeadline(time.Now().Add(dialTO))
	if _, err := conn.Write(h.data); err != nil {
		v, d := classifyNetErr(err, false)
		r.verdict, r.detail = v, "при отправке hello: "+d
		r.took = time.Since(start)
		return r
	}
	_ = conn.SetReadDeadline(time.Now().Add(readTO))

	hdr := make([]byte, 5)
	n, err := io.ReadFull(conn, hdr)
	if err != nil {
		if n == 0 && (errors.Is(err, io.EOF)) {
			r.verdict, r.detail = "FIN", "сервер закрыл соединение без ответа"
		} else if n > 0 {
			r.verdict, r.detail = "PARTIAL", fmt.Sprintf("получено %d байт и обрыв: %s", n, errText(err))
		} else {
			r.verdict, r.detail = classifyNetErr(err, false)
		}
		r.took = time.Since(start)
		return r
	}

	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	body := make([]byte, 0, recLen)
	if recLen > 0 && recLen <= 1<<14+2048 {
		buf := make([]byte, recLen)
		m, _ := io.ReadFull(conn, buf)
		body = buf[:m]
	}
	r.took = time.Since(start)

	switch hdr[0] {
	case 0x16:
		r.verdict, r.detail = "SERVERHELLO", describeServerHello(body)
	case 0x15:
		r.verdict = "ALERT"
		if len(body) >= 2 {
			lvl := "warning"
			if body[0] == 2 {
				lvl = "fatal"
			}
			r.detail = fmt.Sprintf("%s: %s (%d)", lvl, alertName(body[1]), body[1])
		} else {
			r.detail = "алерт без тела (зашифрованный или обрезан)"
		}
	default:
		r.verdict = "OTHER"
		r.detail = fmt.Sprintf("первый байт 0x%02x, не TLS-запись", hdr[0])
	}
	if showHex {
		all := append(hdr, body...)
		if len(all) > 16 {
			all = all[:16]
		}
		r.detail += "  [" + hexSpaced(all) + "]"
	}
	return r
}

func describeServerHello(b []byte) string {
	// b: handshake-сообщение: type(1) len(3) version(2) random(32) sid_len(1) sid cipher(2) comp(1) ext_len(2) ext...
	if len(b) < 4 || b[0] != 0x02 {
		return "первая запись handshake, но не ServerHello"
	}
	if len(b) < 4+2+32+1 {
		return "ServerHello (обрезан)"
	}
	p := 4 + 2 + 32
	sl := int(b[p])
	p += 1 + sl
	if len(b) < p+3 {
		return "ServerHello (обрезан)"
	}
	cipher := binary.BigEndian.Uint16(b[p : p+2])
	p += 3 // шифр + compression
	version := "TLS1.2"
	if len(b) >= p+2 {
		el := int(binary.BigEndian.Uint16(b[p : p+2]))
		p += 2
		end := p + el
		if end > len(b) {
			end = len(b)
		}
		for p+4 <= end {
			t := binary.BigEndian.Uint16(b[p : p+2])
			l := int(binary.BigEndian.Uint16(b[p+2 : p+4]))
			p += 4
			if t == 0x002b && l == 2 && p+2 <= len(b) {
				if binary.BigEndian.Uint16(b[p:p+2]) == 0x0304 {
					version = "TLS1.3"
				}
			}
			p += l
		}
	}
	return fmt.Sprintf("%s, cipher 0x%04x", version, cipher)
}

// ---------- классификация сетевых ошибок ----------

func errnoOf(err error) (uintptr, bool) {
	var en syscall.Errno
	if errors.As(err, &en) {
		return uintptr(en), true
	}
	return 0, false
}

func classifyNetErr(err error, dialing bool) (string, string) {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		if dialing {
			return "SYN-TIMEOUT", "нет ответа на SYN (адрес молчит или фильтруется)"
		}
		return "READ-TIMEOUT", "hello ушёл, ответа нет (тишина)"
	}
	if en, ok := errnoOf(err); ok {
		switch {
		case en == uintptr(syscall.ECONNREFUSED) || en == 10061:
			return "REFUSED", "порт закрыт (RST на SYN)"
		case en == uintptr(syscall.ECONNRESET) || en == 10054:
			return "RST", "соединение сброшено после отправки hello"
		case en == uintptr(syscall.ECONNABORTED) || en == 10053:
			return "ABORTED", "соединение прервано локальной стороной или сетью"
		}
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "connection reset") || strings.Contains(s, "forcibly closed"):
		return "RST", "соединение сброшено"
	case strings.Contains(s, "refused"):
		return "REFUSED", "порт закрыт"
	case strings.Contains(s, "unreachable") || strings.Contains(s, "no route"):
		return "UNREACHABLE", errText(err)
	}
	return "ERROR", errText(err)
}

func errText(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && len(s) > 80 {
		s = s[i+2:]
	}
	return s
}

func alertName(d byte) string {
	names := map[byte]string{
		0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
		40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
		44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
		47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied", 50: "decode_error",
		51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security",
		80: "internal_error", 86: "inappropriate_fallback", 90: "user_canceled",
		100: "no_renegotiation", 109: "missing_extension", 110: "unsupported_extension",
		112: "unrecognized_name", 113: "bad_certificate_status_response",
		115: "unknown_psk_identity", 116: "certificate_required", 120: "no_application_protocol",
	}
	if n, ok := names[d]; ok {
		return n
	}
	return "unknown"
}

// ---------- загрузка hello ----------

var offsetRe = regexp.MustCompile(`^\s*[0-9a-fA-F]{4}\s{2,}`)

// loadHello принимает: бинарный файл (начинается с 16 03), hex одной строкой
// (Wireshark "Copy as Hex Stream") или дамп с offset-колонкой ("0000   16 03 01 ...").
func loadHello(path string) (*hello, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	data := raw
	if !(len(raw) >= 2 && raw[0] == 0x16 && raw[1] == 0x03) {
		var sb strings.Builder
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			line = offsetRe.ReplaceAllString(line, "")
			sb.WriteString(line)
		}
		txt := strings.NewReplacer(" ", "", "\t", "", "\r", "").Replace(sb.String())
		txt = strings.TrimPrefix(strings.TrimPrefix(txt, "0x"), "0X")
		dec, err := hex.DecodeString(txt)
		if err != nil {
			return nil, fmt.Errorf("не бинарный ClientHello и не hex-текст: %v", err)
		}
		data = dec
	}
	if len(data) < 6 || data[0] != 0x16 || data[1] != 0x03 {
		return nil, errors.New("данные не похожи на TLS-запись handshake (ожидается начало 16 03 ..)")
	}
	if data[5] != 0x01 {
		return nil, errors.New("в записи не ClientHello (ожидается тип 01 после заголовка записи)")
	}
	if want := int(binary.BigEndian.Uint16(data[3:5])) + 5; want != len(data) {
		fmt.Fprintf(os.Stderr, "предупреждение: %s: длина записи по заголовку %d, в файле %d байт\n", path, want, len(data))
	}
	return &hello{path: path, data: data, sni: extractSNI(data)}, nil
}

func extractSNI(b []byte) string {
	p := 5 + 4 + 2 + 32
	if len(b) < p+1 {
		return ""
	}
	p += 1 + int(b[p]) // session id
	if len(b) < p+2 {
		return ""
	}
	p += 2 + int(binary.BigEndian.Uint16(b[p:p+2])) // cipher suites
	if len(b) < p+1 {
		return ""
	}
	p += 1 + int(b[p]) // compression
	if len(b) < p+2 {
		return ""
	}
	end := p + 2 + int(binary.BigEndian.Uint16(b[p:p+2]))
	p += 2
	if end > len(b) {
		end = len(b)
	}
	for p+4 <= end {
		t := binary.BigEndian.Uint16(b[p : p+2])
		l := int(binary.BigEndian.Uint16(b[p+2 : p+4]))
		p += 4
		if t == 0 && p+5 <= len(b) && l >= 5 {
			nl := int(binary.BigEndian.Uint16(b[p+3 : p+5]))
			if p+5+nl <= len(b) {
				return string(b[p+5 : p+5+nl])
			}
		}
		p += l
	}
	return ""
}

// ---------- мелочи ----------

func looksLikeTarget(a string) bool {
	if _, err := os.Stat(a); err == nil {
		return false // существующий файл
	}
	if net.ParseIP(strings.Trim(a, "[]")) != nil {
		return true
	}
	if host, _, err := net.SplitHostPort(a); err == nil && host != "" {
		return true
	}
	return !strings.ContainsAny(a, `/\`) && !strings.HasSuffix(strings.ToLower(a), ".bin") &&
		!strings.HasSuffix(strings.ToLower(a), ".txt") && strings.Contains(a, ".")
}

func withPort(t string, def int) string {
	if _, _, err := net.SplitHostPort(t); err == nil {
		return t
	}
	t = strings.Trim(t, "[]")
	return net.JoinHostPort(t, strconv.Itoa(def))
}

func baseName(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func hexSpaced(b []byte) string {
	var buf bytes.Buffer
	for i, x := range b {
		if i > 0 {
			buf.WriteByte(' ')
		}
		fmt.Fprintf(&buf, "%02X", x)
	}
	return buf.String()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Package console 是本机控制台：查看状态、确认处置和修改设置。
package console

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/service"
)

//go:embed static
var static embed.FS

// Start 启动控制台，返回登录地址。它只监听本机，ctx 结束时停止。
func Start(ctx context.Context, svc *service.Service, port int) (loginURL string, err error) {
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return "", fmt.Errorf("控制台无法启动，可能已经在运行，或端口 %d 被占用，可以在 console.port 中更换：%w", port, err)
	}
	token := rand.Text()
	server := &http.Server{Handler: handler(svc, token), ReadHeaderTimeout: 10 * time.Second}
	go server.Serve(listener)
	context.AfterFunc(ctx, func() { server.Close() })
	return fmt.Sprintf("http://%s/login?token=%s", listener.Addr(), token), nil
}

func handler(svc *service.Service, token string) http.Handler {
	files, err := fs.Sub(static, "static")
	if err != nil {
		panic(err) // 路径写死在代码中，不会出错
	}
	private := http.NewServeMux()
	private.Handle("GET /", http.FileServerFS(files))
	api{svc}.register(private)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) { login(w, r, token) })
	mux.Handle("/", requireLogin(private, token))
	// 拦截其他网站借用维护者的浏览器发来的请求。
	return secure(http.NewCrossOriginProtection().Handler(mux))
}

const cookieName = "page_of_swords"

func login(w http.ResponseWriter, r *http.Request, token string) {
	if !same(r.URL.Query().Get("token"), token) {
		http.Error(w, "登录地址已失效，请使用最近一次启动时显示的地址。", http.StatusUnauthorized)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/", http.StatusSeeOther) // 让地址栏不再显示令牌
}

func requireLogin(next http.Handler, token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(cookieName); err != nil || !same(c.Value, token) {
			http.Error(w, "请使用启动时显示的登录地址打开控制台。", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// secure 只接受发往本机的请求，防止恶意网站把自己的域名指向 127.0.0.1 来访问控制台。
func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := (&url.URL{Host: r.Host}).Hostname()
		if host != "127.0.0.1" && host != "localhost" {
			http.Error(w, "控制台只能通过 127.0.0.1 或 localhost 访问。", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "+
			"base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

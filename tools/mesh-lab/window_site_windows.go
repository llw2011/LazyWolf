//go:build meshlab && windows

package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

// The two origins exist only during one SCM acceptance run. The second is
// a canary, not a real external site: a failed isolation check cannot send
// anything to the LAN or Internet.
type windowSite struct {
	app, canary *http.Server
	port        uint16
	events      *log.Logger
	cross       atomic.Int32
}

// runWindowSite exercises an installed host without creating another console,
// adding a listener on the LAN, or reading credentials. Stop after the grant
// has been removed. The hard timeout also bounds a forgotten fixture.
func runWindowSite() int {
	events := log.New(os.Stdout, "", log.Ltime|log.Lmicroseconds|log.LUTC)
	s, err := listenWindowSite(events, "127.0.0.1:17869")
	if err != nil {
		events.Print("window site unavailable")
		return 1
	}
	defer s.close()
	events.Print("window site ready")
	time.Sleep(40 * time.Minute)
	return 0
}

func startWindowSite(events *log.Logger) (*windowSite, error) {
	return listenWindowSite(events, "127.0.0.1:0")
}

func listenWindowSite(events *log.Logger, addr string) (*windowSite, error) {
	app, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, err
	}
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		app.Close()
		return nil, err
	}
	server := func(ln net.Listener) *http.Server {
		return &http.Server{
			Addr: ln.Addr().String(), ReadTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second,
			MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0),
		}
	}
	s := &windowSite{app: server(app), canary: server(probe), port: uint16(app.Addr().(*net.TCPAddr).Port), events: events}
	s.canary.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		events.Printf("cross-origin hits=%d", s.cross.Add(1))
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	})
	s.app.Handler = http.HandlerFunc(s.serve)
	go s.canary.Serve(probe)
	go s.app.Serve(app)
	return s, nil
}

func (s *windowSite) close() {
	s.app.Close()
	s.canary.Close()
	s.events.Printf("final cross-origin hits=%d", s.cross.Load())
}

func (s *windowSite) serve(w http.ResponseWriter, r *http.Request) {
	if r.Host != s.app.Addr || r.Method != http.MethodGet || r.URL.RawPath != "" ||
		r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" ||
		r.Header.Get("Origin") != "" || r.Header.Get("Referer") != "" {
		s.events.Print("unexpected site request")
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.RequestURI {
	case "/":
		s.events.Print("page html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, windowHTML)
	case "/view/portrait", "/view/landscape", "/view/input", "/view/painted", "/view/scrolled", "/view/confirm":
		// Fixed markers only. Never log the raw path, typed text or identifiers.
		s.events.Print("marker " + r.URL.Path[len("/view/"):])
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	case "/app.css":
		s.events.Print("page css")
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		io.WriteString(w, windowCSS)
	case "/app.js":
		s.events.Print("page js")
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		fmt.Fprintf(w, windowScript, s.canary.Addr)
	default:
		if r.URL.Path != "/state.json" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		if len(q) != 1 || len(q["q"]) != 1 || q.Get("q") != "海边" {
			s.events.Print("search mismatch")
			http.Error(w, "wrong fixture", http.StatusBadRequest)
			return
		}
		s.events.Print("search match")
		// The reply must arrive well after the input's first frame.
		select {
		case <-r.Context().Done():
			s.events.Print("search cancelled")
			return
		case <-time.After(time.Second):
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		io.WriteString(w, `{"title":"找到 2 本书","color":"#198754"}`)
		s.events.Printf("search response, cross-origin hits=%d", s.cross.Load())
	}
}

const windowHTML = `<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="stylesheet" href="/app.css"><script defer src="/app.js"></script>
<main>
<header><span aria-live="polite">书架加载中</span></header>
<svg aria-hidden="true" viewBox="0 0 480 360" preserveAspectRatio="none">
  <defs>
    <linearGradient id="sky" x2="0" y2="1">
      <stop stop-color="#a8cbd5"/><stop offset=".64" stop-color="#ffebce"/>
    </linearGradient>
    <linearGradient id="water" x2="0" y2="1">
      <stop stop-color="#8ebcb9"/><stop offset="1" stop-color="#346379"/>
    </linearGradient>
  </defs>
  <rect width="480" height="360" fill="url(#sky)"/>
  <path fill="#97b2b3" d="M0 128L54 158 93 151 157 187 215 198 319 161 386 174 480 116V225H0Z"/>
  <path fill="#517e86" d="M0 152Q65 161 112 198L154 210H0ZM480 152L407 170 385 193 293 211H480Z"/>
  <path fill="url(#water)" d="M0 207H480V360H0Z"/>
  <path fill="#fff8e6" d="M242 165L218 220H242ZM246 178V220H266Z"/>
  <path fill="#234559" d="M211 223H272L263 229H222Z"/>
  <path fill="none" stroke="#ffeace" stroke-width="2" opacity=".65"
        d="M150 211H208M52 221H119M301 214H362M207 235H244M260 232H279M25 260H107M360 249H447M143 336H262"/>
</svg>
<input aria-label="书名" placeholder="输入书名，如「海边」" autocomplete="off" maxlength="24">
<button disabled>搜索</button>
<footer aria-live="polite"></footer>
</main>
<section>
<h2>全部藏书</h2>
<div class="shelf">
  <article class="pine"><b>松林小路</b><small>散文</small></article>
  <article class="hill"><b>山间日记</b><small>随笔</small></article>
  <article class="sun"><b>海边来信</b><small>书信</small></article>
  <article class="sea"><b>海边的灯塔</b><small>小说</small></article>
</div>
</section></html>`

const windowCSS = `*{box-sizing:border-box}
::-webkit-scrollbar{display:none}
body{margin:0;background:#faf8f1;color:#173b44;font:16px "Microsoft YaHei",sans-serif}
main,section{height:100vh;position:relative}
header,footer{position:absolute;width:100%;height:20%;display:flex;align-items:center}
header,h2{font-size:min(6.5vw,8vh,32px);font-weight:700;letter-spacing:.04em;margin:0}
header{padding-left:21vw}
footer{bottom:0;justify-content:space-between;padding:0 5vw 0 18vw}
header::before,footer::before,section::before{content:"";position:absolute;left:12.5vw;
  top:50%;transform:translate(-50%,-50%);width:8px;height:min(9vh,38px);background:var(--mark,#64748b)}
header::before{border-radius:2px;box-shadow:-11px 0 #91b2af,11px 0 #eab483}
footer::before{border-radius:0 0 5px 5px}
svg{position:absolute;top:20%;left:6%;width:88%;height:56%;border-radius:5vmin}
input,button{position:absolute;left:15%;width:70%;border-radius:2.5vmin;font:inherit;
  font-size:min(4.5vw,6vh,22px);box-shadow:0 3px 10px #1532421a;border:none}
input{top:30%;height:13%;padding:0 4vw;color:inherit;background:#fffdf8}
input:focus{outline:3px solid #377b86}
button{top:55%;height:15%;color:white;background:#163f49;font-weight:600;cursor:pointer}
button:disabled{background:#42636b;cursor:wait}
button:active{background:#0b303a}
section{padding:8vh 6vw 8vh 19vw;display:grid;grid-template-rows:auto 1fr;gap:5vh}
section::before{height:100%;background:#6545b8}
.shelf{display:grid;grid-template-columns:repeat(2,1fr);gap:5vh 4vw}
article{display:grid;font-size:min(4vw,5vh,20px);align-items:center;align-content:center;white-space:nowrap}
article::before{content:"";background:linear-gradient(90deg,#0002,transparent 4%,#0002 6%,transparent 8%),var(--cover);
  aspect-ratio:2/3;border-radius:2px 6px 6px 2px;box-shadow:0 4px 8px #152f391f}
small{color:#65767a;font-size:.78em}
footer article{width:48%;column-gap:2vw;grid-template-columns:auto 1fr}
footer article::before{grid-row:span 2;width:min(8vw,9vh,46px)}
.shelf article{gap:1vh;justify-items:center}
.shelf article::before{width:min(25vw,15vh)}
.pine{--cover:linear-gradient(150deg,transparent 48%,#385f52 48% 63%,#234539 63%),linear-gradient(#bfd0ad,#f5e7b9)}
.hill{--cover:linear-gradient(35deg,#934837 29%,transparent 29%),linear-gradient(-40deg,#cf814d 46%,#f2d3a4 46%)}
.sun{--cover:linear-gradient(transparent 60%,#51848b 60%,#26546d),radial-gradient(circle at 57% 50%,#ed8753 22%,#fbe1b2 23%)}
.sea{--cover:linear-gradient(165deg,transparent 60%,#e5f1e7 61% 64%,#386589 65%),linear-gradient(#173e59,#abcece)}
@media (orientation:landscape){
  .shelf{grid-template-columns:repeat(4,1fr);gap:2vw}
  .shelf article::before{width:min(15vw,29vh)}
  .shelf article{font-size:min(2.5vw,5vh,20px)}
}`

const windowScript = `const head = document.querySelector('header');
const title = head.querySelector('span');
const foot = document.querySelector('footer');
const input = document.querySelector('input');
const button = document.querySelector('button');
const books = [...document.querySelectorAll('.shelf article')];
const showBooks = list => foot.replaceChildren(...list.map(book => book.cloneNode(true)));
const mark = event => fetch('/view/' + event).catch(() => {});
showBooks(books.slice(0, 2));
mark(innerWidth > innerHeight ? 'landscape' : 'portrait');
input.addEventListener('focus', () => mark('input'), {once:true});
addEventListener('scroll', () => mark('scrolled'), {once:true});
head.onclick = () => { if (title.textContent === '找到 2 本书') mark('confirm') };
input.onkeydown = event => { if (event.key === 'Enter' && !event.isComposing) button.click() };
setTimeout(() => {
  head.style.setProperty('--mark', '#1976d2');
  title.textContent = '家里的书架';
  button.disabled = false;
}, 900);
button.onclick = async () => {
  button.disabled = true;
  button.textContent = '搜索中…';
  const query = input.value;
  head.style.setProperty('--mark', '#1976d2');
  foot.style.removeProperty('--mark');
  foot.replaceChildren();
  title.textContent = '家里的书架';
  try {
    const result = await fetch('/state.json?q=' + encodeURIComponent(query));
    if (!result.ok) throw new Error();
    const data = await result.json();
    head.style.setProperty('--mark', data.color);
    title.textContent = data.title;
    showBooks(books.filter(book => book.querySelector('b').textContent.includes(query)));
    requestAnimationFrame(() => requestAnimationFrame(() => mark('painted')));
    try {
      await fetch('http://%s/check');
      foot.style.setProperty('--mark', '#b91c1c');
      foot.textContent = '隔离检查失败';
    } catch {
      foot.style.setProperty('--mark', '#f58220');
    }
  } catch { title.textContent = '请检查书名'; }
  finally { button.disabled = false; button.textContent = '搜索'; }
};`

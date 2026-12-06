package proxy

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"io"
	"math/bits"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hostwall/hostwall/internal/config"
)

// ChallengePath is where the check page sends its answer. Requests to it
// never reach the app.
const ChallengePath = "/.hostwall/challenge"

// clearCookie holds proof that the visitor passed a check.
const clearCookie = "hw_clear"

// challengeTTL is how long a visitor has to answer a check.
const challengeTTL = 10 * time.Minute

// Provider verification endpoints (variables so tests can replace them).
var (
	turnstileVerifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	hcaptchaVerifyURL  = "https://api.hcaptcha.com/siteverify"
)

// Challenger issues visitor checks and verifies answers and cookies.
// Tokens are signed with an HMAC key kept in the database, so they work
// across restarts and on every server sharing the database.
type Challenger struct {
	key    []byte
	cfg    config.Challenge
	client *http.Client
}

// NewChallenger returns a Challenger for normalized, valid settings.
func NewChallenger(key []byte, cfg config.Challenge) *Challenger {
	return &Challenger{key: key, cfg: cfg, client: &http.Client{Timeout: 10 * time.Second}}
}

// binding ties a token to the visitor: their network (an IPv4 /24 or IPv6
// /64, so a phone moving between addresses of one network keeps its pass)
// and browser.
func binding(ip, ua string) string {
	prefix := ip
	if a, err := netip.ParseAddr(ip); err == nil {
		a = a.Unmap()
		bitsLen := 64
		if a.Is4() {
			bitsLen = 24
		}
		if p, err := a.Prefix(bitsLen); err == nil {
			prefix = p.String()
		}
	}
	sum := sha256.Sum256([]byte(ua))
	return prefix + "~" + hex.EncodeToString(sum[:6])
}

func (c *Challenger) sign(payload string) string {
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:18])
}

// open checks a signed token and returns its fields.
func (c *Challenger) open(token string) ([]string, bool) {
	p, s, ok := strings.Cut(token, ".")
	if !ok || len(token) > 1024 {
		return nil, false
	}
	payload, err1 := base64.RawURLEncoding.DecodeString(p)
	sig, err2 := base64.RawURLEncoding.DecodeString(s)
	if err1 != nil || err2 != nil {
		return nil, false
	}
	m := hmac.New(sha256.New, c.key)
	m.Write(payload)
	if !hmac.Equal(sig, m.Sum(nil)[:18]) {
		return nil, false
	}
	return strings.Split(string(payload), "|"), true
}

// issue returns a new challenge token for a visitor of site.
// Fields: "c1", site, expiry, binding, difficulty, random.
func (c *Challenger) issue(site, bind string, now time.Time) string {
	rnd := make([]byte, 12)
	_, _ = rand.Read(rnd)
	return c.sign(strings.Join([]string{"c1", site, strconv.FormatInt(now.Add(challengeTTL).Unix(), 10), bind,
		strconv.Itoa(c.cfg.Difficulty), hex.EncodeToString(rnd)}, "|"))
}

// clearance returns the cookie value for a visitor who passed.
// Fields: "k1", site, expiry, binding.
func (c *Challenger) clearance(site, bind string, now time.Time) string {
	return c.sign(strings.Join([]string{"k1", site, strconv.FormatInt(now.Add(c.cfg.Duration()).Unix(), 10), bind}, "|"))
}

func valid(f []string, kind, site, bind string, n int, now time.Time) bool {
	if len(f) != n || f[0] != kind || f[1] != site || f[3] != bind {
		return false
	}
	exp, err := strconv.ParseInt(f[2], 10, 64)
	return err == nil && now.Unix() < exp
}

// Cleared reports whether the request carries a valid pass for site.
func (c *Challenger) Cleared(r *http.Request, site, ip string, now time.Time) bool {
	ck, err := r.Cookie(clearCookie)
	if err != nil {
		return false
	}
	f, ok := c.open(ck.Value)
	return ok && valid(f, "k1", site, binding(ip, r.UserAgent()), 4, now)
}

// stripClearCookie removes the pass from the request sent to the app.
func stripClearCookie(r *http.Request) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	var keep []string
	for _, ck := range cookies {
		if ck.Name != clearCookie {
			keep = append(keep, ck.Name+"="+ck.Value)
		}
	}
	if len(keep) > 0 {
		r.Header.Set("Cookie", strings.Join(keep, "; "))
	}
}

// leadingZeroBits counts the zero bits at the start of a hash.
func leadingZeroBits(h []byte) int {
	n := 0
	for _, b := range h {
		if b != 0 {
			return n + bits.LeadingZeros8(b)
		}
		n += 8
	}
	return n
}

// powOK reports whether sha256(token ":" nonce) starts with diff zero bits.
func powOK(token, nonce string, diff int) bool {
	if nonce == "" || len(nonce) > 20 {
		return false
	}
	for _, ch := range nonce {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	sum := sha256.Sum256([]byte(token + ":" + nonce))
	return leadingZeroBits(sum[:]) >= diff
}

// verifyProvider asks Turnstile or hCaptcha whether a widget token is good.
func (c *Challenger) verifyProvider(ctx context.Context, token, ip string) bool {
	if token == "" || len(token) > 4096 {
		return false
	}
	endpoint := turnstileVerifyURL
	form := url.Values{"secret": {c.cfg.SecretKey}, "response": {token}, "remoteip": {ip}}
	if c.cfg.Provider == config.ChallengeHCaptcha {
		endpoint = hcaptchaVerifyURL
		form.Set("sitekey", c.cfg.SiteKey)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var out struct {
		Success bool `json:"success"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out) != nil {
		return false
	}
	return out.Success
}

// safeReturn keeps the return address on this site.
func safeReturn(s string) string {
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") ||
		len(s) > 2048 || strings.HasPrefix(s, ChallengePath) {
		return "/"
	}
	// Browsers drop tabs and newlines from addresses, so "/\t/evil" would
	// become "//evil": refuse every control character.
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return "/"
		}
	}
	return s
}

// returnPath is where a visitor goes after passing: the page they asked
// for. Only GET and HEAD addresses are kept; a form post can't be replayed.
func returnPath(r *http.Request) string {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return "/"
	}
	return safeReturn(r.URL.RequestURI())
}

// Serve writes the check page.
func (c *Challenger) Serve(w http.ResponseWriter, r *http.Request, site, ip, ret, problem, requestID string) {
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	n := base64.RawStdEncoding.EncodeToString(nonce)
	d := challengeData{
		Token: c.issue(site, binding(ip, r.UserAgent()), time.Now()), Difficulty: c.cfg.Difficulty,
		Provider: c.cfg.Provider, SiteKey: c.cfg.SiteKey, Return: ret, Action: ChallengePath,
		Nonce: n, Problem: problem, RequestID: requestID,
	}
	csp := "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; script-src 'nonce-" + n + "'"
	switch c.cfg.Provider {
	case config.ChallengeTurnstile:
		csp += " https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src https://challenges.cloudflare.com"
	case config.ChallengeHCaptcha:
		csp = "default-src 'none'; style-src 'unsafe-inline' https://hcaptcha.com https://*.hcaptcha.com; form-action 'self'; base-uri 'none'; script-src 'nonce-" + n +
			"' https://hcaptcha.com https://*.hcaptcha.com; frame-src https://hcaptcha.com https://*.hcaptcha.com; connect-src https://hcaptcha.com https://*.hcaptcha.com"
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Hostwall-Challenge", "1")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", csp)
	w.WriteHeader(http.StatusForbidden)
	if r.Method != http.MethodHead {
		_ = challengeTmpl.Execute(w, d)
	}
}

// Answer handles a POST to ChallengePath: it checks the answer and, if it
// is right, sets the pass cookie and sends the visitor back. secure marks the
// cookie HTTPS-only; it is true when the visitor used HTTPS, also when a
// trusted proxy such as Cloudflare ended the HTTPS connection.
func (c *Challenger) Answer(w http.ResponseWriter, r *http.Request, site, ip, requestID string, secure bool) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		c.Serve(w, r, site, ip, "/", "The check didn't go through. Please try again.", requestID)
		return false
	}
	ret := safeReturn(r.PostForm.Get("r"))
	bind := binding(ip, r.UserAgent())
	token := r.PostForm.Get("c")
	now := time.Now()
	f, ok := c.open(token)
	if !ok || !valid(f, "c1", site, bind, 6, now) {
		c.Serve(w, r, site, ip, ret, "The check expired. Please try again.", requestID)
		return false
	}
	var passed bool
	if c.cfg.Provider == config.ChallengePoW {
		diff, _ := strconv.Atoi(f[4])
		passed = diff >= 1 && powOK(token, r.PostForm.Get("n"), diff)
	} else {
		passed = c.verifyProvider(r.Context(), r.PostForm.Get("t"), ip)
	}
	if !passed {
		c.Serve(w, r, site, ip, ret, "The check didn't pass. Please try again.", requestID)
		return false
	}
	http.SetCookie(w, &http.Cookie{
		Name: clearCookie, Value: c.clearance(site, bind, now), Path: "/",
		MaxAge: int(c.cfg.Duration().Seconds()), HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, ret, http.StatusSeeOther)
	return true
}

type challengeData struct {
	Token, Provider, SiteKey, Return, Action, Nonce, Problem, RequestID string
	Difficulty                                                          int
}

// challengeTmpl is the check page. The built-in check finds a number n so
// that SHA-256(token ":" n) starts with the required zero bits. SHA-256 is
// written out in JavaScript because crypto.subtle is missing on plain HTTP
// and is too slow for many small hashes; the token's whole blocks are
// hashed once, so each try costs one or two blocks.
var challengeTmpl = template.Must(template.New("challenge").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Checking your browser</title>
<style>
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--text:#1b1d21;--muted:#5d6470;--accent:#5b54f0;--line:#e6e8ec}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--card:#171a21;--text:#e7e9ee;--muted:#9aa3b2;--line:#2a2f3a}}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--text);font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:480px;margin:24px;padding:36px 32px;background:var(--card);border-radius:14px;box-shadow:0 1px 3px rgba(0,0,0,.08);border-top:4px solid var(--accent)}
h1{margin:0 0 8px;font-size:22px}p{margin:8px 0;color:var(--muted)}
.row{display:flex;align-items:center;gap:12px;margin:20px 0 4px}
.spin{width:20px;height:20px;border:3px solid var(--line);border-top-color:var(--accent);border-radius:50%;animation:s 1s linear infinite;flex:none}
@keyframes s{to{transform:rotate(360deg)}}
.bar{height:4px;background:var(--line);border-radius:2px;overflow:hidden;margin-top:12px}.bar i{display:block;height:100%;width:0;background:var(--accent);transition:width .2s}
.err{color:#d1242f}
button{font:inherit;padding:8px 16px;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--text);cursor:pointer}
code{font:13px ui-monospace,SFMono-Regular,Consolas,monospace}
footer{margin-top:20px;font-size:12px;color:var(--muted)}
</style>
</head>
<body><main>
<h1>Checking your browser</h1>
<p>This website makes sure visitors are people before letting them in. It only takes a moment and happens once.</p>
{{if .Problem}}<p class="err" role="alert">{{.Problem}}</p>{{end}}
<form id="hw" method="post" action="{{.Action}}">
<input type="hidden" name="c" value="{{.Token}}">
<input type="hidden" name="r" value="{{.Return}}">
<input type="hidden" name="n" value="">
<input type="hidden" name="t" value="">
{{if eq .Provider "pow"}}
<div class="row" id="st"><span class="spin" aria-hidden="true"></span><span id="msg">Checking…</span></div>
<div class="bar" aria-hidden="true"><i id="bar"></i></div>
{{else if eq .Provider "turnstile"}}
<div class="row"><div class="cf-turnstile" data-sitekey="{{.SiteKey}}" data-callback="hwDone"></div></div>
{{else}}
<div class="row"><div class="h-captcha" data-sitekey="{{.SiteKey}}" data-callback="hwDone"></div></div>
{{end}}
<noscript><p class="err">Turn on JavaScript to continue to this website.</p><button type="submit">Try again</button></noscript>
</form>
{{if .RequestID}}<p style="font-size:13px">Reference: <code>{{.RequestID}}</code></p>{{end}}
<footer>Protected by HostWall</footer>
</main>
<script nonce="{{.Nonce}}">
(function(){
var f=document.getElementById('hw');
window.hwDone=function(t){f.t.value=t;f.submit();};
{{if eq .Provider "pow"}}
var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
var W=new Int32Array(64),H=new Int32Array(8);
var IV=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
// block runs the SHA-256 compression on 16 words of m from off into h.
function block(h,m,off){
  var i;for(i=0;i<16;i++)W[i]=m[off+i];
  for(i=16;i<64;i++){var x=W[i-15],y=W[i-2];
    W[i]=(((x>>>7)|(x<<25))^((x>>>18)|(x<<14))^(x>>>3))+W[i-16]+(((y>>>17)|(y<<15))^((y>>>19)|(y<<13))^(y>>>10))+W[i-7]|0;}
  var a=h[0],c=h[1],d=h[2],e=h[3],g=h[4],k=h[5],l=h[6],o=h[7];
  for(i=0;i<64;i++){
    var t1=o+(((g>>>6)|(g<<26))^((g>>>11)|(g<<21))^((g>>>25)|(g<<7)))+((g&k)^(~g&l))+K[i]+W[i]|0;
    var t2=(((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10)))+((a&c)^(a&d)^(c&d))|0;
    o=l;l=k;k=g;g=e+t1|0;e=d;d=c;c=a;a=t1+t2|0;}
  h[0]=h[0]+a|0;h[1]=h[1]+c|0;h[2]=h[2]+d|0;h[3]=h[3]+e|0;h[4]=h[4]+g|0;h[5]=h[5]+k|0;h[6]=h[6]+l|0;h[7]=h[7]+o|0;
}
function words(s,len){var m=new Int32Array(len);for(var i=0;i<s.length;i++)m[i>>2]|=s.charCodeAt(i)<<(24-(i&3)*8);return m;}
// hasher hashes prefix+n for many n. The prefix's whole 64-byte blocks
// are hashed once; each try only hashes the rest.
function hasher(prefix){
  var full=prefix.length-prefix.length%64,mid=new Int32Array(IV),m=words(prefix.slice(0,full),full/4);
  for(var b=0;b<full/4;b+=16)block(mid,m,b);
  var rest=prefix.slice(full);
  // first returns the first 32 bits of SHA-256(prefix+n).
  return function(n){
    var s=rest+n,len=s.length,nw=((len+8)>>6)*16+16,t=words(s,nw);
    t[len>>2]|=0x80<<(24-(len&3)*8);t[nw-1]=(full+len)*8;
    H.set(mid);for(var b=0;b<nw;b+=16)block(H,t,b);
    return H[0]>>>0;
  };
}
var tok=f.c.value+':',first=hasher(tok),diff={{.Difficulty}},lim=Math.pow(2,32-diff),n=0,want=Math.pow(2,diff),bar=document.getElementById('bar');
function step(){
  var end=Date.now()+50;
  while(Date.now()<end){for(var j=0;j<2000;j++,n++){if(first(n)<lim){f.n.value=String(n);document.getElementById('msg').textContent='Done. Taking you to the website…';bar.style.width='100%';f.submit();return;}}}
  bar.style.width=Math.min(95,Math.round(100*(1-Math.exp(-n/want))))+'%';
  setTimeout(step,0);
}
setTimeout(step,30);
{{else if eq .Provider "turnstile"}}
var s=document.createElement('script');s.src='https://challenges.cloudflare.com/turnstile/v0/api.js';s.async=true;document.head.appendChild(s);
{{else}}
var s=document.createElement('script');s.src='https://js.hcaptcha.com/1/api.js';s.async=true;document.head.appendChild(s);
{{end}}
})();
</script>
</body></html>`))

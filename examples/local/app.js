// A tiny app to put behind hostwall for local testing. It shows what reached it.
const http = require('http');

http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', () => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
    res.end(`<!doctype html><title>Test app</title>
<h1>✅ This request reached the app</h1>
<p>hostwall let it through.</p>
<table>
<tr><td>Method</td><td>${esc(req.method)}</td></tr>
<tr><td>URL</td><td>${esc(req.url)}</td></tr>
<tr><td>Client IP (X-Forwarded-For)</td><td>${esc(req.headers['x-forwarded-for'])}</td></tr>
<tr><td>Request ID</td><td>${esc(req.headers['x-request-id'])}</td></tr>
<tr><td>Body</td><td>${esc(body)}</td></tr>
</table>
<h2>Try an attack</h2>
<ul>
<li><a href="/product?id=1' OR '1'='1">SQL injection</a></li>
<li><a href="/search?q=<script>alert(1)</script>">Cross-site scripting</a></li>
<li><a href="/download?file=../../../../etc/passwd">Path traversal</a></li>
<li><a href="/ping?host=127.0.0.1;cat /etc/passwd">Command injection</a></li>
</ul>`);
  });
}).listen(3000, '127.0.0.1', () => console.log('Test app on http://127.0.0.1:3000 (open http://localhost:8080 to go through hostwall)'));

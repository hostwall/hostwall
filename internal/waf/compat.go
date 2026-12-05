package waf

// compatRules adjust the OWASP CRS defaults so that common self-hosted
// apps work out of the box. Each change is covered by the benign corpus in
// falsepositive_test.go. The CRS documents IDs 900200-900250 as the place
// for these settings; hostwall's own rules use IDs from 10,100,000.
//
//   - Methods: the CRS default only allows GET, HEAD, POST and OPTIONS, which
//     blocks every REST API (PUT, PATCH, DELETE) and WebDAV (Nextcloud,
//     ownCloud, CalDAV/CardDAV).
//   - Content types: file uploads with PUT (WebDAV, S3-style APIs) send the
//     file's own type. Binary types aren't parsed by the app as parameters,
//     so their bodies aren't inspected either (that only produces noise).
//   - Restricted headers: the WebDAV headers If and Lock-Token, and the
//     method-override headers used by WordPress's block editor, are allowed.
//     Content-Encoding (bodies the WAF can't read), Proxy (httpoxy) and
//     Content-Range stay restricted.
//   - WordPress: the post editor sends HTML, including <!-- wp:... --> block
//     comments, in "content". For signed-in users that field is not checked
//     for injection on the editor endpoints (WordPress itself requires the
//     unfiltered_html capability to save it). Like the CRS WordPress plugin,
//     this keys on the presence of the wordpress_logged_in cookie; WordPress
//     rejects the request if the session isn't valid.
//   - GraphQL: query text looks like code to the SQL and command injection
//     rules. The "query" field of POST /graphql isn't checked by those rule
//     groups; the variables still are.
const compatRules = `
# ---- hostwall compatibility settings (see internal/waf/compat.go) ----
SecAction "id:900200,phase:1,pass,nolog,t:none,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE PROPFIND PROPPATCH MKCOL COPY MOVE LOCK UNLOCK REPORT SEARCH'"
SecAction "id:900220,phase:1,pass,nolog,t:none,setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |multipart/related| |text/xml| |application/xml| |application/soap+xml| |application/json| |application/cloudevents+json| |application/cloudevents-batch+json| |application/x-ndjson| |application/graphql| |application/merge-patch+json| |application/json-patch+json| |application/vnd.api+json| |application/csp-report| |application/reports+json| |text/plain| |text/csv| |text/markdown| |text/calendar| |text/vcard| |text/x-vcard| |application/octet-stream| |application/pdf| |application/zip| |application/gzip| |application/x-tar| |application/x-7z-compressed| |image/jpeg| |image/png| |image/gif| |image/webp| |image/avif| |image/heic| |image/heif| |image/tiff| |image/bmp| |video/mp4| |video/quicktime| |video/webm| |audio/mpeg| |audio/mp4| |audio/ogg| |audio/wav|'"
SecAction "id:900250,phase:1,pass,nolog,t:none,setvar:'tx.restricted_headers_basic=/content-encoding/ /proxy/ /content-range/'"

# Binary uploads: don't parse the body.
SecRule REQUEST_HEADERS:Content-Type "@rx ^(?:image|video|audio|font)/|^application/(?:octet-stream|pdf|zip|gzip|x-tar|x-7z-compressed)" "id:10100001,phase:1,pass,nolog,t:none,t:lowercase,ctl:requestBodyAccess=Off"

# WordPress editor (signed-in users only).
SecRule REQUEST_COOKIES_NAMES "@rx ^wordpress_logged_in_" "id:10100010,phase:1,pass,nolog,t:none,chain"
  SecRule REQUEST_FILENAME "@rx ^/wp-admin/post\.php$" "t:none,ctl:ruleRemoveTargetByTag=attack-xss;ARGS:content,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:content,ctl:ruleRemoveTargetByTag=attack-injection-generic;ARGS:content"
SecRule REQUEST_COOKIES_NAMES "@rx ^wordpress_logged_in_" "id:10100011,phase:1,pass,nolog,t:none,chain"
  SecRule REQUEST_FILENAME|ARGS_GET:rest_route "@rx ^(?:/wp-json)?/wp/v2/(?:posts|pages|blocks|templates|template-parts|navigation|global-styles|widgets|comments)(?:/|$)" "t:none,ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.content,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.content,ctl:ruleRemoveTargetByTag=attack-injection-generic;ARGS:json.content,ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.excerpt"

# GraphQL query text.
SecRule REQUEST_FILENAME "@rx /graphql$" "id:10100020,phase:1,pass,nolog,t:none,chain"
  SecRule REQUEST_METHOD "@streq POST" "t:none,ctl:ruleRemoveTargetByTag=attack-rce;ARGS:json.query,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.query"
`

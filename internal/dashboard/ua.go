package dashboard

import "strings"

// Client kinds for the Analytics page.
const (
	kindBrowser = "browser"
	kindBot     = "bot"     // crawlers and link previews that say who they are
	kindTool    = "tool"    // HTTP libraries and command-line clients
	kindScanner = "scanner" // security scanners
	kindUnknown = "unknown"
)

// uaRule maps a lowercase substring of a user agent to a client name.
type uaRule struct{ needle, name, kind string }

// Order matters: the first match wins, so specific names come before the
// generic ones they contain (Edge and Opera before Chrome, Chrome before
// Safari, named bots before "bot").
var uaRules = []uaRule{
	// security scanners
	{"sqlmap", "sqlmap", kindScanner}, {"nikto", "Nikto", kindScanner}, {"nmap", "Nmap", kindScanner},
	{"nuclei", "Nuclei", kindScanner}, {"zgrab", "ZGrab", kindScanner}, {"masscan", "Masscan", kindScanner},
	{"wpscan", "WPScan", kindScanner}, {"dirbuster", "DirBuster", kindScanner}, {"gobuster", "Gobuster", kindScanner},
	{"ffuf", "ffuf", kindScanner}, {"acunetix", "Acunetix", kindScanner}, {"nessus", "Nessus", kindScanner},
	{"openvas", "OpenVAS", kindScanner}, {"censysinspect", "Censys", kindScanner}, {"expanse", "Expanse", kindScanner},
	{"internet-measurement", "Internet measurement", kindScanner}, {"l9explore", "LeakIX", kindScanner},
	// search engines, AI crawlers, previews and monitors
	{"googlebot", "Googlebot", kindBot}, {"google-inspectiontool", "Googlebot", kindBot}, {"adsbot-google", "Google Ads", kindBot},
	{"bingbot", "Bingbot", kindBot}, {"yandex", "Yandex", kindBot}, {"baiduspider", "Baidu", kindBot},
	{"duckduckbot", "DuckDuckGo", kindBot}, {"applebot", "Applebot", kindBot}, {"petalbot", "PetalBot", kindBot},
	{"gptbot", "GPTBot", kindBot}, {"chatgpt-user", "ChatGPT", kindBot}, {"oai-searchbot", "OpenAI Search", kindBot},
	{"claudebot", "ClaudeBot", kindBot}, {"claude-user", "Claude", kindBot}, {"perplexity", "Perplexity", kindBot},
	{"ccbot", "Common Crawl", kindBot}, {"bytespider", "Bytespider", kindBot}, {"amazonbot", "Amazonbot", kindBot},
	{"meta-externalagent", "Meta", kindBot}, {"facebookexternalhit", "Facebook", kindBot}, {"twitterbot", "Twitter/X", kindBot},
	{"linkedinbot", "LinkedIn", kindBot}, {"slackbot", "Slack", kindBot}, {"discordbot", "Discord", kindBot},
	{"telegrambot", "Telegram", kindBot}, {"whatsapp", "WhatsApp", kindBot}, {"ahrefsbot", "Ahrefs", kindBot},
	{"semrushbot", "Semrush", kindBot}, {"mj12bot", "Majestic", kindBot}, {"dotbot", "Moz", kindBot},
	{"uptimerobot", "UptimeRobot", kindBot}, {"pingdom", "Pingdom", kindBot}, {"statuscake", "StatusCake", kindBot},
	{"betteruptime", "Better Stack", kindBot}, {"bot", "Other bot", kindBot}, {"crawler", "Other bot", kindBot},
	{"spider", "Other bot", kindBot},
	// libraries and command-line tools
	{"curl/", "curl", kindTool}, {"wget", "Wget", kindTool}, {"python-requests", "Python", kindTool},
	{"python-urllib", "Python", kindTool}, {"aiohttp", "Python", kindTool}, {"httpx", "Python", kindTool},
	{"go-http-client", "Go", kindTool}, {"okhttp", "OkHttp", kindTool}, {"java/", "Java", kindTool},
	{"apache-httpclient", "Java", kindTool}, {"node-fetch", "Node.js", kindTool}, {"undici", "Node.js", kindTool},
	{"axios", "Node.js", kindTool}, {"postmanruntime", "Postman", kindTool}, {"insomnia", "Insomnia", kindTool},
	{"guzzlehttp", "PHP", kindTool}, {"libwww-perl", "Perl", kindTool}, {"ruby", "Ruby", kindTool},
	{"powershell", "PowerShell", kindTool}, {"headlesschrome", "Headless Chrome", kindTool},
	// browsers
	{"edg/", "Edge", kindBrowser}, {"opr/", "Opera", kindBrowser}, {"samsungbrowser", "Samsung Internet", kindBrowser},
	{"yabrowser", "Yandex Browser", kindBrowser}, {"vivaldi", "Vivaldi", kindBrowser}, {"firefox/", "Firefox", kindBrowser},
	{"fxios", "Firefox", kindBrowser}, {"crios", "Chrome", kindBrowser}, {"chrome/", "Chrome", kindBrowser},
	{"chromium", "Chrome", kindBrowser}, {"safari/", "Safari", kindBrowser},
}

// classifyUA names the client behind a user agent, e.g. ("Chrome", "browser").
func classifyUA(ua string) (string, string) {
	l := strings.ToLower(strings.TrimSpace(ua))
	if l == "" || l == "-" {
		return "No user agent", kindUnknown
	}
	for _, r := range uaRules {
		if strings.Contains(l, r.needle) {
			return r.name, r.kind
		}
	}
	if strings.HasPrefix(l, "mozilla/") {
		return "Other browser", kindBrowser
	}
	return "Other", kindUnknown
}

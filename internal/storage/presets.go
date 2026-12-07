package storage

import (
	"context"
	"encoding/json"
	"time"
)

// AccessPreset is a ready-made access rule: a list of user agents, paths or
// networks, blocked or checked together, that can be turned on and off as
// one. Its lists are part of HostWall, so they improve with updates; only
// whether it's on, and for which site, is stored.
type AccessPreset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	// Caution says who the preset might affect that you'd want to let in.
	Caution string   `json:"caution,omitempty"`
	Icon    string   `json:"icon"`
	Kind    string   `json:"kind"`   // AccessKindAgent, AccessKindPath, AccessKindASN, AccessKindFeed or AccessKindDNSBL
	Action  string   `json:"action"` // AccessBlock or AccessChallenge
	Values  []string `json:"values"` // as stored for a rule of Kind: lower-case text, clean paths, network numbers
	// Extra are rules of other kinds or actions that belong to the preset.
	Extra []PresetRule `json:"extra,omitempty"`
}

// PresetRule is one more rule of a preset, with its own kind and action.
type PresetRule struct {
	Kind   string `json:"kind"`
	Action string `json:"action"`
	Value  string `json:"value"`
}

// rules lists every rule the preset stands for.
func (p AccessPreset) rules() []PresetRule {
	out := make([]PresetRule, 0, len(p.Values)+len(p.Extra))
	for _, v := range p.Values {
		out = append(out, PresetRule{Kind: p.Kind, Action: p.Action, Value: v})
	}
	return append(out, p.Extra...)
}

// AccessPresets are the ready-made rules offered on the Access rules page.
var AccessPresets = []AccessPreset{
	{
		ID:   "scanners",
		Name: "Vulnerability scanners",
		Description: "Blocks attack and scanning tools that say who they are, such as sqlmap, Nikto, Nuclei, WPScan and " +
			"directory brute-forcers, and internet-wide scanners that probe every site.",
		Icon: "radar", Kind: AccessKindAgent, Action: AccessBlock,
		Values: []string{
			"sqlmap", "nikto", "nuclei", "wpscan", "joomscan", "droopescan", "acunetix", "netsparker", "nessus", "openvas",
			"w3af", "arachni", "skipfish", "commix", "xsstrike", "dirbuster", "gobuster", "feroxbuster", "ffuf", "wfuzz",
			"dirb/", "whatweb", "jaeles", "nmap scripting engine", "masscan", "zgrab", "zmeu", "morfeus", "censysinspect",
			"l9explore", "l9tcpid", "leakix", "expanse, a palo alto", "internet-measurement", "modatscanner", "fuzz faster u fool",
		},
	},
	{
		ID:   "scripts",
		Name: "Scripts and HTTP libraries",
		Description: "Asks requests from command-line tools, HTTP libraries and headless browsers (curl, wget, python-requests, " +
			"Go, Java, headless Chrome) to pass a visitor check. People never use these, and scripts can't pass the check.",
		Caution: "Don't turn this on for an API, or for a site that receives webhooks or is called by your own scripts. Choose the sites it applies to instead.",
		Icon:    "terminal", Kind: AccessKindAgent, Action: AccessChallenge,
		Values: []string{
			"curl/", "wget/", "python-requests", "python-urllib", "python-httpx", "aiohttp", "go-http-client", "libwww-perl",
			"lwp-trivial", "java/", "okhttp", "apache-httpclient", "axios/", "node-fetch", "undici", "guzzlehttp", "scrapy",
			"headlesschrome", "phantomjs", "httpclient",
		},
	},
	{
		ID:   "secrets",
		Name: "Secret and backup files",
		Description: "Blocks requests for files that should never be public: Git and other version control folders, .env " +
			"files, SSH and cloud keys, and database dumps and site backups left in the web root.",
		Icon: "lock", Kind: AccessKindPath, Action: AccessBlock,
		Values: []string{
			"/.git", "/.svn", "/.hg", "/.bzr", "/.env", "/.env.local", "/.env.production", "/.env.prod", "/.env.dev",
			"/.env.backup", "/.env.bak", "/.env.old", "/.env.save", "/.aws", "/.ssh", "/.docker", "/.npmrc", "/.git-credentials",
			"/.htpasswd", "/.ds_store", "/.vscode", "/.idea", "/backup.sql", "/dump.sql", "/database.sql", "/db.sql",
			"/backup.zip", "/backup.tar.gz", "/site.zip", "/www.zip",
		},
	},
	{
		ID:   "probes",
		Name: "Admin tools and exploit probes",
		Description: "Blocks paths that bots try on every site, looking for database tools, server status pages, debug " +
			"endpoints and known router and framework exploits.",
		Caution: "If you do run phpMyAdmin, Adminer or Spring Boot Actuator behind HostWall, leave this off or always allow your own address.",
		Icon:    "fileWarn", Kind: AccessKindPath, Action: AccessBlock,
		Values: []string{
			"/phpmyadmin", "/pma", "/myadmin", "/mysqladmin", "/adminer", "/adminer.php", "/server-status", "/server-info",
			"/cgi-bin", "/vendor/phpunit", "/_profiler", "/debug/pprof", "/actuator", "/jmx-console", "/manager/html",
			"/solr/admin", "/boaform", "/hnap1", "/gponform", "/setup.cgi",
		},
	},
	{
		ID:   "cloud",
		Name: "Cloud and hosting networks",
		Description: "Asks visitors from large cloud and hosting providers (AWS, Azure, Google Cloud, DigitalOcean, OVH, Hetzner " +
			"and others) to pass a visitor check. People browse from home and mobile networks; most bots run in data centres. " +
			"Verified search engines aren't affected.",
		Caution: "Uptime monitors, payment webhooks and other services you use may run in these networks. Always allow their addresses, or choose the sites this applies to.",
		Icon:    "server", Kind: AccessKindASN, Action: AccessChallenge,
		Values: []string{
			"16509", "14618", "8075", "396982", "14061", "16276", "24940", "63949", "20473", "51167", "45102", "132203",
			"31898", "12876", "9009", "60781", "36352", "53667", "212238", "202425",
		},
	},
	{
		ID:   "attackers",
		Name: "Known attackers",
		Description: "Blocks addresses on public threat lists: Spamhaus DROP (networks hijacked or run by spammers and criminals) " +
			"and blocklist.de (addresses reported for attacking servers in the last 48 hours). The lists are downloaded when you " +
			"turn this on and kept up to date every few hours.",
		Caution: "A shared address, such as a VPN or a busy office, is sometimes listed because of someone else.",
		Icon:    "shield", Kind: AccessKindFeed, Action: AccessBlock,
		Values: []string{"spamhaus-drop", "blocklist-de"},
	},
	{
		ID:   "tor",
		Name: "Tor exit nodes",
		Description: "Asks visitors coming through the Tor network to pass a visitor check. Tor hides where a visitor is, " +
			"so attackers use it; the list of exit addresses comes from the Tor Project and is kept up to date.",
		Caution: "Some people use Tor for privacy. The check lets them in; block only if your site has no reason to serve them.",
		Icon:    "globe", Kind: AccessKindFeed, Action: AccessChallenge,
		Values: []string{"tor-exits"},
	},
	{
		ID:   "dnsbl",
		Name: "DNS blocklists",
		Description: "Asks visitors whose address is on Spamhaus ZEN (infected machines, spam sources) or DroneBL (open proxies and " +
			"botnets) to pass a visitor check. Each address is looked up in the background and remembered for an hour, so " +
			"requests never wait for it; the first request from a new address isn't checked.",
		Caution: "Visitor addresses are sent to these lists as DNS queries. Spamhaus doesn't answer queries sent through " +
			"public resolvers such as 8.8.8.8 or 1.1.1.1, and its free use is for low-traffic sites.",
		Icon: "radar", Kind: AccessKindDNSBL, Action: AccessChallenge,
		Values: []string{"zen.spamhaus.org", "dnsbl.dronebl.org"},
	},
}

// AccessPresetByID returns a preset.
func AccessPresetByID(id string) (AccessPreset, bool) {
	for _, p := range AccessPresets {
		if p.ID == id {
			return p, true
		}
	}
	return AccessPreset{}, false
}

// PresetState says a preset is on, and where.
type PresetState struct {
	Site  string    `json:"site"` // "" for all sites
	Since time.Time `json:"since"`
	By    string    `json:"by"`
}

// KeyAccessPresets stores the presets that are on, as JSON: preset ID -> state.
const KeyAccessPresets = "access_presets"

// PresetStates returns the presets that are on. Unknown IDs, from a newer
// or older version, are dropped.
func (d *DB) PresetStates(ctx context.Context) (map[string]PresetState, error) {
	out := map[string]PresetState{}
	v, err := d.Setting(ctx, KeyAccessPresets)
	if err != nil || v == "" {
		return out, err
	}
	if err := json.Unmarshal([]byte(v), &out); err != nil {
		return map[string]PresetState{}, err
	}
	for id := range out {
		if _, ok := AccessPresetByID(id); !ok {
			delete(out, id)
		}
	}
	return out, nil
}

// SetPreset turns a preset on (st != nil) or off.
func (d *DB) SetPreset(ctx context.Context, id string, st *PresetState) error {
	states, err := d.PresetStates(ctx)
	if err != nil {
		return err
	}
	if st == nil {
		delete(states, id)
	} else {
		states[id] = *st
	}
	if len(states) == 0 {
		return d.DeleteSetting(ctx, KeyAccessPresets)
	}
	data, err := json.Marshal(states)
	if err != nil {
		return err
	}
	return d.SetSetting(ctx, KeyAccessPresets, string(data))
}

// PresetRules returns the rules of the presets that are on. They have no
// ID and carry the preset's ID in Preset.
func (d *DB) PresetRules(ctx context.Context) ([]AccessRule, error) {
	states, err := d.PresetStates(ctx)
	if err != nil {
		return nil, err
	}
	var out []AccessRule
	for _, p := range AccessPresets {
		st, on := states[p.ID]
		if !on {
			continue
		}
		for _, r := range p.rules() {
			out = append(out, AccessRule{Site: st.Site, Kind: r.Kind, Value: r.Value, Action: r.Action,
				Note: p.Name, CreatedBy: st.By, CreatedAt: st.Since, Preset: p.ID})
		}
	}
	return out, nil
}

// EffectiveAccessRules returns the stored access rules and the rules of
// the presets that are on: everything the proxy enforces.
func (d *DB) EffectiveAccessRules(ctx context.Context) ([]AccessRule, error) {
	rules, err := d.AccessRules(ctx)
	if err != nil {
		return nil, err
	}
	extra, err := d.PresetRules(ctx)
	if err != nil {
		return rules, err
	}
	return append(rules, extra...), nil
}

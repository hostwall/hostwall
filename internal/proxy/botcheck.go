package proxy

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hostwall/hostwall/internal/bots"
	"github.com/hostwall/hostwall/internal/config"
	"github.com/hostwall/hostwall/internal/storage"
)

// botVerdict is what HostWall made of a request from a well-known bot.
type botVerdict struct {
	bot      *bots.Bot
	verified bool
	refuse   string // event category when the site refuses the bot, else ""
}

// checkBot identifies a well-known bot, verifies it where its operator
// says how, and decides whether the site refuses it.
func (t *Table) checkBot(r *http.Request, site *Site, ip string) botVerdict {
	b := bots.Identify(r.UserAgent())
	if b == nil {
		return botVerdict{}
	}
	v := botVerdict{bot: b}
	res := bots.Unknown
	if b.Verifiable() && t.bots != nil {
		res = t.bots.Verify(r.Context(), b, ip)
	}
	v.verified = res == bots.Verified
	sb := site.Config.Bots
	switch {
	case res == bots.Fake && sb.FakeBots != config.BotAllow:
		v.refuse = storage.CategoryFakeBot
	case b.Category == bots.AI && sb.AICrawlers == config.BotBlock:
		v.refuse = storage.CategoryAICrawler
	case b.Category == bots.SEO && sb.SEOTools == config.BotBlock:
		v.refuse = storage.CategorySEOBot
	}
	return v
}

// botEvent builds the event for a refused bot.
func botEvent(r *http.Request, site *Site, st *reqState, v botVerdict) storage.Event {
	ev := accessEvent(r, site, st, &accessHit{accessRule: &accessRule{}})
	ev.Category = v.refuse
	ev.Details.AccessRule = 0
	ev.Details.Bot = v.bot.Name
	return ev
}

// botEvents records one event per site, bot and address each minute, so a
// crawler fetching thousands of pages doesn't fill the attack log.
var (
	botSeen  sync.Map // key -> minute (int64)
	botAdded atomic.Int64
)

func firstBotEvent(site, bot, ip string, now time.Time) bool {
	key := site + "|" + bot + "|" + ip
	min := now.Unix() / 60
	if prev, ok := botSeen.Load(key); ok && prev.(int64) == min {
		return false
	}
	botSeen.Store(key, min)
	if botAdded.Add(1)%10000 == 0 { // forget old entries now and then
		botSeen.Range(func(k, v any) bool {
			if v.(int64) < min {
				botSeen.Delete(k)
			}
			return true
		})
	}
	return true
}

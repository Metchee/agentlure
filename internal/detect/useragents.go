package detect

import "strings"

// AgentKind says what a declared user agent is for.
type AgentKind string

const (
	// KindAICrawler collects data for training or indexing.
	KindAICrawler AgentKind = "ai-crawler"
	// KindAIAssistant fetches pages live, on behalf of a user's request.
	KindAIAssistant AgentKind = "ai-assistant"
	// KindSearch is a classic search engine crawler.
	KindSearch AgentKind = "search"
	// KindAutomation is an HTTP library, a CLI tool or a browser automation framework.
	KindAutomation AgentKind = "automation"
)

// KnownAgent is an entry of the user-agent catalogue.
type KnownAgent struct {
	Token    string // lower-case substring of the User-Agent header
	Name     string
	Operator string
	Kind     AgentKind
}

// catalogue lists self-declared agents. Order matters: the first match wins,
// so more specific tokens come first.
var catalogue = []KnownAgent{
	{"chatgpt-user", "ChatGPT-User", "OpenAI", KindAIAssistant},
	{"oai-searchbot", "OAI-SearchBot", "OpenAI", KindAICrawler},
	{"gptbot", "GPTBot", "OpenAI", KindAICrawler},
	{"claude-user", "Claude-User", "Anthropic", KindAIAssistant},
	{"claude-searchbot", "Claude-SearchBot", "Anthropic", KindAICrawler},
	{"claudebot", "ClaudeBot", "Anthropic", KindAICrawler},
	{"anthropic-ai", "anthropic-ai", "Anthropic", KindAICrawler},
	{"perplexity-user", "Perplexity-User", "Perplexity", KindAIAssistant},
	{"perplexitybot", "PerplexityBot", "Perplexity", KindAICrawler},
	{"mistralai-user", "MistralAI-User", "Mistral AI", KindAIAssistant},
	{"duckassistbot", "DuckAssistBot", "DuckDuckGo", KindAIAssistant},
	{"meta-externalfetcher", "Meta-ExternalFetcher", "Meta", KindAIAssistant},
	{"meta-externalagent", "Meta-ExternalAgent", "Meta", KindAICrawler},
	{"googleother", "GoogleOther", "Google", KindAICrawler},
	{"google-cloudvertexbot", "Google-CloudVertexBot", "Google", KindAICrawler},
	{"bytespider", "Bytespider", "ByteDance", KindAICrawler},
	{"amazonbot", "Amazonbot", "Amazon", KindAICrawler},
	{"applebot", "Applebot", "Apple", KindAICrawler},
	{"ccbot", "CCBot", "Common Crawl", KindAICrawler},
	{"cohere-ai", "cohere-ai", "Cohere", KindAICrawler},
	{"cohere-training-data-crawler", "cohere-training-data-crawler", "Cohere", KindAICrawler},
	{"youbot", "YouBot", "You.com", KindAICrawler},
	{"diffbot", "Diffbot", "Diffbot", KindAICrawler},
	{"timpibot", "Timpibot", "Timpi", KindAICrawler},
	{"ai2bot", "AI2Bot", "Allen Institute for AI", KindAICrawler},

	{"googlebot", "Googlebot", "Google", KindSearch},
	{"bingbot", "Bingbot", "Microsoft", KindSearch},
	{"duckduckbot", "DuckDuckBot", "DuckDuckGo", KindSearch},
	{"yandexbot", "YandexBot", "Yandex", KindSearch},
	{"baiduspider", "Baiduspider", "Baidu", KindSearch},

	{"headlesschrome", "HeadlessChrome", "", KindAutomation},
	{"playwright", "Playwright", "", KindAutomation},
	{"puppeteer", "Puppeteer", "", KindAutomation},
	{"selenium", "Selenium", "", KindAutomation},
	{"phantomjs", "PhantomJS", "", KindAutomation},
	{"python-requests", "python-requests", "", KindAutomation},
	{"python-urllib", "Python urllib", "", KindAutomation},
	{"python-httpx", "HTTPX", "", KindAutomation},
	{"aiohttp", "aiohttp", "", KindAutomation},
	{"scrapy", "Scrapy", "", KindAutomation},
	{"go-http-client", "Go net/http", "", KindAutomation},
	{"node-fetch", "node-fetch", "", KindAutomation},
	{"undici", "undici", "", KindAutomation},
	{"axios", "axios", "", KindAutomation},
	{"okhttp", "OkHttp", "", KindAutomation},
	{"curl/", "curl", "", KindAutomation},
	{"wget/", "Wget", "", KindAutomation},
	{"libwww-perl", "libwww-perl", "", KindAutomation},
	{"java/", "Java HTTP client", "", KindAutomation},
}

// Identify returns the catalogue entry matching a User-Agent header.
func Identify(userAgent string) (KnownAgent, bool) {
	lower := strings.ToLower(userAgent)
	for _, agent := range catalogue {
		if strings.Contains(lower, agent.Token) {
			return agent, true
		}
	}
	return KnownAgent{}, false
}

// LooksLikeBrowser reports whether a User-Agent claims to be a regular browser.
func LooksLikeBrowser(userAgent string) bool {
	lower := strings.ToLower(userAgent)
	if !strings.HasPrefix(lower, "mozilla/5.0") {
		return false
	}
	for _, engine := range []string{"chrome/", "firefox/", "safari/", "edg/"} {
		if strings.Contains(lower, engine) {
			return true
		}
	}
	return false
}

// Catalogue returns the known agents, for documentation.
func Catalogue() []KnownAgent {
	return append([]KnownAgent(nil), catalogue...)
}

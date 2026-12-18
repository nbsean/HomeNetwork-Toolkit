package compiler

// Static tables of the v4 compiler: group names, the region flag/filter
// table, the rule segments C1-C10 and the rule-provider sources. Every
// policy decision that is not derived from intent.json lives here, so a
// later ruling only edits a table row.

// Fixed group names.
const (
	gStd        = "🚀 标准前置"
	gLowOnly    = "💰 仅低成本前置"
	gLow        = "💰 低成本前置"
	gGlobal     = "🌐 全局FALLBACK"
	gSelfDirect = "🛡️ 自建直连"
	gSelfRelay  = "🛡️ 自建中转"
	gAI         = "🤖 AI专用"
	gHQ         = "💎 高质量IP专用"
	gProxies    = "Proxies"
	gCost       = "成本优化"
	gDirect1st  = "直连优先"
	gNetflix    = "Netflix"
	gYouTube    = "YouTube"
	gStream     = "海外流媒体"
	gChina      = "中国"
	gNoMatch    = "NO-MATCH"
	// gDownload (v2.1.0) carries every download the core makes itself
	// (rule sets, GeoIP / GeoSite / ASN, the LightGBM model): through the
	// proxies while they work, DIRECT when none does (dead nodes, cold start).
	gDownload = "⬇️ 下载回退"
	// downloadInterval: the download group probes eagerly (lazy false) so a
	// dead proxy is seen before the first download, at a cheap fixed pace.
	downloadInterval = "120"

	subGroupPrefix  = "✈️ S-"
	selfGroupPrefix = "🛡️ 自建"
	poolGroupPrefix = "🛡️ 自建-"
	backupSuffix    = "-主备"
	providerPrefix  = "sub_"
	// selfExclude keeps subscription nodes that imitate self node names out
	// of every subscription provider.
	selfExclude = "(?i)Self-(Direct|Relay)-"
	probeURL    = "https://www.gstatic.com/generate_204"
	// providerUA is the subscription User-Agent (kept stable: providers
	// key their output format on it).
	providerUA = "clash-verge/v1.7.7"
	// groupTimeoutMS / groupMaxFailed set the ordinary non-select defaults
	// (B1 anti-avalanche): probe timeout in ms, and the number of dial
	// failures that triggers a forced health check. Both equal Mihomo's
	// defaults, made explicit so they stay stable across cores.
	groupTimeoutMS = "5000"
	groupMaxFailed = "5"
	// B4 general.network_preset "weak": group interval floor (seconds, also
	// the provider health-check floor through p.health) and url-test
	// tolerance; "standard" (or absent) keeps 50 and the intent interval.
	urlTestTolerance = "50"
	weakHealthFloor  = 600
	weakTolerance    = "100"
)

// regionTable: flag and subscription node filter per region, in the order
// of intent.Regions (asserted by a test). The only region filter table.
var regionTable = [...]struct{ code, flag, filter string }{
	{"HK", "🇭🇰", "(?i)港|HK|Hong ?Kong"},
	{"TW", "🇹🇼", "(?i)台|TW|Taiwan"},
	{"JP", "🇯🇵", "(?i)日本|JP|Japan|东京|大阪"},
	{"SG", "🇸🇬", "(?i)新加坡|狮城|SG|Singapore"},
	{"US", "🇺🇸", "(?i)美国|US|United ?States|洛杉矶|硅谷"},
	{"KR", "🇰🇷", "(?i)韩国|KR|Korea|首尔"},
	{"GB", "🇬🇧", "(?i)英国|UK|GB|United ?Kingdom|伦敦"},
	{"DE", "🇩🇪", "(?i)德国|DE|Germany|法兰克福"},
}

// sensitiveTable binds intent.sensitive keys to the high-risk groups.
var sensitiveTable = [...]struct{ key, group string }{{"ai", gAI}, {"hq_ip", gHQ}}

// businessTable is the closed set of non-sensitive business groups that
// relay_spof rule (b) counts (the ones present in a model are "active").
var businessTable = [...]string{gProxies, gCost, gDirect1st, gNetflix, gYouTube, gStream, gChina, gNoMatch}

// customTargets maps custom_rules[].target keywords to groups (pool:<id>
// is handled by the caller).
var customTargets = [...]struct{ key, group string }{
	{"MEDIA_JP", "Media-JP"},
	{"MEDIA_HK", "Media-HK"},
	{"MEDIA_TW", "Media-TW"},
	{"DIRECT", "DIRECT"},
	{"REJECT", "REJECT"},
	{"PROXY", gProxies},
	{"LOW_COST", gCost},
	{"DIRECT_FIRST", gDirect1st},
	{"CHINA", gChina},
	{"AI", gAI},
	{"HQ_IP", gHQ},
	{"STREAM", gStream},
	{"NETFLIX", gNetflix},
	{"YOUTUBE", gYouTube},
}

func targetGroup(key string) string {
	for _, t := range customTargets {
		if t.key == key {
			return t.group
		}
	}
	return ""
}

// customSetPrefix names the rule provider of an intent rule_sets[] entry
// (v1.6.0 PR C); built-in provider names never carry it.
const customSetPrefix = "u-"

// customSetExt is the provider file extension per rule set format.
var customSetExt = map[string]string{"text": "txt", "yaml": "yaml", "mrs": "mrs"}

// Segment numbers (C1..C10) and their names.
const (
	segCustom = iota + 1
	segTunnel
	segLAN
	segPersonal
	segDomesticSensitive
	segDomesticApps
	segSensitive
	segAdblock
	segGeneral
	segFinal
	segCount = segFinal
)

var segNames = [segCount + 1]string{"", "ops_custom", "tunnel_direct", "lan_private", "personal_direct",
	"domestic_sensitive", "domestic_apps", "sensitive", "adblock", "general", "final"}

// Rule flags: profile trimming.
const (
	rfStream = 1 << iota // dropped by rule_profile=minimal
)

type staticRule struct {
	seg   uint8
	flags uint8
	text  string
}

// quicReject is rule 0 of every config: UDP/443 (QUIC/HTTP3) is refused so
// clients fall back to TCP and follow the proxy rules instead of
// blackholing on fake-ip. It precedes C1 custom, C2 tunnel and C3 LAN and
// is counted in C1. Outbound transports (hysteria2 UDP) are dialled
// by the core itself and never matched by rules.
const quicReject = "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"

// innerDownload (v2.1.0) follows rule 0: connections the core opens itself
// (resource downloads; Mihomo metadata type INNER) use gDownload. Client
// traffic never has that type. Counted in C1 like quicReject.
const innerDownload = "IN-TYPE,INNER," + gDownload

// staticRules are the fixed segments (C3, C5-C10) in order. C1, C2 and C4
// are generated from intent.json and the vault.
var staticRules = []staticRule{
	{segLAN, 0, "RULE-SET,private_domain,DIRECT"},
	{segLAN, 0, "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve"},
	{segLAN, 0, "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"},
	{segLAN, 0, "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve"},
	{segLAN, 0, "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"},
	{segLAN, 0, "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve"},
	{segLAN, 0, "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve"},
	{segDomesticSensitive, 0, "DOMAIN-SUFFIX,boc.cn,DIRECT"},
	{segDomesticSensitive, 0, "DOMAIN-SUFFIX,unionpay.com,DIRECT"},
	{segDomesticSensitive, 0, "DOMAIN,www.gov.cn,DIRECT"},
	{segDomesticSensitive, 0, "DOMAIN-SUFFIX,work.weixin.qq.com,DIRECT"},
	{segDomesticSensitive, 0, "DOMAIN,qyapi.weixin.qq.com,DIRECT"},
	{segDomesticSensitive, 0, "GEOSITE,paypal@cn,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,deepseek.com,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,deepseeksvc.com,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,doubao.com,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,tongyi.com,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,moonshot.cn,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,bigmodel.cn,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,minimaxi.com,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,iflytek.com,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,yiyan.baidu.com,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,hunyuan.tencent.com,DIRECT"},
	{segDomesticApps, 0, "DOMAIN,hunyuan.tencentcloudapi.com,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,bytedance.com,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,douyin.com,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,toutiao.com,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,byteimg.com,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,ibytedtos.com,DIRECT"},
	{segDomesticApps, 0, "DOMAIN-SUFFIX,feishu.cn,DIRECT"},
	{segDomesticApps, 0, "RULE-SET,bilibili_domain,DIRECT"},
	{segSensitive, 0, "RULE-SET,openai_domain," + gAI},
	{segSensitive, 0, "RULE-SET,anthropic_domain," + gAI},
	{segSensitive, 0, "RULE-SET,paypal_domain," + gHQ},
	{segAdblock, 0, "RULE-SET,ads_domain,REJECT"},
	{segGeneral, rfStream, "RULE-SET,youtube_domain," + gYouTube},
	{segGeneral, rfStream, "RULE-SET,netflix_domain," + gNetflix},
	{segGeneral, rfStream, "RULE-SET,spotify_domain," + gStream},
	{segGeneral, 0, "RULE-SET,github_domain," + gProxies},
	{segGeneral, 0, "RULE-SET,google_domain," + gProxies},
	{segGeneral, 0, "RULE-SET,telegram_domain," + gProxies},
	{segGeneral, 0, "RULE-SET,telegram_ip," + gProxies + ",no-resolve"},
	{segGeneral, 0, "RULE-SET,microsoft_domain," + gDirect1st},
	{segGeneral, 0, "RULE-SET,apple_domain," + gDirect1st},
	{segGeneral, 0, "RULE-SET,cn_domain," + gChina},
	{segGeneral, 0, "RULE-SET,cn_ip," + gChina + ",no-resolve"},
	{segFinal, 0, "MATCH," + gNoMatch},
}

// skipSeg: segments a rule_profile drops entirely; skipFlags: rule flags it
// drops inside the kept segments.
var profileTable = map[string]struct {
	skipSeg   uint16
	skipFlags uint8
}{
	"standard":   {0, 0},
	"no_adblock": {1 << segAdblock, 0},
	"minimal":    {1 << segAdblock, rfStream},
}

// ruleProviders: RULE-SET name -> behavior and meta-rules-dat path. Only the
// providers referenced by the emitted rules are written.
type providerTable []struct{ name, behavior, path string }

var ruleProviders = providerTable{
	{"private_domain", "domain", "geosite/private"},
	{"bilibili_domain", "domain", "geosite/bilibili"},
	{"openai_domain", "domain", "geosite/openai"},
	{"anthropic_domain", "domain", "geosite/anthropic"},
	{"paypal_domain", "domain", "geosite/paypal"},
	{"ads_domain", "domain", "geosite/category-ads-all"},
	{"youtube_domain", "domain", "geosite/youtube"},
	{"netflix_domain", "domain", "geosite/netflix"},
	{"spotify_domain", "domain", "geosite/spotify"},
	{"github_domain", "domain", "geosite/github"},
	{"google_domain", "domain", "geosite/google"},
	{"telegram_domain", "domain", "geosite/telegram"},
	{"telegram_ip", "ipcidr", "geoip/telegram"},
	{"microsoft_domain", "domain", "geosite/microsoft"},
	{"apple_domain", "domain", "geosite/apple"},
	{"cn_domain", "domain", "geosite/cn"},
	{"cn_ip", "ipcidr", "geoip/cn"},
}

// The fixed table is small. Keep one definition for the service override
// check and the provider renderer without a startup map and its initializer.
func (table providerTable) lookup(name string) ([2]string, bool) {
	for i := range table {
		src := &table[i]
		if src.name == name {
			return [2]string{src.behavior, src.path}, true
		}
	}
	return [2]string{}, false
}

// ruleProviderBase (v2.1.1): the built-in rule sets come from the jsDelivr
// mirror of meta-rules-dat (same files as the GitHub raw host, checked byte
// for byte). The GitHub raw host is often unreachable without a proxy, so on
// a cold start with every proxy down the download group's DIRECT fallback
// could not fetch them; the mirror is reachable directly.
const ruleProviderBase = "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/"

// DNS upstreams (R-1 PR-DNS). Every server is an IP literal, so no upstream
// needs a bootstrap lookup. dnsDomestic is default-nameserver (R8),
// proxy-server-nameserver and direct-nameserver (both without a '#' suffix,
// R3: an all-suffixed proxy-server-nameserver makes OpenClash append
// '#Proxies' entries, yml_change.sh:913-931) and the domestic policy value.
// dnsRemote is the remote pair each landing group binds with '#<group>'
// (R7); the default nameserver binds dnsDefaultGroup and has no fallback.
var (
	dnsDomestic = []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"}
	dnsRemote   = []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"}
)

const (
	dnsDefaultGroup = gProxies
	// dnsRespectRules is the emitted dns.respect-rules (R2: the v4 UCI
	// enable_respect_rules is 0, so OpenClash keeps it false).
	dnsRespectRules = "false"
	// dnsFragBad: characters Mihomo's '#' fragment parser treats as syntax
	// (& splits, = makes a param, % is unescaped, # nests). No generated
	// group name may contain one (R1).
	dnsFragBad = "&=%#"
)

// dnsSystemKeys resolve through the system resolver (unchanged from the
// v4 skeleton).
var dnsSystemKeys = []string{"+.lan", "+.local", "+.home.arpa", "+.arpa"}

// dnsDirectSets form the single domestic policy key (R4): rule-set only,
// no GeoSite.dat dependency. Sets not declared in this compile's
// rule-providers are dropped from the key.
var dnsDirectSets = []string{"cn_domain", "private_domain", "bilibili_domain"}

// dnsDirectFirst (R5=B) are the rule targets whose domains resolve through
// the domestic DoH instead of following the group: DIRECT itself and the
// select groups whose default member is DIRECT (直连优先, 中国; build.go
// businessGroups). On Chinese ISPs a direct connection to an overseas DoH
// is blocked or reset, and with fake-ip a domain whose group is switched
// to a proxy is still resolved remotely by the landing node, so following
// the group buys nothing for these targets.
func dnsDirectFirst(group string) bool {
	return group == "DIRECT" || group == gDirect1st || group == gChina
}

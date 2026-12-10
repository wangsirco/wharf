package rules

import (
	"net/netip"
	"strings"
	"testing"
)

func TestIdentify(t *testing.T) {
	m, err := Default("")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"www.youtube.com":                   "YouTube",
		"rr3---sn-a5mekn6z.googlevideo.com": "YouTube",
		"music.apple.com":                   "Apple Music",
		"www.apple.com":                     "Apple",
		"sns-img-qc.xhscdn.com":             "小红书",
		"api.openai.com":                    "OpenAI API",
		"chatgpt.com":                       "ChatGPT",
		"grok.com":                          "Grok",
		"chat.deepseek.com":                 "DeepSeek",
		"claude.ai":                         "Claude",
		"teams.microsoft.com":               "Microsoft Teams",
		"login.microsoftonline.com":         "Microsoft",
		"open.spotify.com":                  "Spotify",
		"api.bilibili.com":                  "哔哩哔哩",
		"steamcdn-a.akamaihd.net":           "Steam",
		"weixin.qq.com":                     "微信",
		"nextdns.io":                        "NextDNS",
		"unknown-example-zzz.net":           "",
	}
	for d, want := range cases {
		r, _ := m.Domain(d)
		if r.Service != want {
			t.Errorf("%s: got %q (%s/%s), want %q", d, r.Service, r.Category, r.Company, want)
		}
	}
	if r := m.Identify("", netip.MustParseAddr("91.108.56.1"), 0, ""); r.Service != "Telegram" {
		t.Errorf("telegram ip: %+v", r)
	}
	if r := m.Identify("", netip.MustParseAddr("203.0.113.1"), 15169, "Google LLC"); r.Company != "Google" {
		t.Errorf("asn: %+v", r)
	}
	t.Logf("rules version %s", m.Version())
}

func TestAppleSpecificFirst(t *testing.T) {
	m, _ := Default("")
	for d, want := range map[string]string{"gateway.icloud.com": "iCloud", "p144-fmfmobile.icloud.com": "iCloud"} {
		if r, _ := m.Domain(d); r.Service != want && r.Service != "查找" {
			t.Errorf("%s => %q", d, r.Service)
		}
	}
}

// ByteDance traffic is named by app, not as one company; shared parts say so.
func TestByteDanceByApp(t *testing.T) {
	m, _ := Default("")
	for d, want := range map[string]string{
		"www.douyin.com":                      "抖音",
		"aweme.snssdk.com":                    "抖音",
		"v26-dy.zjcdn.com":                    "抖音",
		"webcast.amemv.com":                   "抖音直播",
		"www.toutiao.com":                     "今日头条",
		"is.snssdk.com":                       "今日头条",
		"p3.pstatp.com":                       "今日头条",
		"www.ixigua.com":                      "西瓜视频",
		"www.feishu.cn":                       "飞书",
		"www.volcengine.com":                  "火山引擎",
		"api-access.pangolin-sdk-toutiao.com": "巨量引擎 / 穿山甲",
		"jimeng.jianying.com":                 "即梦",
		"www.jianying.com":                    "剪映 / CapCut",
		"www.tiktok.com":                      "TikTok",
		"www.doubao.com":                      "豆包",
		"api.snssdk.com":                      "字节跳动（多个 App 共用）",
		"p3-sign.byteimg.com":                 "字节跳动（多个 App 共用）",
	} {
		if r, _ := m.Domain(d); r.Service != want {
			t.Errorf("%s: got %q (%s / %s), want %q", d, r.Service, r.Category, r.Sub, want)
		}
	}
}

// Cloudflare itself vs a website that sits behind it.
func TestHostedSitesAreNotTheCDN(t *testing.T) {
	m, _ := Default("")
	if r, _ := m.Domain("dash.cloudflare.com"); r.Service != "Cloudflare" {
		t.Errorf("cloudflare.com: %+v", r)
	}
	if r := m.Identify("", netip.MustParseAddr("104.16.1.1"), 13335, "Cloudflare, Inc."); r.Service != "Cloudflare 托管的网站" || r.Company != "Cloudflare" || r.Sub != "托管的网站（没拿到域名）" {
		t.Errorf("site behind Cloudflare: %+v", r)
	}
	if r := m.Identify("", netip.MustParseAddr("1.1.1.1"), 13335, "Cloudflare, Inc."); r.Service != "Cloudflare DNS / WARP" {
		t.Errorf("1.1.1.1: %+v", r)
	}
	if r := m.Identify("shop.example.com", netip.MustParseAddr("104.16.1.1"), 13335, ""); r.Service == "Cloudflare" {
		t.Errorf("a named site behind Cloudflare called Cloudflare: %+v", r)
	}
	if r := m.Identify("", netip.MustParseAddr("23.1.1.1"), 20940, "Akamai"); r.Service != "Akamai 托管的网站" {
		t.Errorf("akamai: %+v", r)
	}
	if r := m.Identify("", netip.MustParseAddr("203.0.113.1"), 396986, ""); r.Service != "字节跳动的服务器" {
		t.Errorf("bytedance asn: %+v", r)
	}
	// non-hosting networks keep their own names
	if r := m.Identify("", netip.MustParseAddr("203.0.113.1"), 15169, "Google LLC"); r.Company != "Google" || strings.Contains(r.Service, "托管") {
		t.Errorf("google: %+v", r)
	}
}

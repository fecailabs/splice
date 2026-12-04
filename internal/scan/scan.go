package scan

import (
	"errors"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fecailabs/splice/internal/httpx"
	"github.com/fecailabs/splice/internal/payload"
)

var errNoParam = errors.New("parameter not present")

type Finding struct {
	URL        string `json:"url"`
	Method     string `json:"method"`
	Param      string `json:"param"`
	Where      string `json:"where"`
	Injected   string `json:"injected"`
	Payload    string `json:"payload"`
	Confidence string `json:"confidence"`
}

type Options struct {
	Method      string
	Body        string
	Only        map[string]bool
	Concurrency int
	Delay       time.Duration
}

type job struct {
	target string
	param  string
	where  string
}

func Run(client *httpx.Client, targets []string, options Options) []Finding {
	var jobs []job
	for _, target := range targets {
		jobs = append(jobs, job{target, "", "path"})
		for _, param := range queryParams(target) {
			if allowed(options.Only, param) {
				jobs = append(jobs, job{target, param, "query"})
			}
		}
		if options.Body != "" {
			for _, param := range bodyParams(options.Body) {
				if allowed(options.Only, param) {
					jobs = append(jobs, job{target, param, "body"})
				}
			}
		}
	}

	concurrency := options.Concurrency
	if concurrency < 1 {
		concurrency = 1
	}
	semaphore := make(chan struct{}, concurrency)
	var mutex sync.Mutex
	var findings []Finding
	var waitGroup sync.WaitGroup

	for _, current := range jobs {
		waitGroup.Add(1)
		semaphore <- struct{}{}
		go func(item job) {
			defer waitGroup.Done()
			defer func() { <-semaphore }()
			if options.Delay > 0 {
				time.Sleep(options.Delay)
			}
			if finding, ok := test(client, options, item); ok {
				mutex.Lock()
				findings = append(findings, finding)
				mutex.Unlock()
			}
		}(current)
	}
	waitGroup.Wait()

	sort.Slice(findings, func(a, b int) bool {
		if findings[a].URL != findings[b].URL {
			return findings[a].URL < findings[b].URL
		}
		return findings[a].Param < findings[b].Param
	})
	return findings
}

func test(client *httpx.Client, options Options, item job) (Finding, bool) {
	for _, probe := range payload.Probes() {
		response, err := send(client, options, item, probe.Encoded)
		if err != nil {
			continue
		}
		if injected(response.Header, probe.Header, probe.Value) {
			return Finding{
				URL: item.target, Method: options.Method, Param: item.param, Where: item.where,
				Injected: probe.Header, Payload: probe.Encoded, Confidence: "high",
			}, true
		}
	}
	return Finding{}, false
}

func injected(header map[string][]string, name, value string) bool {
	canonical := textproto(name)
	for _, candidate := range header[canonical] {
		if strings.Contains(candidate, value) {
			return true
		}
	}
	return false
}

func textproto(name string) string {
	parts := strings.Split(name, "-")
	for index, part := range parts {
		if part == "" {
			continue
		}
		parts[index] = strings.ToUpper(part[:1]) + strings.ToLower(part[1:])
	}
	return strings.Join(parts, "-")
}

func send(client *httpx.Client, options Options, item job, raw string) (*httpx.Response, error) {
	if item.where == "body" {
		body, ok := replaceRaw(options.Body, item.param, raw)
		if !ok {
			return nil, errNoParam
		}
		return client.Send("POST", item.target, body)
	}
	if item.where == "path" {
		target, ok := injectPathRaw(item.target, raw)
		if !ok {
			return nil, errNoParam
		}
		return client.Send("GET", target, "")
	}
	target, ok := injectQueryRaw(item.target, item.param, raw)
	if !ok {
		return nil, errNoParam
	}
	return client.Send(options.Method, target, options.Body)
}

func injectPathRaw(rawurl, raw string) (string, bool) {
	parsed, err := url.Parse(rawurl)
	if err != nil {
		return "", false
	}
	path := parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	rebuilt := parsed.Scheme + "://" + parsed.Host + path + raw
	if parsed.RawQuery != "" {
		rebuilt += "?" + parsed.RawQuery
	}
	return rebuilt, true
}

func injectQueryRaw(rawurl, param, raw string) (string, bool) {
	parsed, err := url.Parse(rawurl)
	if err != nil {
		return "", false
	}
	rebuilt, ok := replaceRaw(parsed.RawQuery, param, raw)
	if !ok {
		return "", false
	}
	parsed.RawQuery = rebuilt
	return parsed.String(), true
}

func replaceRaw(query, param, raw string) (string, bool) {
	pairs := strings.Split(query, "&")
	found := false
	for index, pair := range pairs {
		key := pair
		if equals := strings.Index(pair, "="); equals >= 0 {
			key = pair[:equals]
		}
		if decoded, err := url.QueryUnescape(key); err == nil {
			key = decoded
		}
		if key == param {
			pairs[index] = param + "=" + raw
			found = true
		}
	}
	if !found {
		return "", false
	}
	return strings.Join(pairs, "&"), true
}

func queryParams(target string) []string {
	parsed, err := url.Parse(target)
	if err != nil {
		return nil
	}
	var out []string
	for key := range parsed.Query() {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func bodyParams(body string) []string {
	values, err := url.ParseQuery(body)
	if err != nil {
		return nil
	}
	var out []string
	for key := range values {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func allowed(only map[string]bool, param string) bool {
	if len(only) == 0 {
		return true
	}
	return only[param]
}

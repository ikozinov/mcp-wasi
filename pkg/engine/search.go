package engine

import (
	"cmp"
	"encoding/json"
	"math"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

const (
	bm25K1           = 1.2
	bm25B            = 0.75
	maxSchemaProps   = 64
	minPrefixRuneLen = 3
)

// SearchQuery defines lexical search parameters for Engine.SearchTools and search_tools.
type SearchQuery struct {
	Query  string   `json:"query"`
	Module string   `json:"module,omitempty"`
	Tags   []string `json:"tags,omitempty"`
	Limit  int      `json:"limit,omitempty"`
}

// SearchMatch represents a ranked tool descriptor returned by lexical search.
type SearchMatch struct {
	Name            string               `json:"name"`
	ModuleID        string               `json:"module_id"`
	RawName         string               `json:"raw_name"`
	Description     string               `json:"description,omitempty"`
	InputSchema     json.RawMessage      `json:"input_schema"`
	Tags            []string             `json:"tags,omitempty"`
	Keywords        []string             `json:"keywords,omitempty"`
	EffectiveScopes []string             `json:"effective_scopes,omitempty"`
	Annotations     *abi.ToolAnnotations `json:"annotations,omitempty"`
	Pinned          bool                 `json:"pinned"`
	Score           float64              `json:"score"`
}

// SearchResult is the deterministic output returned by Engine.SearchTools and search_tools.
type SearchResult struct {
	Query        string        `json:"query"`
	TotalCatalog int           `json:"total_catalog"`
	TotalMatched int           `json:"total_matched"`
	Matches      []SearchMatch `json:"matches"`
}

type fieldKind int

const (
	fieldName fieldKind = iota
	fieldKeywordsTags
	fieldModuleTitle
	fieldDescription
	fieldSchema
	fieldCount
)

var fieldWeights = [fieldCount]float64{
	fieldName:         6.0,
	fieldKeywordsTags: 5.0,
	fieldModuleTitle:  3.0,
	fieldDescription:  2.0,
	fieldSchema:       1.0,
}

type indexedDoc struct {
	tool   ToolDescriptor
	fields [fieldCount][]string
	freqs  [fieldCount]map[string]int
}

func searchToolCatalog(tools []ToolDescriptor, q SearchQuery, disc policy.DiscoveryPolicy) SearchResult {
	limit := effectiveSearchLimit(q.Limit, disc)
	candidates := filterSearchCandidates(tools, q.Module, q.Tags)

	trimmedQ := strings.TrimSpace(q.Query)
	var matches []SearchMatch
	switch {
	case trimmedQ == "" || trimmedQ == "*":
		matches = browseMatches(candidates, disc.PinnedTools)
	case strings.ContainsAny(trimmedQ, "*?"):
		matches = globMatches(candidates, trimmedQ, disc.PinnedTools)
	default:
		matches = rankedBM25Matches(candidates, trimmedQ, disc.PinnedTools)
	}

	totalMatched := len(matches)
	if len(matches) > limit {
		matches = matches[:limit]
	}
	return SearchResult{
		Query:        q.Query,
		TotalCatalog: len(tools),
		TotalMatched: totalMatched,
		Matches:      matches,
	}
}

func effectiveSearchLimit(requested int, disc policy.DiscoveryPolicy) int {
	defLim := disc.DefaultLimit
	if defLim <= 0 {
		defLim = 5
	}
	maxLim := disc.MaxLimit
	if maxLim <= 0 {
		maxLim = 20
	}
	limit := requested
	if limit <= 0 {
		limit = defLim
	}
	return min(limit, maxLim)
}

func filterSearchCandidates(tools []ToolDescriptor, module string, tags []string) []ToolDescriptor {
	if module == "" && len(tags) == 0 {
		return tools
	}
	out := make([]ToolDescriptor, 0, len(tools))
	for _, td := range tools {
		if module != "" && !strings.EqualFold(td.ModuleID, module) {
			continue
		}
		if len(tags) > 0 && !hasAllTagsCI(td.Tags, tags) {
			continue
		}
		out = append(out, td)
	}
	return out
}

func hasAllTagsCI(have, want []string) bool {
	for _, w := range want {
		matched := false
		for _, h := range have {
			if strings.EqualFold(h, w) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func browseMatches(candidates []ToolDescriptor, pinnedPatterns []string) []SearchMatch {
	out := make([]SearchMatch, 0, len(candidates))
	for _, td := range candidates {
		out = append(out, toSearchMatch(td, 1.0, pinnedPatterns))
	}
	sortSearchMatches(out)
	return out
}

func globMatches(candidates []ToolDescriptor, rawGlob string, pinnedPatterns []string) []SearchMatch {
	lowerGlob := strings.ToLower(rawGlob)
	out := make([]SearchMatch, 0, len(candidates))
	for _, td := range candidates {
		var score float64
		if ok, err := path.Match(lowerGlob, strings.ToLower(td.Name)); err == nil && ok {
			score = 1000.0
		} else if ok, err := path.Match(lowerGlob, strings.ToLower(td.RawName)); err == nil && ok {
			score = 900.0
		}
		if score > 0 {
			out = append(out, toSearchMatch(td, score, pinnedPatterns))
		}
	}
	sortSearchMatches(out)
	return out
}

func rankedBM25Matches(candidates []ToolDescriptor, rawQuery string, pinnedPatterns []string) []SearchMatch {
	if len(candidates) == 0 {
		return nil
	}
	qLower := strings.ToLower(rawQuery)
	qTokens := tokenize(rawQuery)

	docs := make([]indexedDoc, len(candidates))
	var docFreq [fieldCount]map[string]int
	var totalLen [fieldCount]int
	for f := range fieldCount {
		docFreq[f] = make(map[string]int)
	}

	for i, td := range candidates {
		doc := buildIndexedDoc(td)
		docs[i] = doc
		for f := range fieldCount {
			totalLen[f] += len(doc.fields[f])
			for tok := range doc.freqs[f] {
				docFreq[f][tok]++
			}
		}
	}

	var avgLen [fieldCount]float64
	nDocs := float64(len(candidates))
	for f := range fieldCount {
		avgLen[f] = float64(totalLen[f]) / nDocs
	}

	out := make([]SearchMatch, 0, len(candidates))
	for i := range docs {
		score := scoreDoc(&docs[i], qLower, qTokens, nDocs, &docFreq, &avgLen)
		if score > 0 {
			out = append(out, toSearchMatch(docs[i].tool, score, pinnedPatterns))
		}
	}
	sortSearchMatches(out)
	return out
}

func buildIndexedDoc(td ToolDescriptor) indexedDoc {
	var doc indexedDoc
	doc.tool = td
	doc.fields[fieldName] = append(tokenize(td.Name), tokenize(td.RawName)...)

	kwTags := make([]string, 0, len(td.Keywords)+len(td.Tags))
	for _, kw := range td.Keywords {
		kwTags = append(kwTags, tokenize(kw)...)
	}
	for _, tg := range td.Tags {
		kwTags = append(kwTags, tokenize(tg)...)
	}
	doc.fields[fieldKeywordsTags] = kwTags

	modTitle := tokenize(td.ModuleID)
	if td.Annotations != nil && td.Annotations.Title != "" {
		modTitle = append(modTitle, tokenize(td.Annotations.Title)...)
	}
	doc.fields[fieldModuleTitle] = modTitle
	doc.fields[fieldDescription] = tokenize(td.Description)
	doc.fields[fieldSchema] = extractSchemaTokens(td.InputSchema)

	for f := range fieldCount {
		doc.freqs[f] = tokenFreqs(doc.fields[f])
	}
	return doc
}

func tokenFreqs(tokens []string) map[string]int {
	if len(tokens) == 0 {
		return nil
	}
	m := make(map[string]int, len(tokens))
	for _, tok := range tokens {
		m[tok]++
	}
	return m
}

func scoreDoc(
	doc *indexedDoc,
	qLower string,
	qTokens []string,
	nDocs float64,
	docFreq *[fieldCount]map[string]int,
	avgLen *[fieldCount]float64,
) float64 {
	score := nameAndPhraseBoost(doc.tool, qLower)
	for _, qt := range qTokens {
		score += scoreTokenBM25(doc, qt, nDocs, docFreq, avgLen)
	}
	return score
}

func nameAndPhraseBoost(td ToolDescriptor, qLower string) float64 {
	nameLower := strings.ToLower(td.Name)
	rawLower := strings.ToLower(td.RawName)

	var score float64
	if nameLower == qLower {
		score += 1000.0
	} else if rawLower == qLower {
		score += 900.0
	}

	if strings.HasPrefix(nameLower, qLower) {
		score += 300.0
	} else if strings.Contains(nameLower, qLower) {
		score += 150.0
	}

	if containsExactCI(td.Keywords, qLower) || containsExactCI(td.Tags, qLower) {
		score += 250.0
	}
	return score
}

func containsExactCI(items []string, targetLower string) bool {
	for _, it := range items {
		if strings.ToLower(strings.TrimSpace(it)) == targetLower {
			return true
		}
	}
	return false
}

func scoreTokenBM25(
	doc *indexedDoc,
	qt string,
	nDocs float64,
	docFreq *[fieldCount]map[string]int,
	avgLen *[fieldCount]float64,
) float64 {
	var total float64
	qtRunes := utf8.RuneCountInString(qt)

	for f := range fieldCount {
		weight := fieldWeights[f]
		tf := float64(doc.freqs[f][qt])
		if tf > 0 {
			df := float64(docFreq[f][qt])
			idf := math.Log(1.0 + (nDocs-df+0.5)/(df+0.5))
			dl := float64(len(doc.fields[f]))
			avg := avgLen[f]
			if avg <= 0 {
				avg = 1.0
			}
			tfNorm := (tf * (bm25K1 + 1.0)) / (tf + bm25K1*(1.0-bm25B+bm25B*(dl/avg)))
			total += weight * idf * tfNorm
			continue
		}
		if qtRunes >= minPrefixRuneLen && hasTokenPrefix(doc.fields[f], qt) {
			total += 0.6 * weight
		}
	}
	return total
}

func hasTokenPrefix(tokens []string, prefix string) bool {
	for _, tok := range tokens {
		if strings.HasPrefix(tok, prefix) {
			return true
		}
	}
	return false
}

func toSearchMatch(td ToolDescriptor, score float64, pinnedPatterns []string) SearchMatch {
	return SearchMatch{
		Name:            td.Name,
		ModuleID:        td.ModuleID,
		RawName:         td.RawName,
		Description:     td.Description,
		InputSchema:     slices.Clone(td.InputSchema),
		Tags:            slices.Clone(td.Tags),
		Keywords:        slices.Clone(td.Keywords),
		EffectiveScopes: slices.Clone(td.EffectiveScopes),
		Annotations:     cloneAnnotations(td.Annotations),
		Pinned:          policy.MatchPinnedTool(pinnedPatterns, td.Name),
		Score:           score,
	}
}

func sortSearchMatches(matches []SearchMatch) {
	slices.SortFunc(matches, func(a, b SearchMatch) int {
		if c := cmp.Compare(b.Score, a.Score); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
}

// tokenize splits s by non-alphanumeric separators and camelCase/PascalCase boundaries,
// normalizing tokens to lowercase (preserving Latin, Cyrillic, and digits).
func tokenize(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	var buf []rune

	flush := func() {
		if len(buf) > 0 {
			out = append(out, strings.ToLower(string(buf)))
			buf = buf[:0]
		}
	}

	runes := []rune(s)
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(buf) > 0 && unicode.IsUpper(r) {
			prev := buf[len(buf)-1]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextIsLower) {
				flush()
			}
		}
		buf = append(buf, r)
	}
	flush()
	return out
}

func extractSchemaTokens(schema json.RawMessage) []string {
	if len(schema) == 0 {
		return nil
	}
	var parsed struct {
		Properties map[string]struct {
			Description string `json:"description"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(schema, &parsed); err != nil || len(parsed.Properties) == 0 {
		return nil
	}
	keys := make([]string, 0, len(parsed.Properties))
	for k := range parsed.Properties {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if len(keys) > maxSchemaProps {
		keys = keys[:maxSchemaProps]
	}
	var out []string
	for _, k := range keys {
		out = append(out, tokenize(k)...)
		if desc := parsed.Properties[k].Description; desc != "" {
			out = append(out, tokenize(desc)...)
		}
	}
	return out
}

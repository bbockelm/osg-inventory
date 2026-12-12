package mcp

import (
	"fmt"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/djw8605/osg-inventory/internal/model"
)

// ResultBudget is the most characters of JSON a list tool returns: about 10,000 to 13,000
// tokens, well under the 25,000 tokens Claude Code accepts from a tool by default, leaving room
// for the rest of a conversation. A list that does not fit is cut, and the result says where
// the next page starts.
const ResultBudget = 40_000

// MaxListLimit is the largest limit a list tool accepts. The budget, not the limit, usually
// decides how many rows come back.
const MaxListLimit = 200

const pagingHelp = " Results are paged and kept under about 40,000 characters: when rows are left out, truncated is " +
	"true, nextOffset is where the next page starts and note says how many matched. Narrow the filters rather " +
	"than raising limit."

// paging tells a list result's reader which page it holds.
type paging struct {
	// Offset is the offset this page starts at.
	Offset int `json:"offset,omitzero"`
	// Truncated is true when matching rows come after this page.
	Truncated bool `json:"truncated,omitzero"`
	// NextOffset is the offset of the next page, when there is one.
	NextOffset int    `json:"nextOffset,omitzero"`
	Note       string `json:"note,omitzero"`
}

// list is one list a page window applies to: its name in the result and how many rows matched.
type list struct {
	name  string
	total int
}

// pager cuts list results to a window and to ResultBudget. A tool with several lists (the
// groups of search_inventory, the kinds of topology_search) shows the same window of each:
// rows offset to offset+k-1, so one offset pages through all of them. k is at most the limit,
// and fit lowers it until the result fits the budget, but never below one row.
type pager struct {
	offset, limit int
	lists         []list
	// what names the rows in the note ("checks"); narrow lists the filters to suggest.
	what, narrow string
	// next, when set, writes the arguments of the next call; offset=N otherwise.
	next func(offset int) string
	// budget is ResultBudget but in tests.
	budget int

	// cut is set while fit looks for a k the budget allows; oversized when even one row
	// is over it.
	cut, oversized bool
}

// pager returns the pager of a call with these offset and limit (def when nil) over lists.
func (t *tools) pager(offset int, limit *int, def int, what, narrow string, lists ...list) *pager {
	return &pager{offset: offset, limit: limitOr(limit, def), lists: lists, what: what, narrow: narrow, budget: t.budget}
}

// maxK is the most rows of each list a page can show.
func (p *pager) maxK() int {
	rest := 0
	for _, l := range p.lists {
		rest = max(rest, l.total-p.offset)
	}
	return min(p.limit, rest)
}

// bounds is the window of a list of n rows on a page of k rows per list.
func (p *pager) bounds(n, k int) (lo, hi int) {
	return min(p.offset, n), min(p.offset+k, n)
}

// pageOf is the window of all on a page of k rows per list, never nil.
func pageOf[T any](p *pager, all []T, k int) []T {
	lo, hi := p.bounds(len(all), k)
	return append(make([]T, 0, hi-lo), all[lo:hi]...)
}

// partial reports whether the window of a list of n rows leaves some out.
func (p *pager) partial(n, k int) bool {
	lo, hi := p.bounds(n, k)
	return lo > 0 || hi < n
}

// info is the paging of a page of k rows per list.
func (p *pager) info(k int) paging {
	pg := paging{Offset: p.offset}
	for _, l := range p.lists {
		if l.total > p.offset+k {
			pg.Truncated, pg.NextOffset = true, p.offset+k
		}
	}
	pg.Note = p.note(k, pg)
	return pg
}

func (p *pager) matched() string {
	if len(p.lists) == 1 {
		return fmt.Sprintf("%d matching %s", p.lists[0].total, p.what)
	}
	parts := make([]string, len(p.lists))
	for i, l := range p.lists {
		parts[i] = fmt.Sprintf("%s %d", l.name, l.total)
	}
	return "matching " + p.what + ": " + strings.Join(parts, ", ")
}

func (p *pager) note(k int, pg paging) string {
	if k == 0 {
		if p.offset > 0 {
			return fmt.Sprintf("offset %d is past the end (%s).", p.offset, p.matched())
		}
		return ""
	}
	if !pg.Truncated && !p.oversized {
		return ""
	}
	var b strings.Builder
	if len(p.lists) == 1 {
		fmt.Fprintf(&b, "Returned %d of the %s, from offset %d", k, p.matched(), p.offset)
	} else {
		fmt.Fprintf(&b, "Returned rows %d to %d of each list (%s)", p.offset, p.offset+k-1, p.matched())
	}
	switch {
	case p.oversized:
		fmt.Fprintf(&b, "; the row at offset %d alone is over the result budget of %d characters", p.offset, p.budget)
	case p.cut:
		fmt.Fprintf(&b, "; more would exceed the result budget of %d characters", p.budget)
	default:
		fmt.Fprintf(&b, " (limit %d)", p.limit)
	}
	b.WriteString(".")
	if pg.Truncated {
		next := fmt.Sprintf("offset=%d", pg.NextOffset)
		if p.next != nil {
			next = p.next(pg.NextOffset)
		}
		fmt.Fprintf(&b, " Call again with %s for the next page", next)
		if p.narrow != "" {
			fmt.Fprintf(&b, ", or narrow with %s instead of raising limit", p.narrow)
		}
		b.WriteString(".")
	}
	return b.String()
}

// fit returns render's result for the most rows per list, up to maxK, whose JSON is at most
// the budget, and always at least one row when there is one. render(k) builds the whole result
// with k rows per list, its paging included (p.info(k)), so the note's length is measured too.
// Results never cut a row: they are only ever whole marshaled values. A cut search is a
// proportional guess and then a bisection, about log2(maxK) marshals.
func (p *pager) fit(render func(k int) any) (*sdk.CallToolResult, any, error) {
	hi := p.maxK()
	b, err := model.MarshalJSON(render(hi))
	if err != nil || len(b) <= p.budget || hi <= 1 {
		if err == nil && hi == 1 && len(b) > p.budget {
			p.oversized = true
			b, err = model.MarshalJSON(render(1))
		}
		return textOf(b, err)
	}
	// The largest k known to fit (0: none yet) and the smallest known not to.
	p.cut = true
	good, bad := 0, hi
	var best []byte
	// First guess in proportion to the size, then bisect.
	k := max(1, min(hi-1, hi*p.budget/len(b)))
	for good+1 < bad {
		if b, err = model.MarshalJSON(render(k)); err != nil {
			return nil, nil, err
		}
		if len(b) <= p.budget {
			good, best = k, b
		} else {
			bad = k
		}
		k = (good + bad) / 2
	}
	if good == 0 {
		p.oversized = true
		best, err = model.MarshalJSON(render(1))
	}
	return textOf(best, err)
}

func textOf(b []byte, err error) (*sdk.CallToolResult, any, error) {
	if err != nil {
		return nil, nil, err
	}
	return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: string(b)}}}, nil, nil
}

// limitSchema is the limit of a list tool: rows (per list) to return, at most MaxListLimit.
func limitSchema(description string, def int) *jsonschema.Schema {
	lo, hi := 1.0, float64(MaxListLimit)
	return &jsonschema.Schema{Type: "integer", Minimum: &lo, Maximum: &hi,
		Description: fmt.Sprintf("%s (default %d, max %d).", description, def, MaxListLimit)}
}

func offsetSchema() *jsonschema.Schema {
	zero := 0.0
	return &jsonschema.Schema{Type: "integer", Minimum: &zero,
		Description: "Rows to skip: nextOffset of the previous page (default 0)."}
}

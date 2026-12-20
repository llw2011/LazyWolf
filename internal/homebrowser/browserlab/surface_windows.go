//go:build windows

package browserlab

import (
	"context"
	_ "embed"
	"errors"

	"lazywolf/internal/homebrowser"
	"lazywolf/internal/homebrowser/internal/singlepage"
)

const demo = "https://shelf.invalid/"

//go:embed shelf.html
var shelf []byte

// Page is the single self-contained demo served by the loopback USB fixture.
func Page() string { return string(shelf) }

func Open(ctx context.Context, p homebrowser.Policy, v homebrowser.Viewport) (homebrowser.Surface, error) {
	if p.StartURL() != demo {
		return nil, homebrowser.ErrInvalidSession
	}
	s, err := singlepage.Open(ctx, v, shelf)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// CheckSearch is only for the fixed offline lab. A changed PNG is not
// enough: a caret, focus ring or a fading scrollbar can change pixels too.
func CheckSearch(window homebrowser.Surface) error {
	s, ok := window.(*singlepage.Surface)
	if !ok {
		return homebrowser.ErrInvalidSession
	}

	const results = `document.querySelector('input').value==='海边' &&
   document.querySelector('h2 span').textContent==='搜索结果' &&
   Array.from(document.querySelectorAll('article:not([hidden]) b'),el=>el.textContent).join('/')==='海边来信/海边的清晨'`
	if !s.CheckFixture(results) {
		return errors.New("browserlab: search did not return the two expected titles")
	}
	return nil
}

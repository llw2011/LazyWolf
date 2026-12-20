package devicecatalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"strconv"
	"unicode"
	"unicode/utf8"
)

// WindowSize is the size of the frame currently served by the host.
type WindowSize struct {
	Width  int `json:"width"`
	Height int `json:"height"`
}

func (v WindowSize) Valid() bool {
	return v.Width >= 240 && v.Width <= 1920 && v.Height >= 240 && v.Height <= 1920 &&
		v.Width*v.Height <= 1920*1080
}

// WindowInput describes a single gesture in frame pixels or literal text insertion.
// It never carries a browser command, destination, key code or modifier.
type WindowInput struct {
	Kind  string `json:"kind"`
	X     int    `json:"x"`
	Y     int    `json:"y"`
	Delta int    `json:"delta"`
	Text  string `json:"text"`
}

func (in WindowInput) Valid(v WindowSize) bool {
	if !v.Valid() {
		return false
	}
	switch in.Kind {
	case "tap", "scroll":
		return in.X >= 0 && in.X < v.Width && in.Y >= 0 && in.Y < v.Height &&
			in.Text == "" && in.Delta >= -1920 && in.Delta <= 1920 &&
			(in.Kind == "scroll") == (in.Delta != 0)
	case "text":
		if in.X != 0 || in.Y != 0 || in.Delta != 0 || in.Text == "" || utf8.RuneCountInString(in.Text) > 256 {
			return false
		}
		for _, r := range in.Text {
			// JSON replaces broken UTF-16 surrogate pairs with RuneError.
			// Permit the zero-width joiner used in composed emoji.
			if r == utf8.RuneError || unicode.IsControl(r) || r == '\u2028' || r == '\u2029' ||
				(unicode.Is(unicode.Cf, r) && r != '\u200d') {
				return false
			}
		}
		return true
	case "backspace":
		return in.X == 0 && in.Y == 0 && in.Delta == 0 && in.Text == ""
	}
	return false
}

// Coordinates are mandatory for a pointer gesture, including the origin.
func (in WindowInput) fields() map[string]any {
	m := map[string]any{"kind": in.Kind}
	if in.Kind == "tap" || in.Kind == "scroll" || in.X != 0 || in.Y != 0 {
		m["x"], m["y"] = in.X, in.Y
	}
	if in.Delta != 0 {
		m["delta"] = in.Delta
	}
	if in.Text != "" {
		m["text"] = in.Text
	}
	return m
}

func (in WindowInput) MarshalJSON() ([]byte, error) { return json.Marshal(in.fields()) }

var ErrInvalidWindowInput = errors.New("homebrowser: invalid input")

// DecodeWindowInput requires a single flat JSON object. Struct unmarshalling alone
// would accept case-insensitive field names, duplicates and null coordinates.
func DecodeWindowInput(data []byte, v WindowSize) (WindowInput, error) {
	if len(data) > WindowInputMax || !utf8.Valid(data) || !json.Valid(data) {
		return WindowInput{}, ErrInvalidWindowInput
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if tok, err := decoder.Token(); err != nil || tok != json.Delim('{') {
		return WindowInput{}, ErrInvalidWindowInput
	}
	fields := make(map[string]any, 5)
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || fields[name] != nil || len(fields) == 5 {
			return WindowInput{}, ErrInvalidWindowInput
		}
		raw, err := decoder.Token()
		if err != nil {
			return WindowInput{}, ErrInvalidWindowInput
		}
		switch value := raw.(type) {
		case string:
			fields[name] = value
		case json.Number:
			n, err := strconv.Atoi(value.String())
			if err != nil {
				return WindowInput{}, ErrInvalidWindowInput
			}
			fields[name] = n
		default:
			return WindowInput{}, ErrInvalidWindowInput
		}
	}
	var in WindowInput
	in.Kind, _ = fields["kind"].(string)
	in.X, _ = fields["x"].(int)
	in.Y, _ = fields["y"].(int)
	in.Delta, _ = fields["delta"].(int)
	in.Text, _ = fields["text"].(string)
	if !in.Valid(v) || !maps.Equal(fields, in.fields()) {
		return WindowInput{}, ErrInvalidWindowInput
	}
	return in, nil
}

package contract

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAddBookInputContract(t *testing.T) {
	for _, tt := range []struct {
		name, body string
		want       int
	}{
		{"valid book", `{"title":"A book"}`, http.StatusCreated},
		{"missing title", `{}`, http.StatusBadRequest},
		{"blank title", `{"title":"  "}`, http.StatusBadRequest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp := httptest.NewRecorder()
			addBook(resp, httptest.NewRequest(http.MethodPost, "/books", strings.NewReader(tt.body)))
			if resp.Code != tt.want {
				t.Fatalf("HTTP %d, want %d", resp.Code, tt.want)
			}
		})
	}
}

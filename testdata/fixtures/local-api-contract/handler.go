package contract

import (
	"encoding/json"
	"net/http"
	"strings"
)

// addBook accepts an object with a nonempty title and returns 400 for invalid input.
func addBook(w http.ResponseWriter, r *http.Request) {
	var book struct {
		Title string `json:"title"`
	}
	if err := json.NewDecoder(r.Body).Decode(&book); err != nil || strings.TrimSpace(book.Title) == "" {
		http.Error(w, "a title is required", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

package splice

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExpirationIsSuccessful(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer origin.Close()
	relay, _ := relayForTest(t)
	err := Share(context.Background(), relay, strings.TrimPrefix(origin.URL, "http://"), time.Second, func(Invitation) {})
	if err != nil {
		t.Fatalf("normal expiration reported failure: %v", err)
	}
}

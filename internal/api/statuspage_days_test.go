package api

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

func TestStatusDaysGradeEachDayAndSkipThoseBeforeTheDomain(t *testing.T) {
	a := newTestAPI(t)
	tn := twoTenants(t, a)
	ctx := context.Background()
	d, err := a.db.DomainByID(ctx, tn.alphaID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	d.CreatedAt = now.AddDate(0, 0, -10)

	yesterday := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -1)
	a.db.RecordProbe(ctx, d.ID, true, "", 1, 1, yesterday.Add(time.Hour))
	a.db.RecordProbe(ctx, d.ID, false, "x", 1, 1, yesterday.Add(2*time.Hour))
	a.db.RecordProbe(ctx, d.ID, true, "", 1, 1, yesterday.Add(7*time.Hour))

	l := publicLang{"en"}
	days, uptime := a.Server.statusDays(httptest.NewRequest("GET", "/", nil), d, l, now)
	if len(days) != statusHistoryDays {
		t.Fatalf("%d days", len(days))
	}
	if days[0].Level != "none" || days[statusHistoryDays-12].Level != "none" {
		t.Fatalf("days before the domain existed are graded: %+v", days[0])
	}
	y := days[statusHistoryDays-2]
	if y.Level != "major" || y.Seconds != 5*3600 || y.Detail != "Down for 5h 00min" {
		t.Fatalf("yesterday = %+v", y)
	}
	if days[statusHistoryDays-1].Level != "ok" || uptime == "" || uptime == "100 %" {
		t.Fatalf("today = %+v, uptime %q", days[statusHistoryDays-1], uptime)
	}
}

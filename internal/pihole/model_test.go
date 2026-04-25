package pihole

import "testing"

func TestNewQueryResponseTimeSummary(t *testing.T) {
	fast := 0.001
	medium := 0.010
	slow := 0.100
	negative := -1.0

	summary := NewQueryResponseTimeSummary([]QueryLogEntry{
		{Reply: &QueryReply{Time: &slow}},
		{Reply: &QueryReply{Time: &fast}},
		{Reply: &QueryReply{Time: &medium}},
		{Reply: nil},
		{Reply: &QueryReply{Time: nil}},
		{Reply: &QueryReply{Time: &negative}},
	})

	if summary.Count != 3 {
		t.Fatalf("Count = %d, want 3", summary.Count)
	}
	if summary.Minimum != fast {
		t.Fatalf("Minimum = %f, want %f", summary.Minimum, fast)
	}
	if summary.Maximum != slow {
		t.Fatalf("Maximum = %f, want %f", summary.Maximum, slow)
	}
	if summary.Average != (fast+medium+slow)/3 {
		t.Fatalf("Average = %f, want %f", summary.Average, (fast+medium+slow)/3)
	}
	if summary.P50 != medium {
		t.Fatalf("P50 = %f, want %f", summary.P50, medium)
	}
	if summary.P95 != slow {
		t.Fatalf("P95 = %f, want %f", summary.P95, slow)
	}
}

func TestNewQueryResponseTimeSummaryNoSamples(t *testing.T) {
	summary := NewQueryResponseTimeSummary([]QueryLogEntry{{Reply: nil}})
	if summary != (QueryResponseTimeSummary{}) {
		t.Fatalf("summary = %+v, want zero value", summary)
	}
}

package main

import (
	"encoding/json"
	"testing"
)

// The stream reads a thing only while the board says that it is on screen.
// Each has a bit of its own in what the renderer answers.
func TestSnapshotRequest(t *testing.T) {
	for _, c := range []struct {
		views uint32
		want  string
	}{
		{100 << 8, `{"Selected":"0002-retry","Broadcasts":false,"Roadmaps":false,"Health":false,"Bays":false,"Pair":false,"RoadmapWidth":100,"Kept":"mira"}`},
		{1, `{"Selected":"0002-retry","Broadcasts":true,"Roadmaps":false,"Health":false,"Bays":false,"Pair":false,"RoadmapWidth":0,"Kept":"mira"}`},
		{2, `{"Selected":"0002-retry","Broadcasts":false,"Roadmaps":true,"Health":false,"Bays":false,"Pair":false,"RoadmapWidth":0,"Kept":"mira"}`},
		{4, `{"Selected":"0002-retry","Broadcasts":false,"Roadmaps":false,"Health":true,"Bays":false,"Pair":false,"RoadmapWidth":0,"Kept":"mira"}`},
		{8, `{"Selected":"0002-retry","Broadcasts":false,"Roadmaps":false,"Health":false,"Bays":true,"Pair":false,"RoadmapWidth":0,"Kept":"mira"}`},
		{16 | 90<<8, `{"Selected":"0002-retry","Broadcasts":false,"Roadmaps":false,"Health":false,"Bays":false,"Pair":true,"RoadmapWidth":90,"Kept":"mira"}`},
	} {
		got, err := json.Marshal(snapshotRequestFor("0002-retry", c.views, "mira"))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != c.want {
			t.Errorf("views %#x ask for\n%s\nwant\n%s", c.views, got, c.want)
		}
	}
}

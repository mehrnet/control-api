package service

import (
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"testing"
)

func TestOwnershipAggregateMatchesAttachmentSemantics(t *testing.T) {
	setupBulkDB(t)
	db := database.GetDB()
	mine, other := 7, 8
	for _, ib := range []model.Inbound{{Id: 701, Tag: "owned", NodeID: &mine}, {Id: 702, Tag: "foreign", NodeID: &other}, {Id: 703, Tag: "local"}} {
		if err := db.Create(&ib).Error; err != nil {
			t.Fatal(err)
		}
	}
	for i, email := range []string{"shared", "foreign", "local", "unattached"} {
		rec := model.ClientRecord{Email: email}
		if err := db.Create(&rec).Error; err != nil {
			t.Fatal(err)
		}
		ids := [][]int{{701, 702}, {702}, {703}, {}}[i]
		for _, id := range ids {
			if err := db.Create(&model.ClientInbound{ClientId: rec.Id, InboundId: id}).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	got, err := clientEmailsOwnedElsewhere(db, mine, []string{"shared", "foreign", "local", "unattached", "missing"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("unexpected ownership: %v", got)
	}
	for _, email := range []string{"foreign", "local"} {
		if _, ok := got[email]; !ok {
			t.Fatalf("missing foreign identity %s", email)
		}
	}
}

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Bind the receipt to the recipient and this specific offer window. A late
// notice can still be acknowledged after it expires or the Bay changes hands.
func (p *pbxService) bayOfferID(name, ticket, when string, owner bayOwner) string {
	prefix := "pbx:bay:" + name + ":" + ticket + ":" + when
	mac := hmac.New(sha256.New, []byte(p.admin))
	fmt.Fprintf(mac, "%s/%s/%s/%s", prefix, owner.LineID, owner.Line, owner.Extension)
	return prefix + ":" + hex.EncodeToString(mac.Sum(nil))
}
func (p *pbxService) offerNotice(name string, c bayClaim) pbxNotice {
	when := strconv.FormatInt(c.Offered.UnixNano(), 10)
	return pbxNotice{ID: p.bayOfferID(name, c.Ticket, when, c.Owner), Kind: "bay_offer", Call: name}
}
func (p *pbxService) ackBayOffer(id string, owner bayOwner) (pbxReply, error) {
	parts := strings.Split(strings.TrimPrefix(id, "pbx:"), ":")
	if len(parts) != 5 || parts[0] != "bay" || !bayName(parts[1]) || !pbxHex(parts[2], 16) || !pbxEqual(id, p.bayOfferID(parts[1], parts[2], parts[3], owner)) {
		return pbxReply{}, errors.New("Bay offer is outside this Extension binding")
	}
	b, err := p.readBay(parts[1])
	if err != nil {
		return pbxReply{}, err
	}
	if len(b.Queue) > 0 {
		head := &b.Queue[0]
		if head.Owner == owner && !head.Offered.IsZero() && p.offerNotice(b.Name, *head).ID == id && !head.OfferRead {
			head.OfferRead = true
			if err = saveBay(p.bayPath(b.Name), b); err != nil {
				return pbxReply{}, err
			}
		}
	}
	return pbxReply{Message: "Bay offer receipt recorded"}, nil
}
func (p *pbxService) bayNotices(owner bayOwner) (pbxReply, error) {
	var out pbxReply
	ents, err := os.ReadDir(p.bayDir())
	if err != nil {
		return out, err
	}
	for _, ent := range ents {
		name, ok := strings.CutSuffix(ent.Name(), ".json")
		if !ok {
			continue
		}
		b, err := p.readBay(name)
		if err == nil && len(b.Queue) > 0 && b.advance(time.Now().UTC()) {
			err = saveBay(p.bayPath(name), b)
		}
		if err != nil {
			out.Message = "Some Bay offers are unavailable. Use resources to inspect workstation Bays."
			continue
		}
		if len(b.Queue) > 0 {
			c := b.Queue[0]
			if c.Owner == owner && !c.Offered.IsZero() && !c.OfferRead {
				out.Notices = append(out.Notices, p.offerNotice(name, c))
				if len(out.Notices) == pbxNoticeBatch {
					break
				}
			}
		}
	}
	return out, nil
}

// The host and the CO have independent authority and availability. Leave room
// for both sources on a full page. Only the addressed recipient can ack either.
func (s pbxSession) deliveries(ctx context.Context, r pbxRequest) (pbxReply, error) {
	host := r
	host.Op = "bay_offers"
	local, hostErr := pbxRPC(ctx, "/v2/extension", s.Token, &host)
	lineCtx := ctx
	if len(local.Notices) > 0 {
		var cancel context.CancelFunc
		lineCtx, cancel = context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
	}
	line, lineErr := pbxRPC(lineCtx, "/v2/extension", s.Token, &r)
	if hostErr != nil {
		if len(line.Notices) == 0 {
			return pbxReply{}, errors.Join(hostErr, lineErr)
		}
		line.Message = "Bay offers unavailable: " + hostErr.Error()
		return line, nil
	}
	if local.Message != "" {
		line.Message = strings.TrimSpace(line.Message + "\n" + local.Message)
	}
	if len(local.Notices) == 0 {
		return line, lineErr
	}
	if lineErr != nil {
		// Recheck local authority after the remote operation failed.
		local, hostErr = pbxRPC(ctx, "/v2/extension", s.Token, &host)
		if hostErr != nil || len(local.Notices) == 0 {
			return pbxReply{}, errors.Join(hostErr, lineErr)
		}
		local.Message = strings.TrimSpace(local.Message + "\nCall deliveries unavailable: " + lineErr.Error())
		return local, nil
	}
	limit := pbxNoticeBatch
	if len(line.Notices) > 0 {
		limit = pbxNoticeBatch / 2
	}
	localCount := min(len(local.Notices), limit)
	line.Notices = append(line.Notices[:min(len(line.Notices), pbxNoticeBatch-localCount)], local.Notices[:localCount]...)
	return line, nil
}
